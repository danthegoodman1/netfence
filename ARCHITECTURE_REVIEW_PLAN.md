# Netfence architecture and correctness review plan

Reviewed 2026-12-12 against fetched `origin/main` at `5d43d26152638b9e69029e739842b6c97593c511`.
[Linux observations and benchmark samples](docs/reviews/2026-12-12/baseline.txt) record the baseline. [Implementation and measurements](docs/reviews/2026-12-12/implementation.md) summarize the stack. Phase ledgers track implementation and verification. Source links describe the reviewed revision.

## Overarching goal

Keep enforcement attached to the right workload and make the policy reported by the daemon match what the kernel and resolver actually enforce. **Start with TC identity.** A real daemon restart removed the only filter from a still-existing interface after its name changed.

Keep the shared BPF verdicts, separate protected and DNS maps, per-attachment serialization and SQLite. The highest leverage is in the daemon. It currently infers target destruction from a missing name, recovery from a stored mode and delivery from a single scheduling pass. Give each decision one owner and an explicit condition. The proposed fixes fit the existing wire protocol.

| Order | Priority | Finding | Consequence |
| --- | --- | --- | --- |
| 1 | P1 | A missing interface name authorizes cleanup of a live TC link | Restart can remove enforcement. |
| 2 | P1 | DNS quarantine loses its reason across restart | An incremental mode change can reactivate unreconciled exact keys. |
| 3 | P1 | Initial attachment metadata disagrees with enforcement | Acknowledgment processing can activate packet policy before DNS filtering is ready. |
| 4 | P1 | Restore can lose declarations and permanently omit the proxy client | Provisional permissions persist or DNS fails even on a healthy connection. |
| 5 | P2 | Removing a CIDR from both lists releases the lock between steps | Two successful commands can produce a state impossible in either serial order. |
| 6 | P2 | Expiry rebuilds ownership indexes and heartbeats walk all protected keys | Policy changes and DNS admissions can wait behind maintenance on populated attachments. |

## Implementation principles

- Preserve surviving rules, resolver isolation, bounded ownership, rollback verification and explicit standalone operation. Preserve the update order for healthy, established attachments.
- Separate configured policy, proven live state and recovery requirements. Reuse the existing journal and stable reason field where possible. Never infer a successful recovery from a mode alone.
- Keep stream bookkeeping outside policy application. Validate static input once, then recheck state-dependent conditions under one attachment mutation lock.
- Ship phases independently. The proxy wiring fix in 4A can land immediately. Phase 2 includes one proposed behavior change for lost deny rules, separately reviewable from the quarantine fix.

## Testing strategy

The baseline passed `make check-docker`. Temporary probes in a disposable source copy reproduced the findings below. The ledgers name the permanent regressions for each phase. Use the Docker Compose `test` and `bench` services for focused work. Use real daemon processes, bpffs and kernel links for restart claims, deterministic barriers and injected errors for failure ordering.

Before release, run `make check-docker`, `make test-docker`, `make test-docker-cgroup` and `make test-docker-tc`. Run `make bench-docker` for performance changes. Record the revision, relevant skips, results and before/after samples. A skipped privileged case leaves its gate open.

## Phase 1 — Preserve TC links across interface renames

**Goal.** Only explicit detach or verified destruction of the owned target can retire enforcement.

**Finding.** [Startup](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L706) treats a missing name plus a [coherent pin set](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L1081) as sufficient to [delete the pins and row](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L931). [Pin inspection](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/pkg/filter/pin.go#L161) already reads the TCX ifindex but returns only a schema classification. The [watcher](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/watcher.go#L395) also reconciles by name. In [two real restarts](docs/reviews/2026-12-12/baseline.txt#L30), a renamed dummy interface kept its ifindex. Its TCX program count went from one to zero, the pins disappeared and `List` returned no attachment.

**Scope.** Return verified target and hook identity from the existing pin inspection. Verify the owned link on its hook because an ifindex can be reused. Apply the same decision to missing names, [same-name replacements](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/pkg/filter/filter_tc.go#L349) and watcher resubscription. If the original link may still be live, retain pins, row and ownership. Initially stop startup on ambiguous ownership and report the original target and how to restore its name. This can delay unrelated listeners until the operator resolves the rename. A live watcher should retain and flag the attachment. Never transfer policy silently to a different interface. Preserve explicit cleanup tombstones.

**Completion gate.** A rename leaves the original link and policy intact with no duplicate attachment. Genuine deletion still cleans up once when proven. Unknown identity preserves state.

**Testing plan.** Extend `tests/integration/pin_restore_test.go` with TC ingress and egress rename, name reuse and unchanged-name controls. Check link ID, program count, pins, store and packet verdicts. In `watcher_test.go` cover a missed rename, later deletion and stale callbacks. Retain cgroup replacement and unknown-schema coverage.

**Status ledger**

| Status | Type | Item | Evidence / gap |
| --- | --- | --- | --- |
| Complete | Scope | 1A Verify target identity before destructive cleanup | `InspectStalePins`, `restoreFilter` and `TargetWatcher` check link metadata and the registered ifindex. |
| Complete | Work | 1B Preserve ambiguous ownership and explain recovery | Startup errors identify the original name. `README.md` documents rename recovery and live watch ownership. |
| Complete | Test | 1T Rename, reuse, deletion and stale events | `TestTCPinnedRenameKeepsOriginalLink`, `TestWatcherRetainsRenamedInterfaceUntilDeletion` and `TestWatcherStaleQueuedRemovalCannotTearDownReattachment` pass under Linux. |
| Complete | Gate | 1G Preserve the original attachment until retirement is proven | The spawned daemon preserved both TC directions, program identity, pins and denied TCP verdicts through name reuse. Restoring the name recovered the original ID. Live deletion retired it. |

## Phase 2 — Carry recovery requirements across restart

**Goal.** Keep uncertain permissions inactive until a complete policy establishes the new working set.

**Finding.** [DNS rollback handling](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/dns_sink.go#L197) closes mutations in memory. [Quarantine](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L2027) saves `BLOCK_ALL` without a new durable reason. When the row and pins agree, [adoption](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L1219) treats this as healthy. In the [fault-injection probe](docs/reviews/2026-12-12/baseline.txt#L99), a new server accepted `SetMode(ALLOWLIST)` while `needsResync` was true and an exact key remained. This models an ambiguous removal with a surviving key.

**Scope.** Give DNS rollback ambiguity a stable reason. Prove the closed mode, persist the reason before reporting quarantine complete, and preserve any earlier failure. Keep the live admission barrier closed through the transition. On restart, inventory physical exact keys as provisional and require complete CIDR and DNS replacement before reopening. Retain terminal handling for failed proof or persistence. Distinguish listener failure, cleanup and healthy configured `BLOCK_ALL`.

**Proposed guarantee change.** [Recreation without pins](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L885) currently activates a saved `DENYLIST` against empty maps, as [documented](README.md#L608) and [observed in the missing-pins probe](docs/reviews/2026-12-12/baseline.txt#L102). Hold that case in degraded `BLOCK_ALL` until a full update. This trades availability during a control-plane outage for protection when denies cannot be reconstructed. Document local replay, preserve explicit `DISABLED` and leave successful pin adoption unchanged.

**Completion gate.** Reject incremental activation after DNS rollback ambiguity. If 2B is adopted, apply the same rule when denylist pins are missing. A successful full update removes stale keys, preserves legitimate owners and clears the durable reason last.

**Testing plan.** Extend `TestDNSAmbiguousAddBlocksAndQuarantinesBeforeQueuedModeWrite` and the removal and expiry cases through store reopen and pin adoption. Exercise failed saves, interrupted recovery, repeated restarts, healthy block-all, absent pins and both local and stream recovery.

**Status ledger**

| Status | Type | Item | Evidence / gap |
| --- | --- | --- | --- |
| Complete | Scope | 2A Persist and enforce DNS recovery state | `dnsFilterSink.FailClosedIfAmbiguous` closes admission and calls `enterPolicyDegradedAdmitted` inside the serialized mutation. `GetRules` reports the reason on restart. |
| Complete | Decision | 2B Hold a recreated denylist with no inventory | Adopted the availability tradeoff. `Server.Start` persists `denylist_inventory_lost` when recreating a denylist. `README.md` documents local replay. |
| Complete | Test | 2T Inject add, removal, expiry and storage failures across restart | `TestDNSAmbiguous*` covers all three paths. `TestDNSRollbackPersistenceFailureStopsAdmission` and `TestRestoreDNSRollbackRequiresFullRecovery` verify persistence failures and repeated SQLite reopen. |
| Complete | Gate | 2G Require complete recovery before activation | The Docker daemon race suite passed. `TestRestoreDNSRollbackRequiresFullRecovery` verifies exact key removal and reason clear. `TestRestoreMissingDenylistWaitsForReplay` verifies stream recovery. |

## Phase 3 — Make initial policy activation a single transition

**Goal.** Report the actual staged mode and activate control-plane attachments only when both halves of the initial policy are ready.

**Finding.** [Attach](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L1598) records `DISABLED` while [creating a blocked filter](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L1852). With zero timeout, `GetRules` reported disabled and [a same-mode request](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L2774) succeeded without changing the blocked filter. The mismatch also skips the [existing hold](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L3259). With both zero and bounded timeouts, [save checkpoints](docs/reviews/2026-12-12/baseline.txt#L85) showed a live denylist with DNS still disabled before the requested DNS allowlist was installed. The probe measured ordering only.

**Scope.** Represent pending control-plane setup as blocked in the store, inspection and declarations. Keep the resolver restrictive until policy arrives. While awaiting the first policy, reject incremental commands consistently on both transports. Preserve complete recovery and explicit detach. Document the observable change to the initial `Subscribed` modes and early commands. Preserve zero-timeout return, bounded timeout rollback and standalone disabled-on-commit behavior. Prepare `SubscribedAck` through [the bulk parser](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/controlplane.go#L1136) once, replacing [duplicate validation](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/controlplane.go#L1052). Pass the prepared value to the existing serialized apply path. Stage rules and DNS under the hold, then activate and commit. Preserve stream order and retained failures.

**Completion gate.** Inspection and effective mode agree at each externally visible stage. No mixed packet/DNS state becomes usable during initial setup or after a crash.

**Testing plan.** Pause before acknowledgment and at each save and mode boundary. Check `List`, `GetRules`, `Subscribed` and kernel mode where available. Cover both timeouts, an early command, immediate follow-up, invalid ack, detach, shutdown and restart. Verify DNS forwarding starts only under the selected policy.

**Status ledger**

| Status | Type | Item | Evidence / gap |
| --- | --- | --- | --- |
| Complete | Scope | 3A Model pending setup and gate ordinary commands | `Attach` persists `initial_policy_pending`, `requireAttachmentReady` gates ordinary commands on both APIs and `README.md` documents the handshake. |
| Complete | Work | 3B Prepare once and use the held activation path | `prepareSubscribedAck` hands a single `preparedBulkUpdate` to `applyPreparedRules` for held activation. |
| Complete | Test | 3T Check setup, cancellation, failure and crash boundaries | `TestInitialAckKeepsPacketHoldThroughDNSCommit` and `TestInterruptedInitialActivationRequiresReplay` pass alongside cancellation, retained-error and ordered-stream tests under race. |
| Complete | Gate | 3G Publish only a consistent initial policy | `TestTCInitialPolicyWaitsForAck` observed the pinned kernel mode, DNS refusal, both APIs and activation at zero and bounded timeouts. `TestTCPinnedRenameKeepsOriginalLink` exercises standalone setup. |

## Phase 4 — Finish restoration on a healthy control stream

**Goal.** Every eligible attachment gets its declaration delivered and every restored resolver can use its configured control plane.

**Findings and scope**

- **4A Wire the proxy before restoring listeners.** [The CLI](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/cmd/netfenced/cmd/start.go#L86) calls `Start` before installing the client. [Restored DNS servers](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L796) capture a nil callback and [the setter](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L624) never updates them. The [real daemon](docs/reviews/2026-12-12/baseline.txt#L35) answered UDP and TCP queries before restart and returned `SERVFAIL` on both after a successful PROXY ack. Installing the client first fixed the isolated probe. Validate credentials and install the client before `Start`. Launch its stream only after successful restore. Use one resolver construction path for fresh and restored attachments.
- **4B Deliver required declarations under backpressure.** [One scheduling pass](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/controlplane.go#L675) tries to publish all restores to a [100-slot channel](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/controlplane.go#L179). When the queue fills, [the publisher](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/controlplane.go#L536) deletes the pending entry. The daemon waits for another connection to retry. In [five loopback gRPC runs](docs/reviews/2026-12-12/baseline.txt#L67) with 501 synthetic restored states, the peer received only 113–136 declarations per run and acknowledged every one. The queue and pending map drained with 365–388 still awaiting reconciliation. Pinned TTLs remain provisional during this gap.
- Give the single stream sender a cancellable, bounded source of required restore work after `SyncRequest`. Keep unsent IDs eligible until sent, detached or disconnected. Pace outstanding acknowledgments, revalidate the exact state, and start the ack timer after dispatch if the attempt is still pending. Let new attaches and ordinary events progress. Keep best-effort command results. Preserve the existing next-connection retry for genuinely timed-out sends. Same-stream retries after a send would require disambiguating late acks for the same ID.

**Completion gate.** All 501 responsive attachments reconcile on one healthy connection. Restored PROXY queries behave like fresh queries. Disconnect, detach and timeout cannot apply a stale ack.

**Testing plan.** Extend the spawned-daemon restore fixture with a proxy answer and refusal over both transports, then disconnect and reconnect. Use a deterministic slow sender, prefilled channel and 501 restored IDs in `controlplane_reconnect_test.go`. Assert sync first, distinct sends, bounded pending count, fair progress, timer cleanup and zero remaining resync flags. Retain invalid-ack and old-epoch tests.

**Status ledger**

| Status | Type | Item | Evidence / gap |
| --- | --- | --- | --- |
| Complete | Work | 4A Install proxy dependencies before restore | `start.go` installs the client before `Start`. Both paths call `newAttachmentResolver`. |
| Complete | Work | 4B Deliver all unsent declarations on the current stream | `sendLoop` sends from a bounded window of 32 after sync. `forgetPendingLocked` releases capacity and `armRestoreTimeout` handles the post-send timer. |
| Complete | Test | 4T Exercise the binary and backpressured stream | `TestRestoreFleetConvergesOnOneStream`, `TestRestoreWindowLeavesRoomForOtherEvents` and `TestRestoreBlockedSendDoesNotStartTimeout` passed five times under race. |
| Complete | Gate | 4G Reconcile every responsive ID and serve PROXY | The loopback peer received all 501 declarations once. `TestCgroupProxyAfterRestartAndReconnect` passed twice with the real daemon, including answers, refusals and disconnected failure. |

## Phase 5 — Serialize a complete CIDR removal

**Goal.** One logical command has one position in the attachment’s mutation order.

**Finding.** [The legacy and explicit both-list selectors](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L3171) call two public methods, each of which acquires and releases admission. A [barrier between the calls](docs/reviews/2026-12-12/baseline.txt#L96) let a bulk update install the same prefix on both lists. Both commands succeeded with only the allow left. Either serial order would leave both entries or neither.

**Scope.** Validate the selector and canonical prefix once. Acquire one mutation lease, check degradation once and call internal removal helpers for the requested lists. Preserve allow-first order, system ownership, TTL bookkeeping, failure reporting and fail-closed handling. Keep the wire format and single-list behavior. Serialization does not imply kernel rollback of a failed second removal.

**Completion gate.** Successful concurrent commands and `GetRules` snapshots match a legal serial history. A failure cannot authorize a second mutation after a safety hold.

**Testing plan.** Race local and stream calls in both directions using `mutationAdmissionHook`. Include legacy unspecified, both, single-list and invalid selectors, aliasing, TTL expiry, removal errors and concurrent detach. Assert one admission and compare registry and filter state.

**Status ledger**

| Status | Type | Item | Evidence / gap |
| --- | --- | --- | --- |
| Complete | Scope | 5A Use one lease for all selected lists | `removeCIDRFromLists` uses one admitted attachment, one canonical prefix, and the registry’s stored CIDR for both removals. |
| Complete | Test | 5T Cover interleavings, selectors and failure semantics | `TestBothListRemovalSerializesWithBulkAndInspection` pauses after allow removal with both selectors and swaps local and stream roles. `TestBothListRemovalStopsAtDegradedAllow` verifies the error path. |
| Complete | Gate | 5G Preserve legal command order | Docker daemon race tests passed. Each command acquired one lease. Inspection saw zero or two entries and both registry and filter finished with two. |

## Phase 6 — Reduce maintenance work under the mutation lock

**Goal.** Bound work on populated attachments while preserving exact ownership and trustworthy physical counts.

**Findings.** [Expiry](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/dns_ownership.go#L1855) copies every survivor and rebuilds all reverse indexes when even one edge expires. [The janitor](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L1426) visits attachments serially. [Heartbeat collection](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/server.go#L2486) holds the same per-attachment lock while [counting every protected key](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/pkg/filter/maps_linux.go#L146).

| Operation on one attachment | Median time | Median bytes allocated |
| --- | ---: | ---: |
| Expire one of 64 DNS keys | 21.1 µs | 25,416 |
| Expire one of 4,096 DNS keys | 1.69 ms | 1,625,577 |
| No expiry at 4,096 keys | 68.4 µs | 0 |
| Collect stats with 4 × 4,096 protected entries | 10.21 ms | 22,168 |

[Five samples per case](docs/reviews/2026-12-12/baseline.txt#L120) used real Linux BPF maps. These measure maintenance operations. See the [overlap benchmarks](docs/reviews/2026-12-12/implementation.md) for the follow-up measurements of query latency.

**Scope**

- **6A Start with sparse expiry.** Keep the simple scan. Collect only changed ownership records and keys losing their last owner. Submit one exact removal batch, then commit touched entries, reverse counts and recency on success. Preserve provisional owners and the prior graph on failure. Use the full rebuild as a test oracle. Add scheduling machinery only if measured scan time warrants it.
- **6B Make heartbeat cost conditional on uncertainty.** First measure query and policy delays during polling. If material, reuse proven counts and actual map capacities after inventory or verified replacement. Update on known key transitions and invalidate after ambiguous mutations. Refresh from the kernel when uncertain and retain the last proven snapshot on read failure. [Registry presence](https://github.com/danthegoodman1/netfence/blob/5d43d26152638b9e69029e739842b6c97593c511/internal/daemon/ttl.go#L49) alone cannot prove physical occupancy. Keep the existing walk if caching adds complexity without a demonstrated workload benefit.

**Completion gate.** One-key expiry allocates in proportion to changed records, with a lower median at 4,096 entries and zero allocations on idle ticks. Adopt a heartbeat change only with measured contention improvement and identical physical counts, high-water marks and error behavior.

**Testing plan.** Add the sparse case next to `BenchmarkDNSOwnershipNearCapacityNoopExpiry`. Compare 0, 1 and many due edges, shared and provisional keys, refreshes and rollback failures against a rebuilt graph. Run `BenchmarkProtectedOccupancyMaxCapacity` and `BenchmarkDNSKernelQuery` with and without concurrent polling and expiry. Retain comparable five-run samples, p95/p99, allocations, map operation counts and sweep lag.

**Status ledger**

| Status | Type | Item | Evidence / gap |
| --- | --- | --- | --- |
| Complete | Work | 6A Commit only changed expiry records | `dnsOwnershipManager.expire` commits `releaseEdge` and per-family counts only after one successful removal batch. It clears the graph directly if no entries survive. |
| Complete | Decision | 6B Measure polling contention and decide whether to cache | Repeated stats fell from 10.07 ms to 2.07 µs. `protectedStats` reuses only verified kernel inventory, invalidates on every attempted protected write and retries failures. The direct inventory still costs about 10 ms. |
| Complete | Test | 6T Check equivalence and measure maintenance under load | `TestExpiryMatchesFullProjection` and `TestProtectedStatsInventoryInvalidatedByPhysicalWrites` passed under Docker race. `maintenance_bench_linux_test.go` covers sparse and dense expiry, eight cgroups and concurrent UDP and policy requests. |
| Complete | Gate | 6G Reduce measured costs without changing results | [Five-run comparison](docs/reviews/2026-12-12/implementation.md) shows 1.29 ms → 59.1 µs for one of 4,096 keys, zero idle allocations, 136 bytes for either sparse size and 10.33 ms → 39.5 µs p95 for queries overlapping heartbeat. |
