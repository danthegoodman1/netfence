# Netfence implementation and measurements

Reviewed against [main at 5d43d26](https://github.com/danthegoodman1/netfence/commit/5d43d26152638b9e69029e739842b6c97593c511). The [plan](../../../ARCHITECTURE_REVIEW_PLAN.md) has the reproductions, test names and evidence by phase. Read these changes in order. Each pull request builds on the previous one.

| Change | Operational effect |
| --- | --- |
| [1. TC ownership](https://github.com/danthegoodman1/netfence/pull/3) | A rename keeps the live link and watch. If startup cannot reconcile the original name with a pinned live interface, it preserves the row and pins and stops. Restore the name before restarting. |
| [2. Durable recovery](https://github.com/danthegoodman1/netfence/pull/4) | An uncertain DNS rollback requires restart, inventory and complete policy replay. Recreating a denylist without its pinned rules also holds traffic in `BLOCK_ALL` until replay, even during a control-plane outage. |
| [3. First policy](https://github.com/danthegoodman1/netfence/pull/5) | A control-plane attach declares `BLOCK_ALL` and an empty DNS allowlist. The daemon rejects ordinary policy commands until it receives a valid initial acknowledgment. Standalone setup is unchanged. |
| [4. Stream restore](https://github.com/danthegoodman1/netfence/pull/6) | Restored resolvers have the PROXY client from startup. The stream sender keeps up to 32 restore declarations outstanding after sync. A timed-out attempt frees its slot, and its ack still applies on that stream unless a policy command was running at the declaration or arrived after it. |
| [5. CIDR removal](https://github.com/danthegoodman1/netfence/pull/7) | One mutation lock covers both list removals. Concurrent calls see a serial order. A second syscall failure can still leave the first removal applied. |
| 6. Maintenance | Expiry scans all deadlines, removes unowned addresses in one batch, then commits affected records and reverse counts. Heartbeats reuse physical inventory between protected map writes. |

The changes keep the wire format, SQLite schema, pin format and packet programs. A lightweight GitHub Actions job checks formatting, BPF generation, vet and userspace race tests. Local privileged Docker gates cover the kernel and daemon paths, including the BPF pin lookup that requires privileges even for a nonexistent path.

## Measuring maintenance

The focused runs used the same Linux Docker bench image, Intel Core Ultra 9 285, kernel 7.0.0-38-generic, Go 1.25.5, three Go processors and CPU affinity 0–2. Both ran with exclusive benchmark access, five samples per case and a 300 ms Go benchmark target. [Before](before.txt) used an archive of `5d43d26` with only the two benchmark files from this change. [After](after.txt) used the full stack. Each cell is the median of five per-run values. These samples are independent of the earlier [review probes](baseline.txt).

To repeat, use the same two files under `internal/daemon` on both trees, `maintenance_bench_linux_test.go` and `protected_bench_linux_test.go`. Prebuild the bench image and the daemon test package first. Run the focused comparison in the Linux bench service.

```sh
docker compose run --rm -e GOMAXPROCS=3 -e GOFLAGS='-buildvcs=false -p=3' -e COUNT=5 \
  -e BENCH='^(BenchmarkProtectedOccupancyMaxCapacity|BenchmarkDNSExpiry|BenchmarkDNSExpirySweep|BenchmarkMaintenanceOverlap|BenchmarkDNSKernelQuery)$' \
  bench taskset -c 0-2 scripts/bench-linux.sh ./internal/daemon -benchtime=300ms
```

## Work per maintenance call

| Operation | Before | After | Bytes per call | Allocations per call |
| --- | ---: | ---: | ---: | ---: |
| 64 keys, none due | 893 ns | 742 ns | 0 → 0 | 0 → 0 |
| 64 keys, 1 due | 16.1 µs | 2.10 µs | 25,416 → 136 | 92 → 10 |
| 64 keys, all due | 51.7 µs | 50.8 µs | 16,152 → 14,608 | 409 → 411 |
| 4,096 keys, none due | 65.4 µs | 56.1 µs | 0 → 0 | 0 → 0 |
| 4,096 keys, 1 due | 1.29 ms | 59.1 µs | 1,636,592 → 136 | 4,175 → 10 |
| 4,096 keys, 64 due | 1.28 ms | 122 µs | 1,637,480 → 14,512 | 4,505 → 409 |
| Serial sweep of 8 attachments | 9.91 ms | 530 µs | 13,092,940 → 1,280 | 33,409 → 89 |
| Direct inventory, 4 × 4,096 keys | 9.99 ms | 9.88 ms | 21,043 → 21,058 | 89 → 89 |
| Repeated stats, same maps | 10.07 ms | 2.07 µs | 22,183 → 1,120 | 102 → 13 |

For a single expiration the new allocation cost is the same at 64 and 4,096 keys. The scan still scales with the number of edges. Expiring all 64 keys together took about as long as before, with two more allocations and fewer bytes allocated.

The expiry fixture uses real exact maps and excludes reinsertion. Each due address has one owner. When entries lose their last owner, the daemon sends one sorted removal batch per attachment. An idle tick sends none. The sweep measures the time from a common deadline through the last of eight cgroup attachments, each with 4,096 keys and one due. It excludes the timer interval, scheduler delays before dispatch and unrelated traffic.

The first heartbeat and the first one after **any** protected map write attempt still pay for a full physical inventory. The registry is the sole supported writer. It invalidates before a syscall, including one that fails after changing the map. If inventory fails, the next read retries and the last verified values remain visible. Out-of-band writes can leave cached counts stale. Direct filter inventory always reads the kernel.

`TestExpiryMatchesFullProjection` compares mixed IPv4, IPv6, provisional and shared ownership against a full rebuild and checks batch counts. `TestProtectedStatsInventoryInvalidatedByPhysicalWrites` checks read counts, capacities, high-water marks, expiry, ambiguous effects, errors and recovery.

## Operations overlapping maintenance

| Operation | Maintenance | p50 | p95 | p99 |
| --- | --- | ---: | ---: | ---: |
| UDP query | idle | 32.8 µs → 32.7 µs | 40.7 µs → 40.4 µs | 66.3 µs → 63.0 µs |
| UDP query | heartbeat | 10.04 ms → 26.9 µs | 10.33 ms → 39.5 µs | 10.55 ms → 65.0 µs |
| UDP query | expiry | 1.22 ms → 39.1 µs | 1.58 ms → 48.6 µs | 1.72 ms → 64.8 µs |
| Same-mode command | idle | 82 ns → 82 ns | 89 ns → 90 ns | 100 ns → 104 ns |
| Same-mode command | heartbeat | 9.90 ms → 91 ns | 10.19 ms → 202 ns | 10.24 ms → 1.50 µs |
| Same-mode command | expiry | 1.12 ms → 841 ns | 1.54 ms → 12.9 µs | 1.63 ms → 46.5 µs |

The benchmark starts one foreground operation as the maintenance goroutine signals from inside the attachment lock. It uses loopback UDP with a test upstream, TC maps with 4,096 DNS keys and four full protected maps. Expiry removes one key. A same-mode request isolates lock delay without changing policy. Percentiles include scheduling and can be shorter than maintenance if the worker finishes before the foreground goroutine resumes. The samples exclude resetting the expired key. The raw overlap `ns/op` includes the reset.

These are conditional latencies for forced overlap. Actual overlap frequency depends on the polling interval and workload. The slow baseline yields only about 34 heartbeat samples per run, so its p99 is approximate.

## Independent resolver controls

| Query | Unrelated keys | Mean | p95 | p99 | Queries per second |
| --- | ---: | ---: | ---: | ---: | ---: |
| Warm | 0 | 32.4 µs → 32.5 µs | 39.5 µs → 39.5 µs | 54.7 µs → 57.0 µs | 30,857 → 30,722 |
| Cold | 0 | 38.4 µs → 37.9 µs | 45.4 µs → 45.3 µs | 64.0 µs → 62.8 µs | 26,057 → 26,375 |
| Warm | 4,095 | 33.6 µs → 33.8 µs | 40.0 µs → 40.1 µs | 62.9 µs → 62.2 µs | 29,799 → 29,567 |
| Cold | 4,095 | 39.3 µs → 38.6 µs | 46.7 µs → 45.9 µs | 71.9 µs → 72.4 µs | 25,459 → 25,921 |

The independent resolver benchmark uses loopback TC maps without forced maintenance. Warm queries refresh an existing answer. Cold queries add one exact key, with fixture reset measured separately. The mean ranges for each pair overlap. This run shows a reduction in time spent waiting for maintenance. It does not establish a general speedup for DNS lookups.
