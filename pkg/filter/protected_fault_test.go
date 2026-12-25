package filter

import (
	"errors"
	"maps"
	"net"
	"syscall"
	"testing"
)

// faultBackend fails chosen backend calls. Each backend method stands for one
// syscall boundary. A failed write either skips or keeps its kernel effect.
type faultBackend struct {
	protectedRuleBackend
	fail       map[int]bool // 1-based call numbers
	keepEffect bool
	calls      int
	writes     int
	faulted    bool
	openWrites int // rule writes after a fault while the mode was not BLOCK_ALL
}

func (b *faultBackend) next() error {
	b.calls++
	if b.fail[b.calls] {
		b.faulted = true
		return syscall.EIO
	}
	return nil
}

func (b *faultBackend) write(ruleWrite bool, effect func() error) error {
	b.writes++
	if ruleWrite && b.faulted {
		if mode, err := b.protectedRuleBackend.mode(); err != nil || mode != ModeBlockAll {
			b.openWrites++
		}
	}
	fault := b.next()
	if fault == nil || b.keepEffect {
		if err := effect(); err != nil {
			return err
		}
	}
	return fault
}

func (b *faultBackend) keys(bucket protectedRuleBucket) ([]protectedRuleKey, error) {
	if err := b.next(); err != nil {
		return nil, err
	}
	return b.protectedRuleBackend.keys(bucket)
}

func (b *faultBackend) capacity(bucket protectedRuleBucket) (uint32, error) {
	if err := b.next(); err != nil {
		return 0, err
	}
	return b.protectedRuleBackend.capacity(bucket)
}

func (b *faultBackend) mode() (PolicyMode, error) {
	if err := b.next(); err != nil {
		return ModeDisabled, err
	}
	return b.protectedRuleBackend.mode()
}

func (b *faultBackend) put(key protectedRuleKey) error {
	return b.write(true, func() error { return b.protectedRuleBackend.put(key) })
}

func (b *faultBackend) delete(key protectedRuleKey) error {
	return b.write(true, func() error { return b.protectedRuleBackend.delete(key) })
}

func (b *faultBackend) setMode(mode PolicyMode) error {
	return b.write(false, func() error { return b.protectedRuleBackend.setMode(mode) })
}

type protectedPolicy struct {
	allowed, denied []string
	mode            PolicyMode
}

func (p protectedPolicy) cidrs() (allowed, denied []*net.IPNet) {
	return parseProtectedTestCIDRs(p.allowed), parseProtectedTestCIDRs(p.denied)
}

type protectedFaultCase struct {
	name     string
	capacity uint32
	old, new protectedPolicy
}

// protectedFaultCases cover every write order: add-first and remove-first
// exchanges, inert and active lists, mode flips, and staged BLOCK_ALL.
var protectedFaultCases = []protectedFaultCase{
	{"unchanged", 4,
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, []string{"192.0.2.0/24"}, ModeAllowlist},
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, []string{"192.0.2.0/24"}, ModeAllowlist}},
	{"allowlist_headroom", 4,
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, []string{"192.0.2.0/24"}, ModeAllowlist},
		protectedPolicy{[]string{"172.16.0.0/12", "2001:db9::/32"}, []string{"198.51.100.0/24"}, ModeAllowlist}},
	{"allowlist_full", 1,
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, nil, ModeAllowlist},
		protectedPolicy{[]string{"172.16.0.0/12", "2001:db9::/32"}, nil, ModeAllowlist}},
	{"denylist_full", 1,
		protectedPolicy{[]string{"10.0.0.0/8"}, []string{"192.0.2.0/24", "2001:db8::/32"}, ModeDenylist},
		protectedPolicy{[]string{"172.16.0.0/12"}, []string{"198.51.100.0/24", "2001:db9::/32"}, ModeDenylist}},
	{"allowlist_to_denylist", 4,
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, []string{"192.0.2.0/24"}, ModeAllowlist},
		protectedPolicy{[]string{"10.0.0.0/8"}, []string{"198.51.100.0/24", "2001:db9::/32"}, ModeDenylist}},
	{"denylist_to_allowlist", 4,
		protectedPolicy{nil, []string{"192.0.2.0/24"}, ModeDenylist},
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, nil, ModeAllowlist}},
	{"allowlist_to_block_all", 4,
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, nil, ModeAllowlist},
		protectedPolicy{[]string{"172.16.0.0/12"}, []string{"192.0.2.0/24"}, ModeBlockAll}},
	{"denylist_to_disabled", 1,
		protectedPolicy{nil, []string{"192.0.2.0/24"}, ModeDenylist},
		protectedPolicy{nil, []string{"198.51.100.0/24"}, ModeDisabled}},
	{"block_all_to_allowlist", 4,
		protectedPolicy{nil, nil, ModeBlockAll},
		protectedPolicy{[]string{"10.0.0.0/8", "2001:db8::/32"}, []string{"192.0.2.0/24"}, ModeAllowlist}},
}

func protectedBackendState(t *testing.T, b protectedRuleBackend) (map[protectedRuleKey]struct{}, PolicyMode) {
	t.Helper()
	keys, err := currentProtectedRuleKeys(b)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := b.mode()
	if err != nil {
		t.Fatal(err)
	}
	return keys, mode
}

func requireProtectedPolicy(t *testing.T, b protectedRuleBackend, want protectedPolicy) {
	t.Helper()
	allowed, denied := want.cidrs()
	keys, err := canonicalProtectedRuleKeys(allowed, denied)
	if err != nil {
		t.Fatal(err)
	}
	got, mode := protectedBackendState(t, b)
	if len(got) != len(keys) || mode != want.mode {
		t.Fatalf("policy did not converge: mode %s, want %s; %d keys, want %d", mode, want.mode, len(got), len(keys))
	}
	for key := range keys {
		if _, ok := got[key]; !ok {
			t.Fatalf("policy did not converge: missing %s %s", key.bucket, key.cidr())
		}
	}
}

type protectedReplace func(b protectedRuleBackend, allowed, denied []*net.IPNet, mode PolicyMode) error

// proveProtectedFaults fails each backend call of every case in turn. An error
// must leave the exact preimage, under BLOCK_ALL once any write was attempted,
// and a clean retry must converge. newReplace returns a transaction that has
// already applied the old policy to b.
func proveProtectedFaults(t *testing.T, newBackend func(*testing.T, uint32) protectedRuleBackend, newReplace func(*testing.T, protectedRuleBackend, protectedPolicy) protectedReplace) {
	for _, tc := range protectedFaultCases {
		for _, keepEffect := range []bool{false, true} {
			name := tc.name + "/skipped"
			if keepEffect {
				name = tc.name + "/applied"
			}
			t.Run(name, func(t *testing.T) {
				b := newBackend(t, tc.capacity)
				allowed, denied := tc.new.cidrs()
				for at := 1; ; at++ {
					replace := newReplace(t, b, tc.old)
					before, _ := protectedBackendState(t, b)
					fb := &faultBackend{protectedRuleBackend: b, fail: map[int]bool{at: true}, keepEffect: keepEffect}
					err := replace(fb, allowed, denied, tc.new.mode)
					if !fb.faulted {
						if err != nil {
							t.Fatal(err)
						}
						requireProtectedPolicy(t, b, tc.new)
						if at == 1 {
							t.Fatal("transaction made no backend call")
						}
						return
					}
					if err != nil {
						after, mode := protectedBackendState(t, b)
						wantMode := ModeBlockAll
						if fb.writes == 0 {
							wantMode = tc.old.mode
						}
						if !errors.Is(err, syscall.EIO) && !errors.Is(err, ErrProtectedRuleSnapshot) {
							t.Fatalf("call %d: lost the original failure: %v", at, err)
						}
						if errors.Is(err, ErrProtectedRuleRollback) || !maps.Equal(before, after) || mode != wantMode || fb.openWrites != 0 {
							t.Fatalf("call %d: preimage restored=%t mode=%s want=%s open writes=%d err=%v",
								at, maps.Equal(before, after), mode, wantMode, fb.openWrites, err)
						}
					}
					if err := replace(b, allowed, denied, tc.new.mode); err != nil {
						t.Fatalf("call %d: retry: %v", at, err)
					}
					requireProtectedPolicy(t, b, tc.new)
				}
			})
		}
	}
}

// proveProtectedDoubleFaults adds a second failure at every later call, which
// reaches rollback itself. The error must either type the ambiguity or leave
// the exact preimage, and a clean retry must converge.
func proveProtectedDoubleFaults(t *testing.T, newBackend func(*testing.T, uint32) protectedRuleBackend, newReplace func(*testing.T, protectedRuleBackend, protectedPolicy) protectedReplace) {
	for _, tc := range protectedFaultCases {
		for _, keepEffect := range []bool{false, true} {
			b := newBackend(t, tc.capacity)
			allowed, denied := tc.new.cidrs()
			for first, reachedFirst := 1, true; reachedFirst; first++ {
				for second := first + 1; ; second++ {
					replace := newReplace(t, b, tc.old)
					before, _ := protectedBackendState(t, b)
					fb := &faultBackend{protectedRuleBackend: b, fail: map[int]bool{first: true, second: true}, keepEffect: keepEffect}
					err := replace(fb, allowed, denied, tc.new.mode)
					reachedFirst = fb.faulted
					after, mode := protectedBackendState(t, b)
					if err != nil && !errors.Is(err, ErrProtectedRuleRollback) && !maps.Equal(before, after) {
						t.Fatalf("%s: calls %d and %d: untyped rollback left mode %s: %v", tc.name, first, second, mode, err)
					}
					if err := replace(b, allowed, denied, tc.new.mode); err != nil {
						t.Fatalf("%s: calls %d and %d: retry: %v", tc.name, first, second, err)
					}
					requireProtectedPolicy(t, b, tc.new)
					if fb.calls < second {
						break
					}
				}
			}
		}
	}
}

func newProtectedFakeForFaults(_ *testing.T, capacity uint32) protectedRuleBackend {
	return newFakeProtectedBackend(capacity, ModeDisabled, nil, nil)
}

func appliedProtectedPolicy(t *testing.T, b protectedRuleBackend, old protectedPolicy) protectedReplace {
	t.Helper()
	allowed, denied := old.cidrs()
	if err := replaceProtectedRules(b, allowed, denied, old.mode); err != nil {
		t.Fatal(err)
	}
	return replaceProtectedRules
}

func TestProtectedReplaceSurvivesEachBackendFault(t *testing.T) {
	proveProtectedFaults(t, newProtectedFakeForFaults, appliedProtectedPolicy)
}

func TestProtectedReplaceSurvivesFaultsDuringRollback(t *testing.T) {
	proveProtectedDoubleFaults(t, newProtectedFakeForFaults, appliedProtectedPolicy)
}
