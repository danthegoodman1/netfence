//go:build linux

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" cgroup ../../bpf/filter_cgroup.c -- -I/usr/include/bpf -I/usr/include
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" tc ../../bpf/filter_tc.c -- -I/usr/include/bpf -I/usr/include
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -DRECORD_DNS_USE" cgroupRecording ../../bpf/filter_cgroup.c -- -I/usr/include/bpf -I/usr/include
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -DRECORD_DNS_USE" tcRecording ../../bpf/filter_tc.c -- -I/usr/include/bpf -I/usr/include

package filter

import (
	"errors"
	"fmt"
	"math"
	"net"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// IPv4LPMKey is the key structure for IPv4 LPM trie lookups
type IPv4LPMKey struct {
	Prefixlen uint32
	Addr      [4]byte
}

// IPv6LPMKey is the key structure for IPv6 LPM trie lookups
type IPv6LPMKey struct {
	Prefixlen uint32
	Addr      [16]byte
}

func ipv4CIDRToKey(cidr *net.IPNet) IPv4LPMKey {
	ones, _ := cidr.Mask.Size()
	ip := cidr.IP.To4()
	key := IPv4LPMKey{Prefixlen: uint32(ones)}
	copy(key.Addr[:], ip)
	return key
}

func ipv6CIDRToKey(cidr *net.IPNet) IPv6LPMKey {
	ones, _ := cidr.Mask.Size()
	ip := cidr.IP.To16()
	key := IPv6LPMKey{
		Prefixlen: uint32(ones),
	}
	copy(key.Addr[:], ip)
	return key
}

// ruleMapNames are the LPM rule maps whose capacity Options.MaxRuleEntries
// overrides. They must match the map names in bpf/filter_tc.c and
// bpf/filter_cgroup.c.
var ruleMapNames = []string{"allowed_ipv4", "denied_ipv4", "allowed_ipv6", "denied_ipv6"}

// dnsRuleMapNames are deliberately separate from ruleMapNames: exact
// DNS-derived host allows are regenerable and independently capacity-managed.
var dnsRuleMapNames = []string{"dns_allowed_ipv4", "dns_allowed_ipv6"}

// applyOptions applies load-time tuning to a BPF collection spec before load.
// It only resizes maps; program instructions are never modified.
func applyOptions(spec *ebpf.CollectionSpec, opts Options) error {
	if opts.MaxRuleEntries != 0 {
		for _, name := range ruleMapNames {
			m, ok := spec.Maps[name]
			if !ok {
				return fmt.Errorf("BPF spec missing rule map %s", name)
			}
			m.MaxEntries = opts.MaxRuleEntries
		}
	}
	if opts.MaxDNSRuleEntries != 0 {
		for _, name := range dnsRuleMapNames {
			m, ok := spec.Maps[name]
			if !ok {
				return fmt.Errorf("BPF spec missing DNS exact rule map %s", name)
			}
			m.MaxEntries = opts.MaxDNSRuleEntries
		}
	}
	return nil
}

type bpfExactDNSBackend struct {
	ipv4 *ebpf.Map
	ipv6 *ebpf.Map
}

// recordsDNSUse reports whether the program of an exact map records each host's
// last use in it.
func recordsDNSUse(exact *ebpf.Map) bool {
	return exact != nil && exact.ValueSize() == 8
}

// newRuleValue returns room for one value of a rule map.
func newRuleValue(rules *ebpf.Map) any {
	if recordsDNSUse(rules) {
		return new(uint64)
	}
	return new(uint8)
}

// dnsUseClock reads the clock with which the program records uses, in nanoseconds.
func dnsUseClock() (uint64, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_COARSE, &now); err != nil {
		return 0, fmt.Errorf("reading the monotonic clock: %w", err)
	}
	return uint64(now.Nano()), nil
}

type bpfProtectedRuleBackend struct {
	allowedIPv4 *ebpf.Map
	allowedIPv6 *ebpf.Map
	deniedIPv4  *ebpf.Map
	deniedIPv6  *ebpf.Map
	policyMode  *ebpf.Map
}

func (b bpfProtectedRuleBackend) mapFor(bucket protectedRuleBucket) (*ebpf.Map, error) {
	var m *ebpf.Map
	switch bucket {
	case protectedAllowedIPv4:
		m = b.allowedIPv4
	case protectedAllowedIPv6:
		m = b.allowedIPv6
	case protectedDeniedIPv4:
		m = b.deniedIPv4
	case protectedDeniedIPv6:
		m = b.deniedIPv6
	default:
		return nil, fmt.Errorf("unsupported protected rule bucket %d", bucket)
	}
	if m == nil {
		return nil, fmt.Errorf("%s map handle is closed", bucket)
	}
	return m, nil
}

// lpmBatchSize is the most keys one batch lookup copies out of the kernel.
const lpmBatchSize = 128

// lpmBatchLookup is a variable so tests can fail individual batch calls.
var lpmBatchLookup = (*ebpf.Map).BatchLookup

// readLPMKeys lists every key of an LPM map. Batch lookups need Linux 5.13 for
// LPM tries. On any batch error it discards the partial listing and walks the
// map one key at a time. The listing is complete only if nothing writes the map
// meanwhile; the kernel's walk can skip live keys while the trie changes.
func readLPMKeys[K, T any](m *ebpf.Map, convert func(K) T) ([]T, error) {
	if out, err := batchLPMKeys(m, convert); err == nil {
		return out, nil
	}
	var out []T
	var key K
	var value uint8
	iter := m.Iterate()
	for iter.Next(&key, &value) {
		out = append(out, convert(key))
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func batchLPMKeys[K, T any](m *ebpf.Map, convert func(K) T) ([]T, error) {
	size := min(m.MaxEntries(), lpmBatchSize)
	keys, values := make([]K, size), make([]uint8, size)
	var cursor ebpf.MapBatchCursor
	var out []T
	for {
		n, err := lpmBatchLookup(m, &cursor, keys, values, nil)
		done := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !done {
			return nil, err
		}
		for _, key := range keys[:n] {
			out = append(out, convert(key))
		}
		if done {
			return out, nil
		}
		if n == 0 || uint64(len(out)) > uint64(m.MaxEntries()) {
			return nil, fmt.Errorf("batch lookup did not reach the end of the map")
		}
	}
}

func (b bpfProtectedRuleBackend) keys(bucket protectedRuleBucket) ([]protectedRuleKey, error) {
	m, err := b.mapFor(bucket)
	if err != nil {
		return nil, err
	}
	if bucket == protectedAllowedIPv4 || bucket == protectedDeniedIPv4 {
		return readLPMKeys(m, func(raw IPv4LPMKey) protectedRuleKey {
			key := protectedRuleKey{bucket: bucket, prefixLen: raw.Prefixlen}
			copy(key.addr[:4], raw.Addr[:])
			return key
		})
	}
	return readLPMKeys(m, func(raw IPv6LPMKey) protectedRuleKey {
		return protectedRuleKey{bucket: bucket, prefixLen: raw.Prefixlen, addr: raw.Addr}
	})
}

func (b bpfProtectedRuleBackend) count(bucket protectedRuleBucket) (uint32, error) {
	keys, err := b.keys(bucket)
	if err != nil {
		return 0, err
	}
	if uint64(len(keys)) > math.MaxUint32 {
		return 0, fmt.Errorf("%s entry count overflows uint32", bucket)
	}
	return uint32(len(keys)), nil
}

func (b bpfProtectedRuleBackend) capacity(bucket protectedRuleBucket) (uint32, error) {
	m, err := b.mapFor(bucket)
	if err != nil {
		return 0, err
	}
	info, err := m.Info()
	if err != nil {
		return 0, err
	}
	return info.MaxEntries, nil
}

func (b bpfProtectedRuleBackend) put(key protectedRuleKey) error {
	m, err := b.mapFor(key.bucket)
	if err != nil {
		return err
	}
	if key.bucket == protectedAllowedIPv4 || key.bucket == protectedDeniedIPv4 {
		return m.Put(ipv4CIDRToKey(key.cidr()), uint8(1))
	}
	return m.Put(ipv6CIDRToKey(key.cidr()), uint8(1))
}

func (b bpfProtectedRuleBackend) delete(key protectedRuleKey) error {
	m, err := b.mapFor(key.bucket)
	if err != nil {
		return err
	}
	var deleteErr error
	if key.bucket == protectedAllowedIPv4 || key.bucket == protectedDeniedIPv4 {
		deleteErr = m.Delete(ipv4CIDRToKey(key.cidr()))
	} else {
		deleteErr = m.Delete(ipv6CIDRToKey(key.cidr()))
	}
	if deleteErr != nil && !errors.Is(deleteErr, ebpf.ErrKeyNotExist) {
		return deleteErr
	}
	return nil
}

func (b bpfProtectedRuleBackend) mode() (PolicyMode, error) {
	if b.policyMode == nil {
		return ModeDisabled, fmt.Errorf("policy mode map handle is closed")
	}
	var mode uint8
	if err := b.policyMode.Lookup(uint32(0), &mode); err != nil {
		return ModeDisabled, err
	}
	return PolicyMode(mode), nil
}

func (b bpfProtectedRuleBackend) setMode(mode PolicyMode) error {
	if b.policyMode == nil {
		return fmt.Errorf("policy mode map handle is closed")
	}
	return b.policyMode.Put(uint32(0), uint8(mode))
}

func (b bpfExactDNSBackend) mapFor(family exactIPFamily) (*ebpf.Map, error) {
	var m *ebpf.Map
	switch family {
	case exactIPv4:
		m = b.ipv4
	case exactIPv6:
		m = b.ipv6
	default:
		return nil, fmt.Errorf("unsupported exact IP family %d", family)
	}
	if m == nil {
		return nil, fmt.Errorf("DNS exact IPv%d map handle is closed", family)
	}
	return m, nil
}

func (b bpfExactDNSBackend) keys(family exactIPFamily) ([]exactIPKey, error) {
	m, err := b.mapFor(family)
	if err != nil {
		return nil, err
	}
	value := newRuleValue(m)
	var out []exactIPKey
	if family == exactIPv4 {
		var raw [4]byte
		iter := m.Iterate()
		for iter.Next(&raw, value) {
			var key exactIPKey
			key.family = exactIPv4
			copy(key.addr[:4], raw[:])
			out = append(out, key)
		}
		if err := iter.Err(); err != nil {
			return nil, err
		}
	} else {
		var raw [16]byte
		iter := m.Iterate()
		for iter.Next(&raw, value) {
			var key exactIPKey
			key.family = exactIPv6
			copy(key.addr[:], raw[:])
			out = append(out, key)
		}
		if err := iter.Err(); err != nil {
			return nil, err
		}
	}
	sortExactIPKeys(out)
	return out, nil
}

func (b bpfExactDNSBackend) capacity(family exactIPFamily) (uint32, error) {
	m, err := b.mapFor(family)
	if err != nil {
		return 0, err
	}
	info, err := m.Info()
	if err != nil {
		return 0, err
	}
	return info.MaxEntries, nil
}

func exactIPKeyForBPF(key exactIPKey) (any, error) {
	switch key.family {
	case exactIPv4:
		var raw [4]byte
		copy(raw[:], key.addr[:4])
		return raw, nil
	case exactIPv6:
		var raw [16]byte
		copy(raw[:], key.addr[:])
		return raw, nil
	default:
		return nil, fmt.Errorf("unsupported exact IP family %d", key.family)
	}
}

func (b bpfExactDNSBackend) put(key exactIPKey) error {
	m, err := b.mapFor(key.family)
	if err != nil {
		return err
	}
	raw, err := exactIPKeyForBPF(key)
	if err != nil {
		return err
	}
	if !recordsDNSUse(m) {
		return m.Put(raw, uint8(1))
	}
	now, err := dnsUseClock() // a new host counts as used
	if err != nil {
		return err
	}
	return m.Put(raw, now)
}

func (b bpfExactDNSBackend) delete(key exactIPKey) error {
	m, err := b.mapFor(key.family)
	if err != nil {
		return err
	}
	raw, err := exactIPKeyForBPF(key)
	if err != nil {
		return err
	}
	if err := m.Delete(raw); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

func sumPerCPUCounter(m *ebpf.Map, key uint32) (uint64, error) {
	var values []uint64
	if err := m.Lookup(key, &values); err != nil {
		return 0, err
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	return total, nil
}

func (b bpfExactDNSBackend) contains(key exactIPKey) (bool, error) {
	m, err := b.mapFor(key.family)
	if err != nil {
		return false, err
	}
	value := newRuleValue(m)
	if key.family == exactIPv4 {
		err = m.Lookup([4]byte(key.addr[:4]), value)
	} else {
		err = m.Lookup(key.addr, value)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	return err == nil, err
}
