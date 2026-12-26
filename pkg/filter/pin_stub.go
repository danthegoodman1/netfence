//go:build !linux

package filter

import "fmt"

// InspectPinnedSchema requires bpffs and is only meaningful on Linux.
func InspectPinnedSchema(string) (PinnedSchemaState, error) {
	return PinnedSchemaUncommitted, fmt.Errorf("pinned BPF schemas are only supported on linux")
}

func InspectStalePins(pinDir, _ string) (PinnedSchemaState, error) {
	return InspectPinnedSchema(pinDir)
}

func FindCgroup(uint64, string) (string, error) {
	return "", fmt.Errorf("cgroups are only supported on linux")
}

func PinnedCgroupID(string) (uint64, error) {
	return 0, fmt.Errorf("pinned BPF links are only supported on linux")
}
