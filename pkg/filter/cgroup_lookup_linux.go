//go:build linux

package filter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const cgroupMount = "/sys/fs/cgroup"

// FindCgroup asks the kernel for the cgroup with this ID and returns its real
// path. The error wraps ErrCgroupGone only if the kernel confirms that the
// cgroup was deleted. After any other error the cgroup may still exist.
//
// The lookup needs CAP_DAC_READ_SEARCH and an open cgroup v2 directory. It uses
// the nearest existing directory of near, or /sys/fs/cgroup.
func FindCgroup(id uint64, near string) (string, error) {
	dir, err := openCgroupDir(near)
	if err != nil {
		return "", fmt.Errorf("looking up cgroup %d: %w", id, err)
	}
	defer unix.Close(dir)
	// The kernel also returns ESTALE when it cannot look up IDs here. Finding
	// the root cgroup, which always exists, rules that out.
	const rootCgroupID = 1
	root, err := openCgroupID(dir, rootCgroupID)
	if err != nil {
		return "", fmt.Errorf("looking up cgroups by ID: %w", err)
	}
	_ = unix.Close(root)
	cgroup, err := openCgroupID(dir, id)
	if errors.Is(err, unix.ESTALE) {
		return "", fmt.Errorf("cgroup %d: %w", id, ErrCgroupGone)
	}
	if err != nil {
		return "", fmt.Errorf("looking up cgroup %d: %w", id, err)
	}
	defer unix.Close(cgroup)
	if deleted, err := cgroupDeleted(cgroup); err != nil {
		return "", fmt.Errorf("looking up cgroup %d: %w", id, err)
	} else if deleted {
		return "", fmt.Errorf("cgroup %d: %w", id, ErrCgroupGone)
	}
	path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", cgroup))
	if err != nil {
		return "", fmt.Errorf("reading the path of cgroup %d: %w", id, err)
	}
	return path, nil
}

// cgroupDeleted reports whether the open cgroup was deleted. Kernels before 6.1
// still find a deleted cgroup by ID while something refers to it, such as cached
// memory. Every live cgroup has a cgroup.procs file, and rmdir removes it.
func cgroupDeleted(dir int) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dir, "cgroup.procs", &st, 0)
	if errors.Is(err, unix.ENOENT) {
		return true, nil
	}
	return false, err
}

func openCgroupDir(near string) (int, error) {
	dir := filepath.Dir(near)
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	for errors.Is(err, unix.ENOENT) && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		fd, err = unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	if err == nil && isCgroup2(fd) {
		return fd, nil
	}
	if err == nil {
		_ = unix.Close(fd)
	}
	fd, err = unix.Open(cgroupMount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if !isCgroup2(fd) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("neither %s nor %s is on a cgroup v2 filesystem", dir, cgroupMount)
	}
	return fd, nil
}

func isCgroup2(fd int) bool {
	var st unix.Statfs_t
	return unix.Fstatfs(fd, &st) == nil && st.Type == unix.CGROUP2_SUPER_MAGIC
}

// openCgroupID leaves out O_DIRECTORY, so that the kernel requires
// CAP_DAC_READ_SEARCH. With that flag, a less privileged caller could get ESTALE
// for a live cgroup.
func openCgroupID(dir int, id uint64) (int, error) {
	const fileidKernfs = 0xfe // FILEID_KERNFS: the handle holds the cgroup ID
	handle := unix.NewFileHandle(fileidKernfs, binary.LittleEndian.AppendUint64(nil, id))
	return unix.OpenByHandleAt(dir, handle, unix.O_PATH|unix.O_CLOEXEC)
}

// PinnedCgroupID returns the ID in the cgroup links pinned in pinDir. It returns
// 0 if the kernel has detached them, or if pinDir holds no cgroup link.
func PinnedCgroupID(pinDir string) (uint64, error) {
	l, present, err := loadOptionalPinnedLink(pinDir, pinLinkConnect4)
	if err != nil || !present {
		return 0, err
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil {
		return 0, fmt.Errorf("reading pinned link %s info: %w", pinLinkConnect4, err)
	}
	if info.Cgroup() == nil {
		return 0, fmt.Errorf("%w: pinned link %s has no cgroup link info", ErrPinnedSchemaIncompatible, pinLinkConnect4)
	}
	return info.Cgroup().CgroupId, nil
}
