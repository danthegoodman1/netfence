//go:build linux

package daemon

import (
	"encoding/binary"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/danthegoodman1/netfence/internal/ifindex"
	apiv1 "github.com/danthegoodman1/netfence/v1"
)

// currentTargetIdentity returns the kernel object identity an attachment
// binds to, rather than the user-facing name/path that may later be reused.
func currentTargetIdentity(attachType apiv1.AttachmentType, target string) (uint64, error) {
	switch attachType {
	case apiv1.AttachmentType_ATTACHMENT_TYPE_TC:
		return currentInterfaceIdentity(target)
	case apiv1.AttachmentType_ATTACHMENT_TYPE_CGROUP:
		return currentCgroupIdentity(target)
	default:
		return 0, fmt.Errorf("unsupported attachment type: %s", attachType)
	}
}

func currentInterfaceIdentity(name string) (uint64, error) {
	index, err := ifindex.ByName(name)
	if err != nil {
		return 0, err
	}
	return uint64(index), nil
}

// currentCgroupIdentity deliberately mirrors pkg/filter's pin validation:
// on cgroup v2 the name_to_handle_at payload is the cgroup id reported by a
// bpf_link, with the kernfs inode as the equivalent fallback.
func currentCgroupIdentity(path string) (uint64, error) {
	return cgroupIdentityAt(unix.AT_FDCWD, path, unix.AT_SYMLINK_FOLLOW)
}

// openCgroup opens the cgroup at path once and returns its real path and ID.
// The caller attaches through fdPath, so that the filter, the ID and the stored
// path belong to one cgroup even if path changes in the meantime.
func openCgroup(path string) (dir *os.File, realPath string, identity uint64, err error) {
	dir, err = os.Open(path)
	if err != nil {
		return nil, "", 0, err
	}
	defer func() {
		if err != nil {
			_ = dir.Close()
			dir = nil
		}
	}()
	if realPath, err = os.Readlink(fdPath(dir)); err != nil {
		return dir, "", 0, err
	}
	identity, err = cgroupIdentityAt(int(dir.Fd()), "", unix.AT_EMPTY_PATH)
	return dir, realPath, identity, err
}

func cgroupIdentityAt(dirfd int, path string, flags int) (uint64, error) {
	handle, _, err := unix.NameToHandleAt(dirfd, path, flags)
	if err == nil {
		if b := handle.Bytes(); len(b) >= 8 {
			return binary.LittleEndian.Uint64(b[:8]), nil
		}
	}
	var st unix.Stat_t
	if statErr := unix.Fstatat(dirfd, path, &st, flags&unix.AT_EMPTY_PATH); statErr != nil {
		return 0, fmt.Errorf("resolving cgroup identity of %s: name_to_handle_at: %v, stat: %w", path, err, statErr)
	}
	return st.Ino, nil
}
