// Package ifindex resolves a network interface name to its kernel index.
package ifindex

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

var (
	errInvalidName = errors.New("invalid network interface name")
	errNotFound    = errors.New("no such network interface")
)

// ByName returns the index of the interface whose primary name is name, in
// the calling thread's network namespace. Its cost is independent of how many
// links the host has.
//
// A present interface resolves without the kernel's RTNL lock, which link
// changes and TCX attaches hold for milliseconds, so callers may hold daemon
// locks. If that match fails, RTM_GETLINK decides: the kernel serializes it
// with link changes.
//
// Failures match net.InterfaceByName. Callers treat "no such network
// interface" as proof of absence and may delete pinned enforcement state, so
// ByName reports it only when the kernel answers that no interface has the
// name. Every other failure keeps its cause for errors.Is.
func ByName(name string) (int, error) {
	index, err := lookup(name, matchPrimaryName, requestLink)
	if err != nil {
		return 0, &net.OpError{Op: "route", Net: "ip+net", Err: err}
	}
	return index, nil
}

func lookup(name string, match func(string) (int, bool), request func(string) ([][]byte, error)) (int, error) {
	if name == "" {
		return 0, errInvalidName
	}
	if len(name) >= unix.IFNAMSIZ {
		// The kernel cannot give an interface a primary name this long.
		return 0, errNotFound
	}
	if index, ok := match(name); ok {
		return index, nil
	}
	replies, err := request(name)
	if errors.Is(err, unix.ENODEV) {
		return 0, errNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("requesting link: %w", err)
	}
	if len(replies) != 1 || len(replies[0]) < unix.SizeofIfInfomsg {
		return 0, fmt.Errorf("requesting link: malformed reply with %d messages", len(replies))
	}
	attrs, err := nl.ParseRouteAttr(replies[0][unix.SizeofIfInfomsg:])
	if err != nil {
		return 0, fmt.Errorf("parsing link attributes: %w", err)
	}
	for _, attr := range attrs {
		if attr.Attr.Type != unix.IFLA_IFNAME {
			continue
		}
		if unix.ByteSliceToString(attr.Value) != name {
			// The kernel also matches alternative names.
			return 0, errNotFound
		}
		return int(nl.DeserializeIfInfomsg(replies[0]).Index), nil
	}
	return 0, errors.New("parsing link attributes: reply has no interface name")
}

// matchPrimaryName binds an unused socket to the named device and reads back
// the device's index and primary name. The kernel resolves both under RCU.
// SIOCGIFINDEX would also avoid RTNL, but for a missing name it asks the
// kernel to load a module of that name.
func matchPrimaryName(name string) (int, bool) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, false
	}
	defer unix.Close(fd)
	if err := unix.BindToDevice(fd, name); err != nil {
		return 0, false
	}
	index, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
	if err != nil || index <= 0 {
		return 0, false
	}
	primary, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	return index, err == nil && primary == name
}

func requestLink(name string) ([][]byte, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, 0)
	req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	req.AddData(nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)))
	return req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
}
