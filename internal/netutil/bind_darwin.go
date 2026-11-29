// SPDX-License-Identifier: GPL-3.0-or-later

package netutil

import (
	"net"
	"syscall"
)

const (
	darwinIPBoundIF   = 25  // IP_BOUND_IF
	darwinIPv6BoundIF = 125 // IPV6_BOUND_IF
)

// bindControl pins the socket to an interface index with IP(V6)_BOUND_IF.
func bindControl(ifi *net.Interface, v6 bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if v6 {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, darwinIPv6BoundIF, ifi.Index)
			} else {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIF, ifi.Index)
			}
		}); err != nil {
			return err
		}
		return serr
	}
}
