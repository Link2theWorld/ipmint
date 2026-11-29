// SPDX-License-Identifier: GPL-3.0-or-later

package netutil

import (
	"net"
	"syscall"
)

// bindControl pins the socket to a device with SO_BINDTODEVICE. Without the
// needed privilege the kernel answers EPERM; the caller has already bound the
// source address, so that case degrades to source-address routing.
func bindControl(ifi *net.Interface, _ bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifi.Name)
		}); err != nil {
			return err
		}
		if serr == syscall.EPERM {
			return nil
		}
		return serr
	}
}
