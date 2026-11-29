// SPDX-License-Identifier: GPL-3.0-or-later

package netutil

import (
	"math/bits"
	"net"
	"syscall"
)

const (
	winIPProtoIP   = 0
	winIPProtoIPv6 = 41
	winUnicastIF   = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF share the value
)

// bindControl selects the outgoing interface with IP(V6)_UNICAST_IF. The IPv4
// option expects the index in network byte order, the IPv6 one in host order.
func bindControl(ifi *net.Interface, v6 bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			h := syscall.Handle(fd)
			if v6 {
				serr = syscall.SetsockoptInt(h, winIPProtoIPv6, winUnicastIF, ifi.Index)
			} else {
				idx := int(int32(bits.ReverseBytes32(uint32(ifi.Index))))
				serr = syscall.SetsockoptInt(h, winIPProtoIP, winUnicastIF, idx)
			}
		}); err != nil {
			return err
		}
		return serr
	}
}
