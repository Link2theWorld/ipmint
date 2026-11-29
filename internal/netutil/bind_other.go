// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux && !darwin && !windows

package netutil

import (
	"net"
	"syscall"
)

// bindControl is a no-op on platforms without a device-binding socket option;
// the source address set by the caller still steers routing.
func bindControl(_ *net.Interface, _ bool) func(string, string, syscall.RawConn) error {
	return nil
}
