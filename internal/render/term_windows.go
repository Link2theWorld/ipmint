// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleMode       = kernel32.NewProc("SetConsoleMode")
	procSetConsoleOutputCP   = kernel32.NewProc("SetConsoleOutputCP")
	procGetConsoleScreenInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
)

const enableVirtualTerminalProcessing = 0x0004

// prepareTerminal switches the console to UTF-8 and enables ANSI escape
// processing. It reports whether colours can be used.
func prepareTerminal(f *os.File) bool {
	h := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return false
	}
	_, _, _ = procSetConsoleOutputCP.Call(65001)
	r, _, _ := procSetConsoleMode.Call(uintptr(h), uintptr(mode|enableVirtualTerminalProcessing))
	return r != 0
}

// terminalWidth returns the console width in columns, or 0 when unknown.
func terminalWidth(f *os.File) int {
	var info struct {
		SizeX, SizeY           int16
		CursorX, CursorY       int16
		Attributes             uint16
		Left, Top, Right, Bott int16
		MaxX, MaxY             int16
	}
	r, _, _ := procGetConsoleScreenInfo.Call(f.Fd(), uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 0
	}
	return int(info.Right-info.Left) + 1
}
