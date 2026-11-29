// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux && !darwin && !windows

package render

import "os"

func prepareTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func terminalWidth(_ *os.File) int { return 0 }
