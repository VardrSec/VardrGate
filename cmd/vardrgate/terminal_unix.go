//go:build !windows

package main

import "github.com/mattn/go-isatty"

func supportsTerminalColor(fd uintptr) bool {
	return isatty.IsTerminal(fd)
}
