//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

func enableWindowsVT() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	setConsoleMode := kernel32.NewProc("SetConsoleMode")
	getConsoleMode := kernel32.NewProc("GetConsoleMode")

	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stderr.Fd()} {
		var mode uint32
		r, _, _ := getConsoleMode.Call(fd, uintptr(unsafe.Pointer(&mode)))
		if r != 0 {
			const enableVirtualTerminalProcessing = 0x0004
			_, _, _ = setConsoleMode.Call(fd, uintptr(mode|enableVirtualTerminalProcessing))
		}
	}
}
