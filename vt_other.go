//go:build !windows

package main

func enableWindowsVT() {
	// На платформах, отличных от Windows (Linux, macOS), виртуальный терминал ANSI поддерживается по умолчанию.
}
