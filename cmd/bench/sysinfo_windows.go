//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func detectCPUAndRAM() (cpuModel, ramGB string) {
	cpuModel = "unknown"
	ramGB = "unknown"

	if out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-ItemProperty 'HKLM:\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0').ProcessorNameString").Output(); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			cpuModel = s
		}
	}

	k32 := syscall.NewLazyDLL("kernel32.dll")
	proc := k32.NewProc("GlobalMemoryStatusEx")
	var mem memoryStatusEx
	mem.dwLength = uint32(unsafe.Sizeof(mem))
	if r1, _, _ := proc.Call(uintptr(unsafe.Pointer(&mem))); r1 != 0 && mem.ullTotalPhys > 0 {
		gb := float64(mem.ullTotalPhys) / (1024 * 1024 * 1024)
		ramGB = fmt.Sprintf("%.1f GB", gb)
	}
	return cpuModel, ramGB
}
