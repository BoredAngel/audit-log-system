//go:build !windows

package main

func detectCPUAndRAM() (cpuModel, ramGB string) {
	return "unknown", "unknown"
}
