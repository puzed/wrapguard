//go:build !linux || (!amd64 && !arm64)

package main

import (
	"net/netip"
	"os/exec"
	"runtime"
)

type leakGuard struct {
	tunnel    *Tunnel
	socksPort int
	dnsPort   int
	canDup    bool
	onListen  func(pid int, addr netip.AddrPort)
}

func maybeRunGuardExec() {}

func startGuarded(cmd *exec.Cmd, _ string, _ *leakGuard) (bool, string, error) {
	return false, "not available on " + runtime.GOOS + "/" + runtime.GOARCH, cmd.Start()
}
