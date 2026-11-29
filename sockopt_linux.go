//go:build linux

package main

import (
	"net"
	"syscall"
)

const (
	linuxTCPNotSentLowat     = 25     // TCP_NOTSENT_LOWAT (Linux 3.12+)
	tcpNotSentLowatThreshold = 131072 // 128 KiB: preserves full BBR cwnd throughput while capping unsent sk_wmem_queued bufferbloat
)

func applyPlatformTCPSockopts(tc *net.TCPConn) {
	if tc == nil {
		return
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotSentLowat, tcpNotSentLowatThreshold)
	})
}
