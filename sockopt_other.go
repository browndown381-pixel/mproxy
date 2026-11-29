//go:build !linux

package main

import "net"

func applyPlatformTCPSockopts(_ *net.TCPConn) {}
