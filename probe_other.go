//go:build !linux || !cgo

package main

import (
	"net"
	"strconv"
	"time"
)

func probeConnect(ip string, port int) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err == nil {
		_ = conn.Close()
	}
}
