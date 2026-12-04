//go:build linux

package main

import (
	"fmt"
	"io"
	"net"
	"os"
)

const maxProcNetRouteBytes = 1 << 20

func defaultGateway() (net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("open /proc/net/route: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxProcNetRouteBytes))
	if err != nil {
		return nil, fmt.Errorf("read /proc/net/route: %w", err)
	}
	return parseLinuxProcRoute(string(data))
}
