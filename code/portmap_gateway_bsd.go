//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"time"
)

func defaultGateway() (net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return nil, fmt.Errorf("route -n get default: %w", err)
	}
	return parseBSDRouteGet(string(out))
}
