//go:build windows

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
	out, err := exec.CommandContext(ctx, "route", "print", "-4").Output()
	if err != nil {
		return nil, fmt.Errorf("route print -4: %w", err)
	}
	return parseWindowsRoutePrint(string(out))
}
