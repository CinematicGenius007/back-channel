//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package main

import (
	"errors"
	"net"
)

func defaultGateway() (net.IP, error) {
	return nil, errors.New("default gateway discovery not supported on this platform")
}
