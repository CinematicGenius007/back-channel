package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Pure routing-table parsers for Linux, macOS/BSD, and Windows. Kept outside
// OS build tags so every parser compiles and is unit-tested on all platforms.

const (
	linuxRTFUp      = 0x0001
	linuxRTFGateway = 0x0002
)

func parseLinuxProcRoute(data string) (net.IP, error) {
	return parseLinuxProcRouteOrder(data, binary.NativeEndian)
}

func parseLinuxProcRouteOrder(data string, order binary.ByteOrder) (net.IP, error) {
	var best net.IP
	bestMetric := 0
	found := false

	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[0] == "Iface" {
			continue
		}
		dest, err := strconv.ParseUint(fields[1], 16, 32)
		if err != nil || dest != 0 {
			continue
		}
		mask, err := strconv.ParseUint(fields[7], 16, 32)
		if err != nil || mask != 0 {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&(linuxRTFUp|linuxRTFGateway)) != (linuxRTFUp|linuxRTFGateway) {
			continue
		}
		gwVal, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gwVal == 0 {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil || metric < 0 {
			continue
		}
		var b [4]byte
		order.PutUint32(b[:], uint32(gwVal))
		ip := normalizeIPv4(net.IPv4(b[0], b[1], b[2], b[3]))
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		if !found || metric < bestMetric {
			best = ip
			bestMetric = metric
			found = true
		}
	}
	if !found {
		return nil, errors.New("no IPv4 default gateway found in /proc/net/route")
	}
	return best, nil
}

func parseBSDRouteGet(data string) (net.IP, error) {
	for _, line := range strings.Split(data, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "gateway") {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) == 0 {
			return nil, errors.New("empty gateway line in route output")
		}
		raw := fields[0]
		ip := normalizeIPv4(net.ParseIP(raw))
		if ip == nil || ip.IsUnspecified() {
			return nil, fmt.Errorf("default gateway %q is not an IPv4 address", raw)
		}
		return ip, nil
	}
	return nil, errors.New("no default gateway found in route output")
}

func parseWindowsRoutePrint(data string) (net.IP, error) {
	var best net.IP
	bestMetric := 0
	found := false

	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		// Active IPv4 routes have 5 columns:
		// Destination  Netmask  Gateway  Interface  Metric
		// Persistent routes have 4 columns and are naturally skipped.
		if len(fields) != 5 {
			continue
		}
		if fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		gw := normalizeIPv4(net.ParseIP(fields[2]))
		if gw == nil || gw.IsUnspecified() {
			continue
		}
		if normalizeIPv4(net.ParseIP(fields[3])) == nil {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil || metric < 0 {
			continue
		}
		if !found || metric < bestMetric {
			best = gw
			bestMetric = metric
			found = true
		}
	}
	if !found {
		return nil, errors.New("no IPv4 default gateway found in route print output")
	}
	return best, nil
}
