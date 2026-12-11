package main

// Automatic router port mapping (PCP, NAT-PMP, UPnP-IGD) and global IPv6 discovery.
// All wire protocols use Go's standard library only (no net/http, no third-party modules).
// Responses arrive from the LAN and are treated as untrusted: source addresses, nonces,
// sizes, XML nesting depth, and UPnP URLs are strictly validated.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"time"
)

const (
	defaultPortmapPort     = 5351
	defaultSSDPAddr        = "239.255.255.250:1900"
	defaultMappingLifetime = time.Hour
	defaultPortmapDesc     = "backchannel"

	maxUDPDiscardsPerAttempt = 32
)

// portMapping describes an active TCP port mapping on the LAN gateway,
// along with the private state needed to renew or delete it.
type portMapping struct {
	ExternalIP   net.IP
	ExternalPort int
	InternalPort int
	Protocol     string        // "pcp" | "nat-pmp" | "upnp"
	Lifetime     time.Duration // 0 means permanent (some UPnP routers allow nothing else)

	gateway        net.IP
	gatewayPort    int
	internalIP     net.IP
	pcpNonce       [12]byte
	upnpControlURL string
	upnpService    string
	upnpGateway    net.IP
	description    string
	timeout        time.Duration
}

// portmapOpts configures mapPort. Zero values select real network defaults;
// tests populate these fields to target loopback fakes.
type portmapOpts struct {
	Gateway      net.IP        // gateway IPv4; nil uses defaultGateway()
	GatewayPort  int           // PCP/NAT-PMP UDP port; 0 uses 5351
	SSDPAddr     string        // UPnP SSDP host:port; "" uses 239.255.255.250:1900
	LocalIP      net.IP        // internal client IPv4; nil detects route IP to gateway
	ExternalPort int           // requested external port; 0 uses internalPort
	Description  string        // UPnP mapping description; "" uses "backchannel"
	Timeout      time.Duration // per-method timeout cap; 0 uses protocol defaults
}

// mapPort creates a TCP port mapping on the LAN gateway, trying PCP (RFC 6887),
// then NAT-PMP (RFC 6886), then UPnP-IGD. If all three fail, the returned error
// states why each method failed.
func mapPort(ctx context.Context, internalPort int, lifetime time.Duration, opts portmapOpts) (portMapping, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return portMapping{}, err
	}
	if internalPort < 1 || internalPort > 65535 {
		return portMapping{}, fmt.Errorf("portmap: invalid internal port %d", internalPort)
	}
	if opts.ExternalPort < 0 || opts.ExternalPort > 65535 {
		return portMapping{}, fmt.Errorf("portmap: invalid external port %d", opts.ExternalPort)
	}
	if opts.GatewayPort < 0 || opts.GatewayPort > 65535 {
		return portMapping{}, fmt.Errorf("portmap: invalid gateway port %d", opts.GatewayPort)
	}

	reqExtPort := opts.ExternalPort
	if reqExtPort == 0 {
		reqExtPort = internalPort
	}
	gwPort := opts.GatewayPort
	if gwPort == 0 {
		gwPort = defaultPortmapPort
	}
	ssdpAddr := opts.SSDPAddr
	if ssdpAddr == "" {
		ssdpAddr = defaultSSDPAddr
	}
	desc := opts.Description
	if desc == "" {
		desc = defaultPortmapDesc
	}
	lifetimeSecs := clampLifetimeSeconds(lifetime)

	var gw net.IP
	var gwErr error
	if opts.Gateway != nil {
		gw = normalizeIPv4(opts.Gateway)
		if gw == nil || gw.IsUnspecified() {
			return portMapping{}, fmt.Errorf("portmap: invalid gateway IP %v", opts.Gateway)
		}
	} else {
		gw, gwErr = defaultGateway()
		if gwErr == nil {
			gw = normalizeIPv4(gw)
			if gw == nil || gw.IsUnspecified() {
				gwErr = errors.New("default gateway is not a valid IPv4 address")
				gw = nil
			}
		}
	}

	var localIP net.IP
	if opts.LocalIP != nil {
		localIP = normalizeIPv4(opts.LocalIP)
		if localIP == nil || localIP.IsUnspecified() {
			return portMapping{}, fmt.Errorf("portmap: invalid local IP %v", opts.LocalIP)
		}
	}

	var pcpErr, natpmpErr, upnpErr error

	// 1. PCP (RFC 6887)
	if gw == nil {
		pcpErr = fmt.Errorf("no gateway: %w", gwErr)
	} else {
		lip := localIP
		if lip == nil {
			var err error
			lip, err = routeLocalIP(gw, gwPort)
			if err != nil {
				pcpErr = fmt.Errorf("local IP: %w", err)
			}
		}
		if pcpErr == nil {
			m, err := mapPortPCP(ctx, gw, gwPort, lip, internalPort, reqExtPort, lifetimeSecs, opts.Timeout)
			if err == nil {
				return m, nil
			}
			pcpErr = err
		}
	}
	if err := ctx.Err(); err != nil {
		return portMapping{}, fmt.Errorf("port mapping failed: pcp: %v; nat-pmp: not tried; upnp: not tried: %w", pcpErr, err)
	}

	// 2. NAT-PMP (RFC 6886)
	if gw == nil {
		natpmpErr = fmt.Errorf("no gateway: %w", gwErr)
	} else {
		m, err := mapPortNATPMP(ctx, gw, gwPort, internalPort, reqExtPort, lifetimeSecs, opts.Timeout)
		if err == nil {
			return m, nil
		}
		natpmpErr = err
	}
	if err := ctx.Err(); err != nil {
		return portMapping{}, fmt.Errorf("port mapping failed: pcp: %v; nat-pmp: %v; upnp: not tried: %w", pcpErr, natpmpErr, err)
	}

	// 3. UPnP-IGD
	// Without a known gateway there is nothing to check SSDP replies against,
	// and any LAN host could pose as the router.
	if gw == nil {
		upnpErr = fmt.Errorf("no gateway: %w", gwErr)
	} else {
		m, err := mapPortUPnP(ctx, gw, ssdpAddr, localIP, internalPort, reqExtPort, lifetimeSecs, desc, opts.Timeout)
		if err == nil {
			return m, nil
		}
		upnpErr = err
	}
	if err := ctx.Err(); err != nil {
		return portMapping{}, fmt.Errorf("port mapping failed: pcp: %v; nat-pmp: %v; upnp: %v: %w", pcpErr, natpmpErr, upnpErr, err)
	}

	return portMapping{}, fmt.Errorf("port mapping failed: pcp: %v; nat-pmp: %v; upnp: %v", pcpErr, natpmpErr, upnpErr)
}

// renewPort renews an existing port mapping using the protocol and state stored in m.
func renewPort(ctx context.Context, m portMapping, lifetime time.Duration) (portMapping, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return portMapping{}, err
	}
	if m.InternalPort < 1 || m.InternalPort > 65535 {
		return portMapping{}, fmt.Errorf("renew: invalid internal port %d", m.InternalPort)
	}
	lifetimeSecs := clampLifetimeSeconds(lifetime)

	switch m.Protocol {
	case "pcp":
		return renewPortPCP(ctx, m, lifetimeSecs)
	case "nat-pmp":
		return renewPortNATPMP(ctx, m, lifetimeSecs)
	case "upnp":
		return renewPortUPnP(ctx, m, lifetimeSecs)
	default:
		return portMapping{}, fmt.Errorf("renew: unknown protocol %q", m.Protocol)
	}
}

// unmapPort removes an existing port mapping created by mapPort.
func unmapPort(ctx context.Context, m portMapping) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.InternalPort < 1 || m.InternalPort > 65535 {
		return fmt.Errorf("unmap: invalid internal port %d", m.InternalPort)
	}

	switch m.Protocol {
	case "pcp":
		return unmapPortPCP(ctx, m)
	case "nat-pmp":
		return unmapPortNATPMP(ctx, m)
	case "upnp":
		return unmapPortUPnP(ctx, m)
	default:
		return fmt.Errorf("unmap: unknown protocol %q", m.Protocol)
	}
}

func clampLifetimeSeconds(d time.Duration) uint32 {
	if d <= 0 {
		d = defaultMappingLifetime
	}
	secs := int64(d / time.Second)
	if secs < 1 {
		secs = 1
	}
	if secs > math.MaxUint32 {
		secs = math.MaxUint32
	}
	return uint32(secs)
}

func normalizeIPv4(ip net.IP) net.IP {
	v4 := ip.To4()
	if v4 == nil {
		return nil
	}
	out := make(net.IP, net.IPv4len)
	copy(out, v4)
	return out
}

// validExternalIP rejects addresses a router cannot sensibly report as its
// outside address. Private and CGNAT ranges pass: double NAT is real.
func validExternalIP(ip net.IP) bool {
	return ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() &&
		!ip.IsLinkLocalUnicast() && !ip.Equal(net.IPv4bcast)
}

// routeLocalIP asks the OS routing table which local IPv4 address reaches gw:port
// without sending any packets on the wire.
func routeLocalIP(gw net.IP, port int) (net.IP, error) {
	if port <= 0 {
		port = defaultPortmapPort
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: gw, Port: port})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP == nil {
		return nil, errors.New("could not determine local UDP address")
	}
	lip := normalizeIPv4(la.IP)
	if lip == nil || lip.IsUnspecified() {
		return nil, fmt.Errorf("invalid local IP %v", la.IP)
	}
	return lip, nil
}

// udpRetrySchedule computes bounded per-attempt timeouts for a UDP exchange.
func udpRetrySchedule(timeout time.Duration) []time.Duration {
	if timeout <= 0 {
		return []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
		}
	}
	if timeout < 45*time.Millisecond {
		return []time.Duration{timeout}
	}
	a := timeout / 4
	b := timeout / 3
	c := timeout - a - b
	return []time.Duration{a, b, c}
}

// udpExchange sends req to gw:gwPort over an unconnected UDP socket, retrying according
// to schedule. Replies from any source other than gw:gwPort or exceeding maxResp bytes
// are discarded. validate returns (retry=false, err=nil) on success, (retry=true, err)
// to discard and keep waiting, or (retry=false, err) to fail immediately.
func udpExchange(
	ctx context.Context,
	gw net.IP,
	gwPort int,
	req []byte,
	maxResp int,
	timeout time.Duration,
	validate func(resp []byte) (retry bool, err error),
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	// Close, not SetDeadline: the loop below sets new deadlines and would undo it.
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()

	target := &net.UDPAddr{IP: gw, Port: gwPort}
	schedule := udpRetrySchedule(timeout)
	buf := make([]byte, maxResp+1)
	var lastReject error

	for _, wait := range schedule {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(wait)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
			deadline = ctxDL
		}
		if err := pc.SetWriteDeadline(deadline); err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
			return nil, err
		}
		if _, err := pc.WriteToUDP(req, target); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}

		discards := 0
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !time.Now().Before(deadline) {
				break
			}
			if err := pc.SetReadDeadline(deadline); err != nil {
				if cerr := ctx.Err(); cerr != nil {
					return nil, cerr
				}
				return nil, err
			}
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				lastReject = err
				break
			}
			if src == nil || !src.IP.Equal(gw) || src.Port != gwPort {
				lastReject = fmt.Errorf("unexpected source %v (want %s:%d)", src, gw.String(), gwPort)
				discards++
				if discards >= maxUDPDiscardsPerAttempt {
					break
				}
				continue
			}
			if n > maxResp {
				lastReject = fmt.Errorf("response exceeds %d bytes", maxResp)
				discards++
				if discards >= maxUDPDiscardsPerAttempt {
					break
				}
				continue
			}
			retry, verr := validate(buf[:n])
			if verr == nil {
				out := make([]byte, n)
				copy(out, buf[:n])
				return out, nil
			}
			if !retry {
				return nil, verr
			}
			lastReject = verr
			discards++
			if discards >= maxUDPDiscardsPerAttempt {
				break
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lastReject != nil {
		return nil, lastReject
	}
	return nil, errors.New("timeout waiting for gateway response")
}

// ---- Global IPv6 discovery --------------------------------------------------

var (
	ipv6GlobalUnicastRange = mustParseCIDR("2000::/3")
	// Special-purpose blocks inside 2000::/3. Everything outside it (ULA,
	// link-local, multicast, mapped and translated forms) is already rejected.
	ipv6ExcludedRanges = []*net.IPNet{
		mustParseCIDR("2001::/23"),     // IETF protocol assignments (Teredo, benchmarking, ORCHID)
		mustParseCIDR("2001:db8::/32"), // documentation (RFC 3849)
		mustParseCIDR("2002::/16"),     // 6to4 (deprecated, RFC 7526)
		mustParseCIDR("3ffe::/16"),     // 6bone (returned, RFC 3701)
		mustParseCIDR("3fff::/20"),     // documentation (RFC 9637)
	}
)

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("portmap: bad CIDR " + s + ": " + err.Error())
	}
	return n
}

// isGlobalIPv6 reports whether ip is a globally routable IPv6 unicast address,
// excluding IPv4, IPv4-mapped/compatible, loopback, link-local, ULA, multicast,
// documentation, and deprecated ranges.
func isGlobalIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	ip16 := ip.To16()
	if len(ip16) != net.IPv6len {
		return false
	}
	if !ipv6GlobalUnicastRange.Contains(ip16) {
		return false
	}
	for _, r := range ipv6ExcludedRanges {
		if r.Contains(ip16) {
			return false
		}
	}
	return true
}

func filterGlobalIPv6(addrs []net.Addr) []net.IP {
	var out []net.IP
	seen := map[string]bool{}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		if !isGlobalIPv6(ip) {
			continue
		}
		ip16 := make(net.IP, net.IPv6len)
		copy(ip16, ip.To16())
		k := ip16.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, ip16)
		}
	}
	return out
}

// globalIPv6 returns this host's global unicast IPv6 addresses on active non-loopback
// interfaces, excluding link-local, ULA, loopback, documentation, and deprecated ranges.
func globalIPv6() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var all []net.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		all = append(all, addrs...)
	}
	return filterGlobalIPv6(all)
}
