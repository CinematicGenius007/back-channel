package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// UPnP-IGD client: SSDP discovery, device description XML fetch/parse, and SOAP
// AddPortMapping / GetExternalIPAddress / DeletePortMapping over hand-rolled HTTP/1.1
// (reusing readHTTPLine and readHTTPHeaders from http_min.go; no net/http).

const (
	upnpMaxSSDPPacket      = 4096
	upnpMaxDescBytes       = 256 << 10 // 256 KiB cap on device description XML
	upnpMaxSOAPBytes       = 64 << 10  // 64 KiB cap on SOAP responses
	upnpMaxXMLDepth        = 32
	upnpMaxServices        = 64
	upnpMaxCandidates      = 4
	upnpMaxSSDPDiscards    = 64
	upnpMaxChunks          = 4096
	upnpDefaultHTTPTimeout = 3 * time.Second
	upnpErrOnlyPermLeases  = 725
	upnpServiceWANIP2      = "urn:schemas-upnp-org:service:WANIPConnection:2"
	upnpServiceWANIP1      = "urn:schemas-upnp-org:service:WANIPConnection:1"
	upnpServiceWANPPP1     = "urn:schemas-upnp-org:service:WANPPPConnection:1"
)

var upnpSearchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	upnpServiceWANIP1,
}

var upnpAllowedServices = []string{
	upnpServiceWANIP2,
	upnpServiceWANIP1,
	upnpServiceWANPPP1,
}

func isAllowedUPnPService(s string) bool {
	for _, a := range upnpAllowedServices {
		if s == a {
			return true
		}
	}
	return false
}

// validateUPnPURL enforces that rawURL is a plain HTTP URL pointing directly to an IP
// literal matching allowedHost, with no userinfo, a valid port, and no CR/LF injection.
// Returns the parsed URL, normalized host IP, and TCP port.
func validateUPnPURL(rawURL string, allowedHost net.IP) (*url.URL, net.IP, int, error) {
	if allowedHost == nil {
		return nil, nil, 0, errors.New("missing allowed gateway host")
	}
	if strings.ContainsAny(rawURL, "\r\n\x00") {
		return nil, nil, 0, errors.New("UPnP URL contains control characters")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("invalid UPnP URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return nil, nil, 0, fmt.Errorf("disallowed UPnP URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, nil, 0, errors.New("UPnP URL must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return nil, nil, 0, errors.New("UPnP URL missing host")
	}
	hostIP := net.ParseIP(host)
	if hostIP == nil {
		return nil, nil, 0, fmt.Errorf("UPnP URL host %q is not an IP literal", host)
	}
	if !hostIP.Equal(allowedHost) {
		return nil, nil, 0, fmt.Errorf("UPnP URL host %s does not match responding gateway %s", hostIP.String(), allowedHost.String())
	}
	port := 80
	if pstr := u.Port(); pstr != "" {
		p, err := strconv.Atoi(pstr)
		if err != nil || p < 1 || p > 65535 {
			return nil, nil, 0, fmt.Errorf("invalid UPnP URL port %q", pstr)
		}
		port = p
	}
	target := u.RequestURI()
	if strings.ContainsRune(target, ' ') || hasUnsafeControlChar(target) {
		return nil, nil, 0, errors.New("UPnP URL path contains control characters")
	}
	return u, normalizeIPv4(hostIP), port, nil
}

func hasUnsafeControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// portmapHTTPDo performs a single HTTP/1.1 request over net.Conn with strict host
// pinning (no DNS lookups, no redirects, no Expect: 100-continue) and bounded reads.
func portmapHTTPDo(
	ctx context.Context,
	method, rawURL string,
	allowedHost net.IP,
	headers map[string]string,
	body []byte,
	maxResp int64,
	timeout time.Duration,
) (int, []byte, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	u, hostIP, port, err := validateUPnPURL(rawURL, allowedHost)
	if err != nil {
		return 0, nil, err
	}
	if hostIP == nil {
		return 0, nil, errors.New("UPnP URL host is not IPv4")
	}

	// Always bounded, even when the caller's context has a distant deadline.
	if timeout <= 0 {
		timeout = upnpDefaultHTTPTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialAddr := net.JoinHostPort(hostIP.String(), strconv.Itoa(port))
	var d net.Dialer
	conn, err := d.DialContext(reqCtx, "tcp", dialAddr)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()

	// Closing on expiry (not a conn deadline) means reqCtx.Err() is always set
	// by the time the blocked call returns.
	stop := context.AfterFunc(reqCtx, func() { _ = conn.Close() })
	defer stop()

	hostHeader := hostIP.String()
	if port != 80 {
		hostHeader = dialAddr
	}
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, u.RequestURI(), hostHeader)
	if len(headers) > 0 {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := headers[k]
			if strings.ContainsAny(k, "\r\n:") || hasUnsafeControlChar(k) || strings.ContainsAny(v, "\r\n") || hasUnsafeControlChar(v) {
				return 0, nil, fmt.Errorf("invalid HTTP header %q", k)
			}
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	if body != nil {
		fmt.Fprintf(&reqBuf, "Content-Length: %d\r\n", len(body))
	}
	reqBuf.WriteString("\r\n")
	if len(body) > 0 {
		reqBuf.Write(body)
	}

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		if reqCtx.Err() != nil {
			return 0, nil, reqCtx.Err()
		}
		return 0, nil, err
	}

	br := bufio.NewReaderSize(conn, 16<<10)
	readStatus := func() (int, error) {
		line, err := readHTTPLine(br, maxHTTPLine)
		if err != nil {
			return 0, err
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/1.") {
			return 0, fmt.Errorf("bad HTTP status line %q", strings.TrimSpace(line))
		}
		st, err := strconv.Atoi(f[1])
		if err != nil || st < 100 || st > 599 {
			return 0, fmt.Errorf("bad HTTP status code %q", f[1])
		}
		return st, nil
	}

	status, err := readStatus()
	if err != nil {
		if reqCtx.Err() != nil {
			return 0, nil, reqCtx.Err()
		}
		return 0, nil, err
	}
	if status == 100 {
		if _, err := readHTTPHeaders(br); err != nil {
			return 0, nil, err
		}
		status, err = readStatus()
		if err != nil {
			if reqCtx.Err() != nil {
				return 0, nil, reqCtx.Err()
			}
			return 0, nil, err
		}
	}

	hdr, err := readHTTPHeaders(br)
	if err != nil {
		if reqCtx.Err() != nil {
			return 0, nil, reqCtx.Err()
		}
		return 0, nil, err
	}

	var respBody []byte
	te := strings.ToLower(strings.TrimSpace(hdr["transfer-encoding"]))
	switch {
	case te != "" && te != "identity":
		if !strings.Contains(te, "chunked") {
			return 0, nil, fmt.Errorf("unsupported transfer-encoding %q", hdr["transfer-encoding"])
		}
		respBody, err = readChunkedBody(br, maxResp)
	case hdr["content-length"] != "":
		cl, perr := strconv.ParseInt(hdr["content-length"], 10, 64)
		if perr != nil || cl < 0 {
			return 0, nil, fmt.Errorf("invalid content-length %q", hdr["content-length"])
		}
		if cl > maxResp {
			return 0, nil, fmt.Errorf("HTTP response body too large (%d > %d)", cl, maxResp)
		}
		respBody = make([]byte, cl)
		_, err = io.ReadFull(br, respBody)
	default:
		respBody, err = io.ReadAll(io.LimitReader(br, maxResp+1))
		if err == nil && int64(len(respBody)) > maxResp {
			return 0, nil, fmt.Errorf("HTTP response body exceeds %d bytes", maxResp)
		}
	}
	if err != nil {
		if reqCtx.Err() != nil {
			return 0, nil, reqCtx.Err()
		}
		return 0, nil, err
	}
	return status, respBody, nil
}

func readChunkedBody(br *bufio.Reader, maxBytes int64) ([]byte, error) {
	var out bytes.Buffer
	var total int64
	for chunks := 0; chunks < upnpMaxChunks; chunks++ {
		line, err := readHTTPLine(br, maxHTTPLine)
		if err != nil {
			return nil, fmt.Errorf("chunked size line: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return nil, errors.New("empty chunk size")
		}
		sz, err := strconv.ParseInt(line, 16, 64)
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("invalid chunk size %q", line)
		}
		if sz == 0 {
			// Consume optional trailer headers and terminating CRLF.
			if _, err := readHTTPHeaders(br); err != nil {
				return nil, fmt.Errorf("chunked trailer: %w", err)
			}
			return out.Bytes(), nil
		}
		if sz > maxBytes-total {
			return nil, fmt.Errorf("chunked response exceeds %d bytes", maxBytes)
		}
		if _, err := io.CopyN(&out, br, sz); err != nil {
			return nil, fmt.Errorf("chunked body read: %w", err)
		}
		total += sz
		crlf, err := readHTTPLine(br, 4)
		if err != nil {
			return nil, fmt.Errorf("chunked terminator: %w", err)
		}
		if crlf != "\r\n" && crlf != "\n" {
			return nil, errors.New("malformed chunk terminator")
		}
	}
	return nil, errors.New("too many HTTP chunks")
}

// ---- SSDP discovery ---------------------------------------------------------

func buildSSDPMSearch(target string) []byte {
	return []byte(fmt.Sprintf(
		"M-SEARCH * HTTP/1.1\r\n"+
			"HOST: 239.255.255.250:1900\r\n"+
			"MAN: \"ssdp:discover\"\r\n"+
			"MX: 2\r\n"+
			"ST: %s\r\n\r\n",
		target,
	))
}

func parseSSDPLocation(pkt []byte) (string, error) {
	br := bufio.NewReader(bytes.NewReader(pkt))
	line, err := readHTTPLine(br, maxHTTPLine)
	if err != nil {
		return "", fmt.Errorf("malformed SSDP status line: %w", err)
	}
	f := strings.Fields(line)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/1.") || f[1] != "200" {
		return "", fmt.Errorf("unexpected SSDP status %q", strings.TrimSpace(line))
	}
	hdr, err := readHTTPHeaders(br)
	if err != nil {
		return "", fmt.Errorf("malformed SSDP headers: %w", err)
	}
	loc := strings.TrimSpace(hdr["location"])
	if loc == "" {
		return "", errors.New("SSDP response missing LOCATION header")
	}
	return loc, nil
}

type upnpServiceDesc struct {
	serviceType string
	controlURL  string
}

// parseUPnPDescription parses a UPnP device description XML document using a
// depth-bounded token loop so deeply nested XML cannot blow the stack.
func parseUPnPDescription(data []byte) (string, []upnpServiceDesc, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var urlBase string
	var services []upnpServiceDesc

	depth := 0
	inService := false
	serviceDepth := 0
	var cur upnpServiceDesc
	var curTag string
	var curText strings.Builder

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, fmt.Errorf("parse UPnP description XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > upnpMaxXMLDepth {
				return "", nil, fmt.Errorf("UPnP description XML exceeds max depth %d", upnpMaxXMLDepth)
			}
			local := t.Name.Local
			if !inService && depth == 2 && strings.EqualFold(local, "URLBase") {
				curTag = "URLBase"
				curText.Reset()
			} else if !inService && strings.EqualFold(local, "service") {
				inService = true
				serviceDepth = depth
				cur = upnpServiceDesc{}
			} else if inService && depth == serviceDepth+1 {
				if strings.EqualFold(local, "serviceType") {
					curTag = "serviceType"
					curText.Reset()
				} else if strings.EqualFold(local, "controlURL") {
					curTag = "controlURL"
					curText.Reset()
				}
			}
		case xml.CharData:
			if curTag != "" && curText.Len() < 4096 {
				curText.Write(t)
			}
		case xml.EndElement:
			if curTag != "" {
				val := strings.TrimSpace(curText.String())
				switch curTag {
				case "URLBase":
					if urlBase == "" {
						urlBase = val
					}
				case "serviceType":
					cur.serviceType = val
				case "controlURL":
					cur.controlURL = val
				}
				curTag = ""
				curText.Reset()
			}
			if inService && depth == serviceDepth {
				inService = false
				if cur.serviceType != "" && cur.controlURL != "" && len(services) < upnpMaxServices {
					services = append(services, cur)
				}
			}
			depth--
		}
	}
	return urlBase, services, nil
}

func resolveUPnPControlURL(location, urlBase, controlURL string, allowedHost net.IP) (string, error) {
	baseStr := location
	if urlBase != "" {
		if _, _, _, err := validateUPnPURL(urlBase, allowedHost); err != nil {
			return "", fmt.Errorf("URLBase rejected: %w", err)
		}
		baseStr = urlBase
	}
	base, _, _, err := validateUPnPURL(baseStr, allowedHost)
	if err != nil {
		return "", fmt.Errorf("base URL rejected: %w", err)
	}
	if strings.ContainsAny(controlURL, "\r\n\x00") {
		return "", errors.New("controlURL contains control characters")
	}
	ref, err := url.Parse(controlURL)
	if err != nil {
		return "", fmt.Errorf("invalid controlURL %q: %w", controlURL, err)
	}
	resolved := base.ResolveReference(ref).String()
	if _, _, _, err := validateUPnPURL(resolved, allowedHost); err != nil {
		return "", fmt.Errorf("controlURL rejected: %w", err)
	}
	return resolved, nil
}

func selectUPnPService(location, urlBase string, services []upnpServiceDesc, allowedHost net.IP) (controlURL, serviceType string, err error) {
	var lastErr error
	for _, want := range upnpAllowedServices {
		for _, svc := range services {
			if svc.serviceType != want {
				continue
			}
			u, rerr := resolveUPnPControlURL(location, urlBase, svc.controlURL, allowedHost)
			if rerr != nil {
				lastErr = rerr
				continue
			}
			return u, svc.serviceType, nil
		}
	}
	if lastErr != nil {
		return "", "", lastErr
	}
	return "", "", errors.New("no supported WANIPConnection/WANPPPConnection service in device description")
}

func ssdpRetrySchedule(timeout time.Duration) []time.Duration {
	if timeout <= 0 {
		return []time.Duration{750 * time.Millisecond, 1000 * time.Millisecond}
	}
	if timeout < 40*time.Millisecond {
		return []time.Duration{timeout}
	}
	a := timeout / 2
	return []time.Duration{a, timeout - a}
}

func discoverUPnP(ctx context.Context, gw net.IP, ssdpAddr string, timeout time.Duration) (controlURL, serviceType string, respondingGW net.IP, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	target, err := net.ResolveUDPAddr("udp4", ssdpAddr)
	if err != nil {
		return "", "", nil, fmt.Errorf("resolve SSDP addr %q: %w", ssdpAddr, err)
	}

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return "", "", nil, err
	}
	defer pc.Close()

	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()

	schedule := ssdpRetrySchedule(timeout)
	buf := make([]byte, upnpMaxSSDPPacket+1)
	seenLocations := map[string]bool{}
	candidatesTried := 0
	var lastErr error

	for _, wait := range schedule {
		if err := ctx.Err(); err != nil {
			return "", "", nil, err
		}
		deadline := time.Now().Add(wait)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
			deadline = ctxDL
		}
		if err := pc.SetWriteDeadline(deadline); err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return "", "", nil, cerr
			}
			return "", "", nil, err
		}
		for _, st := range upnpSearchTargets {
			if _, err := pc.WriteToUDP(buildSSDPMSearch(st), target); err != nil {
				if ctx.Err() != nil {
					return "", "", nil, ctx.Err()
				}
				return "", "", nil, fmt.Errorf("SSDP send: %w", err)
			}
		}

		discards := 0
		for {
			if err := ctx.Err(); err != nil {
				return "", "", nil, err
			}
			if !time.Now().Before(deadline) {
				break
			}
			if err := pc.SetReadDeadline(deadline); err != nil {
				if cerr := ctx.Err(); cerr != nil {
					return "", "", nil, cerr
				}
				return "", "", nil, err
			}
			n, src, rerr := pc.ReadFromUDP(buf)
			if rerr != nil {
				if ctx.Err() != nil {
					return "", "", nil, ctx.Err()
				}
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() {
					break
				}
				lastErr = rerr
				break
			}
			if src == nil {
				continue
			}
			srcIP := normalizeIPv4(src.IP)
			if srcIP == nil || srcIP.IsUnspecified() {
				continue
			}
			if !srcIP.Equal(gw) {
				lastErr = fmt.Errorf("SSDP response from %s ignored (want gateway %s)", srcIP.String(), gw.String())
				discards++
				if discards >= upnpMaxSSDPDiscards {
					break
				}
				continue
			}
			if n > upnpMaxSSDPPacket {
				lastErr = fmt.Errorf("SSDP response exceeds %d bytes", upnpMaxSSDPPacket)
				discards++
				if discards >= upnpMaxSSDPDiscards {
					break
				}
				continue
			}

			loc, perr := parseSSDPLocation(buf[:n])
			if perr != nil {
				lastErr = perr
				discards++
				if discards >= upnpMaxSSDPDiscards {
					break
				}
				continue
			}
			if _, _, _, verr := validateUPnPURL(loc, srcIP); verr != nil {
				lastErr = verr
				discards++
				if discards >= upnpMaxSSDPDiscards {
					break
				}
				continue
			}
			if seenLocations[loc] {
				continue
			}
			seenLocations[loc] = true
			candidatesTried++

			status, xmlBytes, herr := portmapHTTPDo(ctx, "GET", loc, srcIP, nil, nil, upnpMaxDescBytes, timeout)
			if herr != nil {
				lastErr = fmt.Errorf("fetch UPnP description: %w", herr)
			} else if status != 200 {
				lastErr = fmt.Errorf("fetch UPnP description: HTTP %d", status)
			} else {
				urlBase, svcs, xerr := parseUPnPDescription(xmlBytes)
				if xerr != nil {
					lastErr = xerr
				} else {
					ctrl, svcType, serr := selectUPnPService(loc, urlBase, svcs, srcIP)
					if serr == nil {
						return ctrl, svcType, srcIP, nil
					}
					lastErr = serr
				}
			}

			if candidatesTried >= upnpMaxCandidates {
				return "", "", nil, lastErr
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	if lastErr != nil {
		return "", "", nil, lastErr
	}
	return "", "", nil, errors.New("no UPnP-IGD gateway responded to SSDP")
}

// ---- SOAP builders & parsers ------------------------------------------------

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

type upnpFaultError struct {
	action string
	status int
	code   int
	desc   string
}

func (e *upnpFaultError) Error() string {
	if e.code != 0 && e.desc != "" {
		return fmt.Sprintf("UPnP %s failed: HTTP %d (code %d: %s)", e.action, e.status, e.code, e.desc)
	}
	if e.code != 0 {
		return fmt.Sprintf("UPnP %s failed: HTTP %d (code %d)", e.action, e.status, e.code)
	}
	if e.desc != "" {
		return fmt.Sprintf("UPnP %s failed: HTTP %d (%s)", e.action, e.status, e.desc)
	}
	return fmt.Sprintf("UPnP %s failed: HTTP %d", e.action, e.status)
}

// printableText strips control and format characters from router-supplied text
// before it reaches a terminal, and caps its length.
func printableText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func parseUPnPFault(data []byte) (code int, desc string) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	var curTag string
	var curText strings.Builder
	var faultStr string

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > upnpMaxXMLDepth {
				return code, desc
			}
			switch {
			case strings.EqualFold(t.Name.Local, "errorCode"):
				curTag = "errorCode"
				curText.Reset()
			case strings.EqualFold(t.Name.Local, "errorDescription"):
				curTag = "errorDescription"
				curText.Reset()
			case strings.EqualFold(t.Name.Local, "faultstring"):
				curTag = "faultstring"
				curText.Reset()
			}
		case xml.CharData:
			if curTag != "" && curText.Len() < 1024 {
				curText.Write(t)
			}
		case xml.EndElement:
			if curTag != "" {
				val := strings.TrimSpace(curText.String())
				switch curTag {
				case "errorCode":
					if v, err := strconv.Atoi(val); err == nil {
						code = v
					}
				case "errorDescription":
					if desc == "" {
						desc = val
					}
				case "faultstring":
					if faultStr == "" {
						faultStr = val
					}
				}
				curTag = ""
				curText.Reset()
			}
			depth--
		}
	}
	if desc == "" {
		desc = faultStr
	}
	return code, printableText(desc, 120)
}

func parseUPnPExternalIP(data []byte) (net.IP, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	capturing := false
	var text strings.Builder

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse GetExternalIPAddress XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > upnpMaxXMLDepth {
				return nil, fmt.Errorf("SOAP XML exceeds max depth %d", upnpMaxXMLDepth)
			}
			if strings.EqualFold(t.Name.Local, "NewExternalIPAddress") {
				capturing = true
				text.Reset()
			}
		case xml.CharData:
			if capturing && text.Len() < 128 {
				text.Write(t)
			}
		case xml.EndElement:
			if capturing {
				raw := strings.TrimSpace(text.String())
				ip := normalizeIPv4(net.ParseIP(raw))
				if !validExternalIP(ip) {
					return nil, fmt.Errorf("invalid UPnP external IP %q", raw)
				}
				return ip, nil
			}
			depth--
		}
	}
	return nil, errors.New("SOAP response missing NewExternalIPAddress")
}

func upnpSOAP(ctx context.Context, controlURL string, allowedHost net.IP, serviceType, action, innerXML string, timeout time.Duration) ([]byte, error) {
	if !isAllowedUPnPService(serviceType) {
		return nil, fmt.Errorf("unsupported UPnP service %q", serviceType)
	}
	envelope := fmt.Sprintf(
		`<?xml version="1.0" encoding="utf-8"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`+
			`<s:Body>%s</s:Body></s:Envelope>`,
		innerXML,
	)
	hdrs := map[string]string{
		"Content-Type": `text/xml; charset="utf-8"`,
		"SOAPACTION":   fmt.Sprintf(`"%s#%s"`, serviceType, action),
	}
	status, resp, err := portmapHTTPDo(ctx, "POST", controlURL, allowedHost, hdrs, []byte(envelope), upnpMaxSOAPBytes, timeout)
	if err != nil {
		return nil, fmt.Errorf("UPnP %s: %w", action, err)
	}
	if status != 200 {
		code, desc := parseUPnPFault(resp)
		return nil, &upnpFaultError{action: action, status: status, code: code, desc: desc}
	}
	return resp, nil
}

func upnpAddPortMapping(ctx context.Context, controlURL string, allowedHost net.IP, serviceType string, localIP net.IP, internalPort, extPort int, desc string, lifetimeSecs uint32, timeout time.Duration) (time.Duration, error) {
	send := func(lease uint32) error {
		inner := fmt.Sprintf(
			`<u:AddPortMapping xmlns:u="%s">`+
				`<NewRemoteHost></NewRemoteHost>`+
				`<NewExternalPort>%d</NewExternalPort>`+
				`<NewProtocol>TCP</NewProtocol>`+
				`<NewInternalPort>%d</NewInternalPort>`+
				`<NewInternalClient>%s</NewInternalClient>`+
				`<NewEnabled>1</NewEnabled>`+
				`<NewPortMappingDescription>%s</NewPortMappingDescription>`+
				`<NewLeaseDuration>%d</NewLeaseDuration>`+
				`</u:AddPortMapping>`,
			xmlEscape(serviceType),
			extPort,
			internalPort,
			xmlEscape(localIP.String()),
			xmlEscape(desc),
			lease,
		)
		_, err := upnpSOAP(ctx, controlURL, allowedHost, serviceType, "AddPortMapping", inner, timeout)
		return err
	}

	err := send(lifetimeSecs)
	if err != nil && lifetimeSecs != 0 {
		var fe *upnpFaultError
		if errors.As(err, &fe) && fe.code == upnpErrOnlyPermLeases {
			if err2 := send(0); err2 == nil {
				return 0, nil
			}
		}
		return 0, err
	}
	if err != nil {
		return 0, err
	}
	return time.Duration(lifetimeSecs) * time.Second, nil
}

func upnpGetExternalIP(ctx context.Context, controlURL string, allowedHost net.IP, serviceType string, timeout time.Duration) (net.IP, error) {
	inner := fmt.Sprintf(`<u:GetExternalIPAddress xmlns:u="%s"/>`, xmlEscape(serviceType))
	resp, err := upnpSOAP(ctx, controlURL, allowedHost, serviceType, "GetExternalIPAddress", inner, timeout)
	if err != nil {
		return nil, err
	}
	return parseUPnPExternalIP(resp)
}

func upnpDeletePortMapping(ctx context.Context, controlURL string, allowedHost net.IP, serviceType string, extPort int, timeout time.Duration) error {
	inner := fmt.Sprintf(
		`<u:DeletePortMapping xmlns:u="%s">`+
			`<NewRemoteHost></NewRemoteHost>`+
			`<NewExternalPort>%d</NewExternalPort>`+
			`<NewProtocol>TCP</NewProtocol>`+
			`</u:DeletePortMapping>`,
		xmlEscape(serviceType),
		extPort,
	)
	_, err := upnpSOAP(ctx, controlURL, allowedHost, serviceType, "DeletePortMapping", inner, timeout)
	return err
}

func mapPortUPnP(ctx context.Context, gw net.IP, ssdpAddr string, localIP net.IP, internalPort, reqExtPort int, lifetimeSecs uint32, desc string, timeout time.Duration) (portMapping, error) {
	controlURL, serviceType, respGW, err := discoverUPnP(ctx, gw, ssdpAddr, timeout)
	if err != nil {
		return portMapping{}, err
	}
	lip := localIP
	if lip == nil {
		lip, err = routeLocalIP(respGW, 80)
		if err != nil {
			return portMapping{}, fmt.Errorf("UPnP local IP: %w", err)
		}
	}

	granted, err := upnpAddPortMapping(ctx, controlURL, respGW, serviceType, lip, internalPort, reqExtPort, desc, lifetimeSecs, timeout)
	if err != nil {
		return portMapping{}, err
	}
	extIP, err := upnpGetExternalIP(ctx, controlURL, respGW, serviceType, timeout)
	if err != nil {
		// Remove the mapping just added, even if ctx is what failed.
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = upnpDeletePortMapping(cleanCtx, controlURL, respGW, serviceType, reqExtPort, time.Second)
		return portMapping{}, err
	}
	return portMapping{
		ExternalIP:     extIP,
		ExternalPort:   reqExtPort,
		InternalPort:   internalPort,
		Protocol:       "upnp",
		Lifetime:       granted,
		internalIP:     normalizeIPv4(lip),
		upnpControlURL: controlURL,
		upnpService:    serviceType,
		upnpGateway:    normalizeIPv4(respGW),
		description:    desc,
		timeout:        timeout,
	}, nil
}

func renewPortUPnP(ctx context.Context, m portMapping, lifetimeSecs uint32) (portMapping, error) {
	if m.upnpControlURL == "" || m.upnpService == "" || m.upnpGateway == nil || m.internalIP == nil {
		return portMapping{}, errors.New("upnp renew: missing UPnP mapping metadata")
	}
	extPort := m.ExternalPort
	if extPort == 0 {
		extPort = m.InternalPort
	}
	desc := m.description
	if desc == "" {
		desc = defaultPortmapDesc
	}
	granted, err := upnpAddPortMapping(ctx, m.upnpControlURL, m.upnpGateway, m.upnpService, m.internalIP, m.InternalPort, extPort, desc, lifetimeSecs, m.timeout)
	if err != nil {
		return portMapping{}, err
	}
	extIP, err := upnpGetExternalIP(ctx, m.upnpControlURL, m.upnpGateway, m.upnpService, m.timeout)
	if err != nil {
		return portMapping{}, err
	}
	out := m
	out.ExternalIP = extIP
	out.ExternalPort = extPort
	out.Lifetime = granted
	return out, nil
}

func unmapPortUPnP(ctx context.Context, m portMapping) error {
	if m.upnpControlURL == "" || m.upnpService == "" || m.upnpGateway == nil {
		return errors.New("upnp unmap: missing UPnP mapping metadata")
	}
	if m.ExternalPort < 1 || m.ExternalPort > 65535 {
		return fmt.Errorf("upnp unmap: invalid external port %d", m.ExternalPort)
	}
	return upnpDeletePortMapping(ctx, m.upnpControlURL, m.upnpGateway, m.upnpService, m.ExternalPort, m.timeout)
}
