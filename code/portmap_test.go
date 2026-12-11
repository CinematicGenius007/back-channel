package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// All tests below run exclusively against fake UDP/TCP servers on 127.0.0.1.
// No test sends packets to the real router or multicast addresses.

func startUDPServer(t *testing.T, handler func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte)) (*net.UDPConn, int) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		for {
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			handler(pc, src, pkt)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc, pc.LocalAddr().(*net.UDPAddr).Port
}

func startRawTCPServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func startFakeHTTPServer(t *testing.T, handler func(req *httpReq, body []byte, w io.Writer)) string {
	t.Helper()
	return startRawTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(conn)
		req, err := readRequest(br)
		if err != nil {
			return
		}
		var body []byte
		if req.length > 0 {
			body, err = io.ReadAll(req.body)
			if err != nil {
				return
			}
		}
		handler(req, body, conn)
	})
}

func makePCPMapReply(nonce []byte, result byte, lifetimeSecs uint32, internalPort, extPort int, extIP net.IP) []byte {
	resp := make([]byte, pcpMapPacketLen)
	resp[0] = pcpVersion
	resp[1] = pcpResponseFlag | pcpOpcodeMap
	resp[3] = result
	binary.BigEndian.PutUint32(resp[4:8], lifetimeSecs)
	binary.BigEndian.PutUint32(resp[8:12], 12345) // epoch
	copy(resp[24:36], nonce)
	resp[36] = pcpProtoTCP
	binary.BigEndian.PutUint16(resp[40:42], uint16(internalPort))
	binary.BigEndian.PutUint16(resp[42:44], uint16(extPort))
	ip16 := pcpEncodeIP(extIP)
	copy(resp[44:60], ip16[:])
	return resp
}

func makeNATPMPExtAddrReply(result uint16, extIP net.IP) []byte {
	resp := make([]byte, natpmpExtAddrRespLen)
	resp[0] = natpmpVersion
	resp[1] = natpmpResponseFlag | natpmpOpcodeExtAddr
	binary.BigEndian.PutUint16(resp[2:4], result)
	binary.BigEndian.PutUint32(resp[4:8], 42)
	copy(resp[8:12], extIP.To4())
	return resp
}

func makeNATPMPMapReply(result uint16, internalPort, extPort int, lifetimeSecs uint32) []byte {
	resp := make([]byte, natpmpMapRespLen)
	resp[0] = natpmpVersion
	resp[1] = natpmpResponseFlag | natpmpOpcodeMapTCP
	binary.BigEndian.PutUint16(resp[2:4], result)
	binary.BigEndian.PutUint32(resp[4:8], 42)
	binary.BigEndian.PutUint16(resp[8:10], uint16(internalPort))
	binary.BigEndian.PutUint16(resp[10:12], uint16(extPort))
	binary.BigEndian.PutUint32(resp[12:16], lifetimeSecs)
	return resp
}

func TestPortmapPCPMapRenewUnmap(t *testing.T) {
	var mu sync.Mutex
	var reqs [][]byte

	_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
		mu.Lock()
		reqs = append(reqs, pkt)
		mu.Unlock()

		if len(pkt) != pcpMapPacketLen || pkt[0] != pcpVersion || pkt[1] != pcpOpcodeMap {
			t.Errorf("unexpected PCP request: len=%d", len(pkt))
			return
		}
		life := binary.BigEndian.Uint32(pkt[4:8])
		intPort := int(binary.BigEndian.Uint16(pkt[40:42]))
		nonce := pkt[24:36]

		if life == 0 {
			resp := makePCPMapReply(nonce, pcpResultSuccess, 0, intPort, 0, net.IPv4zero)
			_, _ = pc.WriteToUDP(resp, src)
			return
		}
		resp := makePCPMapReply(nonce, pcpResultSuccess, 1800, intPort, 47777, net.IPv4(203, 0, 113, 10))
		_, _ = pc.WriteToUDP(resp, src)
	})
	_, deadSSDP := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})

	ctx := context.Background()
	m, err := mapPort(ctx, 7777, time.Hour, portmapOpts{
		Gateway:     net.IPv4(127, 0, 0, 1),
		GatewayPort: gwPort,
		SSDPAddr:    fmt.Sprintf("127.0.0.1:%d", deadSSDP),
		Timeout:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("mapPort PCP failed: %v", err)
	}
	if m.Protocol != "pcp" {
		t.Fatalf("protocol = %q, want pcp", m.Protocol)
	}
	if !m.ExternalIP.Equal(net.IPv4(203, 0, 113, 10)) {
		t.Fatalf("external IP = %v, want 203.0.113.10", m.ExternalIP)
	}
	if m.ExternalPort != 47777 || m.InternalPort != 7777 {
		t.Fatalf("ports = ext:%d int:%d, want 47777/7777", m.ExternalPort, m.InternalPort)
	}
	if m.Lifetime != 1800*time.Second {
		t.Fatalf("lifetime = %v, want 30m", m.Lifetime)
	}

	m2, err := renewPort(ctx, m, 2*time.Hour)
	if err != nil {
		t.Fatalf("renewPort PCP failed: %v", err)
	}
	if m2.ExternalPort != 47777 || !m2.ExternalIP.Equal(net.IPv4(203, 0, 113, 10)) {
		t.Fatalf("renewed mapping unexpected: %+v", m2)
	}

	if err := unmapPort(ctx, m2); err != nil {
		t.Fatalf("unmapPort PCP failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 3 {
		t.Fatalf("expected 3 PCP requests (map, renew, unmap), got %d", len(reqs))
	}
	// Nonce must stay identical across map, renew, and delete.
	n0, n1, n2 := reqs[0][24:36], reqs[1][24:36], reqs[2][24:36]
	if !bytes.Equal(n0, n1) || !bytes.Equal(n0, n2) {
		t.Fatalf("PCP nonce was not preserved across renew/unmap")
	}
	// Renew suggests the assigned external port and IP.
	if got := binary.BigEndian.Uint16(reqs[1][42:44]); got != 47777 {
		t.Fatalf("renew suggested external port = %d, want 47777", got)
	}
	if got := pcpDecodeIP(reqs[1][44:60]); !got.Equal(net.IPv4(203, 0, 113, 10)) {
		t.Fatalf("renew suggested external IP = %v, want 203.0.113.10", got)
	}
	// Unmap sets lifetime=0, suggested port=0, suggested IP=::ffff:0.0.0.0.
	if got := binary.BigEndian.Uint32(reqs[2][4:8]); got != 0 {
		t.Fatalf("unmap lifetime = %d, want 0", got)
	}
	if got := binary.BigEndian.Uint16(reqs[2][42:44]); got != 0 {
		t.Fatalf("unmap suggested external port = %d, want 0", got)
	}
}

func TestPortmapNATPMPFallbackAndLifecycle(t *testing.T) {
	var mu sync.Mutex
	var sawPCP, sawExtAddr, sawMap, sawUnmap bool

	_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
		if len(pkt) == 0 {
			return
		}
		if pkt[0] == pcpVersion {
			mu.Lock()
			sawPCP = true
			mu.Unlock()
			// NAT-PMP-only server answers v2 with v0 UNSUPPORTED_VERSION (8 bytes).
			resp := make([]byte, 8)
			resp[0] = natpmpVersion
			resp[1] = natpmpResponseFlag | pkt[1]
			binary.BigEndian.PutUint16(resp[2:4], 1) // UNSUPPORTED_VERSION
			_, _ = pc.WriteToUDP(resp, src)
			return
		}
		if pkt[0] == natpmpVersion && len(pkt) == 2 && pkt[1] == natpmpOpcodeExtAddr {
			mu.Lock()
			sawExtAddr = true
			mu.Unlock()
			_, _ = pc.WriteToUDP(makeNATPMPExtAddrReply(0, net.IPv4(203, 0, 113, 20)), src)
			return
		}
		if pkt[0] == natpmpVersion && len(pkt) == 12 && pkt[1] == natpmpOpcodeMapTCP {
			intPort := int(binary.BigEndian.Uint16(pkt[4:6]))
			reqExt := int(binary.BigEndian.Uint16(pkt[6:8]))
			life := binary.BigEndian.Uint32(pkt[8:12])
			mu.Lock()
			if life == 0 {
				sawUnmap = true
			} else {
				sawMap = true
			}
			mu.Unlock()
			if life == 0 {
				if reqExt != 0 {
					t.Errorf("NAT-PMP delete sent non-zero ext port %d", reqExt)
				}
				_, _ = pc.WriteToUDP(makeNATPMPMapReply(0, intPort, 0, 0), src)
				return
			}
			_, _ = pc.WriteToUDP(makeNATPMPMapReply(0, intPort, 27777, life), src)
		}
	})
	_, deadSSDP := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})

	ctx := context.Background()
	m, err := mapPort(ctx, 7777, 45*time.Minute, portmapOpts{
		Gateway:     net.IPv4(127, 0, 0, 1),
		GatewayPort: gwPort,
		SSDPAddr:    fmt.Sprintf("127.0.0.1:%d", deadSSDP),
		Timeout:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("mapPort NAT-PMP failed: %v", err)
	}
	if m.Protocol != "nat-pmp" {
		t.Fatalf("protocol = %q, want nat-pmp", m.Protocol)
	}
	if !m.ExternalIP.Equal(net.IPv4(203, 0, 113, 20)) || m.ExternalPort != 27777 || m.Lifetime != 45*time.Minute {
		t.Fatalf("unexpected NAT-PMP mapping: %+v", m)
	}
	if _, err := renewPort(ctx, m, time.Hour); err != nil {
		t.Fatalf("renewPort NAT-PMP failed: %v", err)
	}
	if err := unmapPort(ctx, m); err != nil {
		t.Fatalf("unmapPort NAT-PMP failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawPCP || !sawExtAddr || !sawMap || !sawUnmap {
		t.Fatalf("expected PCP attempt + NAT-PMP ext/map/unmap, got pcp=%v ext=%v map=%v unmap=%v", sawPCP, sawExtAddr, sawMap, sawUnmap)
	}
}

func TestPortmapUPnPFallbackChunkedEscapingAndPermanentLease(t *testing.T) {
	for _, tc := range []struct {
		name             string
		chunked          bool
		onlyPermanent    bool
		useURLBase       bool
		preferredService string
	}{
		{name: "standard_igdv1", preferredService: upnpServiceWANIP1},
		{name: "chunked_igdv2_urlbase", chunked: true, useURLBase: true, preferredService: upnpServiceWANIP2},
		{name: "only_permanent_lease_725", onlyPermanent: true, preferredService: upnpServiceWANPPP1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var addBodies []string
			var sawDelete bool

			var httpAddr string
			httpAddr = startFakeHTTPServer(t, func(req *httpReq, body []byte, w io.Writer) {
				writeBody := func(status int, ctype, content string) {
					if tc.chunked {
						fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", status, statusText(status), ctype)
						// Split across two chunks to test multi-chunk decoding.
						mid := len(content) / 2
						if mid > 0 {
							fmt.Fprintf(w, "%x\r\n%s\r\n", mid, content[:mid])
						}
						rem := content[mid:]
						if len(rem) > 0 {
							fmt.Fprintf(w, "%x\r\n%s\r\n", len(rem), rem)
						}
						fmt.Fprintf(w, "0\r\n\r\n")
						return
					}
					_ = writeResponse(w, status, ctype, int64(len(content)), "", strings.NewReader(content))
				}

				switch req.path {
				case "/desc.xml":
					urlBaseTag := ""
					ctrlPath := "/ctl/wan"
					if tc.useURLBase {
						urlBaseTag = fmt.Sprintf("<URLBase>http://%s/base/</URLBase>", httpAddr)
						ctrlPath = "ctl/wan"
					}
					extraSvc := ""
					if tc.preferredService == upnpServiceWANIP2 {
						extraSvc = `<service><serviceType>` + upnpServiceWANIP1 + `</serviceType><controlURL>/ctl/old</controlURL></service>`
					}
					xmlDoc := fmt.Sprintf(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  %s
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              %s
              <service>
                <serviceType>%s</serviceType>
                <controlURL>%s</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>`, urlBaseTag, extraSvc, tc.preferredService, ctrlPath)
					writeBody(200, "text/xml", xmlDoc)

				case "/ctl/wan", "/base/ctl/wan":
					sa := req.header["soapaction"]
					// Verify SOAP XML is well-formed (proves XML escaping worked).
					if err := xml.Unmarshal(body, new(struct{})); err != nil {
						t.Errorf("invalid SOAP XML sent by client: %v\n%s", err, string(body))
						writeBody(400, "text/xml", "<error/>")
						return
					}
					switch {
					case strings.Contains(sa, "#AddPortMapping"):
						mu.Lock()
						addBodies = append(addBodies, string(body))
						mu.Unlock()
						if tc.onlyPermanent && !strings.Contains(string(body), "<NewLeaseDuration>0</NewLeaseDuration>") {
							fault := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultstring>UPnPError</faultstring><detail><UPnPError><errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`
							writeBody(500, "text/xml", fault)
							return
						}
						writeBody(200, "text/xml", `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>`)
					case strings.Contains(sa, "#GetExternalIPAddress"):
						writeBody(200, "text/xml", `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>198.51.100.77</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
					case strings.Contains(sa, "#DeletePortMapping"):
						mu.Lock()
						sawDelete = true
						mu.Unlock()
						writeBody(200, "text/xml", `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse/></s:Body></s:Envelope>`)
					default:
						writeBody(404, "text/plain", "unknown action")
					}
				default:
					writeBody(404, "text/plain", "not found")
				}
			})

			// Fake PCP/NAT-PMP port returns NOT_AUTHORIZED so fallback proceeds immediately to UPnP.
			_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
				if len(pkt) >= pcpMapPacketLen && pkt[0] == pcpVersion {
					_, _ = pc.WriteToUDP(makePCPMapReply(pkt[24:36], pcpResultNotAuth, 0, 7777, 0, net.IPv4zero), src)
				} else if len(pkt) >= 2 && pkt[0] == natpmpVersion {
					_, _ = pc.WriteToUDP(makeNATPMPExtAddrReply(2, net.IPv4zero), src)
				}
			})

			_, ssdpPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
				if !strings.HasPrefix(string(pkt), "M-SEARCH ") {
					return
				}
				reply := fmt.Sprintf("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://%s/desc.xml\r\n\r\n", httpAddr)
				_, _ = pc.WriteToUDP([]byte(reply), src)
			})

			ctx := context.Background()
			specialDesc := `bch <hub> & "chat" '1'`
			m, err := mapPort(ctx, 7777, time.Hour, portmapOpts{
				Gateway:     net.IPv4(127, 0, 0, 1),
				GatewayPort: gwPort,
				SSDPAddr:    fmt.Sprintf("127.0.0.1:%d", ssdpPort),
				Description: specialDesc,
				Timeout:     300 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("mapPort UPnP failed: %v", err)
			}
			if m.Protocol != "upnp" {
				t.Fatalf("protocol = %q, want upnp", m.Protocol)
			}
			if m.upnpService != tc.preferredService {
				t.Fatalf("service = %q, want %q", m.upnpService, tc.preferredService)
			}
			if !m.ExternalIP.Equal(net.IPv4(198, 51, 100, 77)) || m.ExternalPort != 7777 {
				t.Fatalf("unexpected UPnP mapping: %+v", m)
			}
			if tc.onlyPermanent && m.Lifetime != 0 {
				t.Fatalf("expected permanent lifetime 0 after error 725, got %v", m.Lifetime)
			}
			if !tc.onlyPermanent && m.Lifetime != time.Hour {
				t.Fatalf("expected lifetime 1h, got %v", m.Lifetime)
			}

			// Verify XML escaping in AddPortMapping request.
			mu.Lock()
			firstBody := addBodies[0]
			mu.Unlock()
			if !strings.Contains(firstBody, `bch &lt;hub&gt; &amp; &#34;chat&#34; &#39;1&#39;`) {
				t.Fatalf("description was not properly XML-escaped in SOAP body: %s", firstBody)
			}

			if _, err := renewPort(ctx, m, 30*time.Minute); err != nil {
				t.Fatalf("renewPort UPnP failed: %v", err)
			}
			if err := unmapPort(ctx, m); err != nil {
				t.Fatalf("unmapPort UPnP failed: %v", err)
			}

			mu.Lock()
			deleted := sawDelete
			mu.Unlock()
			if !deleted {
				t.Fatalf("DeletePortMapping SOAP action was not received")
			}
		})
	}
}

func TestPortmapAllFailErrorNamesEachMethod(t *testing.T) {
	_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
		if len(pkt) >= pcpMapPacketLen && pkt[0] == pcpVersion {
			_, _ = pc.WriteToUDP(makePCPMapReply(pkt[24:36], pcpResultNotAuth, 0, 7777, 0, net.IPv4zero), src)
		} else if len(pkt) >= 2 && pkt[0] == natpmpVersion {
			_, _ = pc.WriteToUDP(makeNATPMPExtAddrReply(4, net.IPv4zero), src) // OUT_OF_RESOURCES
		}
	})

	httpAddr := startFakeHTTPServer(t, func(req *httpReq, _ []byte, w io.Writer) {
		if req.path == "/desc.xml" {
			doc := `<root><device><serviceList><service><serviceType>` + upnpServiceWANIP1 + `</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`
			_ = writeResponse(w, 200, "text/xml", int64(len(doc)), "", strings.NewReader(doc))
			return
		}
		fault := `<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`
		_ = writeResponse(w, 500, "text/xml", int64(len(fault)), "", strings.NewReader(fault))
	})

	_, ssdpPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, _ []byte) {
		reply := fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://%s/desc.xml\r\n\r\n", httpAddr)
		_, _ = pc.WriteToUDP([]byte(reply), src)
	})

	_, err := mapPort(context.Background(), 7777, time.Hour, portmapOpts{
		Gateway:     net.IPv4(127, 0, 0, 1),
		GatewayPort: gwPort,
		SSDPAddr:    fmt.Sprintf("127.0.0.1:%d", ssdpPort),
		Timeout:     250 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected error when all three methods fail")
	}
	msg := err.Error()
	for _, want := range []string{"pcp:", "NOT_AUTHORIZED", "nat-pmp:", "OUT_OF_RESOURCES", "upnp:", "718", "ConflictInMappingEntry"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q missing expected detail %q", msg, want)
		}
	}
}

func TestPortmapSecuritySpoofedAndMalformedUDP(t *testing.T) {
	t.Run("spoofed_source_ignored_then_real_succeeds", func(t *testing.T) {
		attacker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer attacker.Close()

		_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
			if len(pkt) != pcpMapPacketLen || pkt[0] != pcpVersion {
				return
			}
			nonce := pkt[24:36]
			intPort := int(binary.BigEndian.Uint16(pkt[40:42]))
			// Attacker sends a forged reply from a different UDP port first.
			forged := makePCPMapReply(nonce, pcpResultSuccess, 3600, intPort, 9999, net.IPv4(198, 51, 100, 99))
			_, _ = attacker.WriteToUDP(forged, src)
			// Real gateway replies shortly after.
			time.Sleep(15 * time.Millisecond)
			realReply := makePCPMapReply(nonce, pcpResultSuccess, 3600, intPort, 7777, net.IPv4(203, 0, 113, 42))
			_, _ = pc.WriteToUDP(realReply, src)
		})

		m, err := mapPortPCP(context.Background(), net.IPv4(127, 0, 0, 1), gwPort, net.IPv4(127, 0, 0, 1), 7777, 7777, 3600, 300*time.Millisecond)
		if err != nil {
			t.Fatalf("expected legitimate PCP reply to succeed after spoofed packet: %v", err)
		}
		if !m.ExternalIP.Equal(net.IPv4(203, 0, 113, 42)) || m.ExternalPort != 7777 {
			t.Fatalf("accepted spoofed reply! got %+v", m)
		}
	})

	t.Run("only_spoofed_source_rejected", func(t *testing.T) {
		attacker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer attacker.Close()

		_, gwPort := startUDPServer(t, func(_ *net.UDPConn, src *net.UDPAddr, pkt []byte) {
			if len(pkt) == pcpMapPacketLen && pkt[0] == pcpVersion {
				forged := makePCPMapReply(pkt[24:36], pcpResultSuccess, 3600, 7777, 7777, net.IPv4(198, 51, 100, 99))
				_, _ = attacker.WriteToUDP(forged, src)
			}
		})

		_, err = mapPortPCP(context.Background(), net.IPv4(127, 0, 0, 1), gwPort, net.IPv4(127, 0, 0, 1), 7777, 7777, 3600, 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "unexpected source") {
			t.Fatalf("expected unexpected source error, got %v", err)
		}
	})

	t.Run("wrong_pcp_nonce_ignored_then_real_succeeds", func(t *testing.T) {
		_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
			if len(pkt) != pcpMapPacketLen || pkt[0] != pcpVersion {
				return
			}
			badNonce := make([]byte, 12)
			copy(badNonce, pkt[24:36])
			badNonce[0] ^= 0xff
			_, _ = pc.WriteToUDP(makePCPMapReply(badNonce, pcpResultSuccess, 3600, 7777, 9999, net.IPv4(198, 51, 100, 99)), src)
			time.Sleep(10 * time.Millisecond)
			_, _ = pc.WriteToUDP(makePCPMapReply(pkt[24:36], pcpResultSuccess, 3600, 7777, 7777, net.IPv4(203, 0, 113, 43)), src)
		})

		m, err := mapPortPCP(context.Background(), net.IPv4(127, 0, 0, 1), gwPort, net.IPv4(127, 0, 0, 1), 7777, 7777, 3600, 300*time.Millisecond)
		if err != nil {
			t.Fatalf("expected real reply to succeed after bad nonce: %v", err)
		}
		if !m.ExternalIP.Equal(net.IPv4(203, 0, 113, 43)) {
			t.Fatalf("accepted wrong-nonce reply! got %+v", m)
		}
	})

	t.Run("only_wrong_pcp_nonce_rejected", func(t *testing.T) {
		_, gwPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
			if len(pkt) != pcpMapPacketLen {
				return
			}
			badNonce := make([]byte, 12)
			copy(badNonce, pkt[24:36])
			badNonce[11] ^= 0x01
			_, _ = pc.WriteToUDP(makePCPMapReply(badNonce, pcpResultSuccess, 3600, 7777, 7777, net.IPv4(203, 0, 113, 43)), src)
		})

		_, err := mapPortPCP(context.Background(), net.IPv4(127, 0, 0, 1), gwPort, net.IPv4(127, 0, 0, 1), 7777, 7777, 3600, 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "nonce mismatch") {
			t.Fatalf("expected nonce mismatch error, got %v", err)
		}
	})

	t.Run("malformed_pcp_and_natpmp_parsers", func(t *testing.T) {
		var nonce [12]byte
		copy(nonce[:], "0123456789ab")

		badPCP := [][]byte{
			{},
			{2, 0x81, 0, 0},                 // too short
			make([]byte, 61),                // not multiple of 4
			make([]byte, pcpMaxPacketLen+4), // too large
			makePCPMapReply(nonce[:], 0, 0, 7777, 7777, net.IPv4(203, 0, 113, 1)),    // zero lifetime
			makePCPMapReply(nonce[:], 0, 3600, 7777, 0, net.IPv4(203, 0, 113, 1)),    // external port 0
			makePCPMapReply(nonce[:], 0, 3600, 8888, 7777, net.IPv4(203, 0, 113, 1)), // internal port mismatch
			makePCPMapReply(nonce[:], 0, 3600, 7777, 7777, net.IPv4zero),             // unspecified external IP
		}
		for i, pkt := range badPCP {
			if _, _, err := parsePCPMapResponse(pkt, nonce, 7777, false); err == nil {
				t.Errorf("badPCP[%d] unexpectedly accepted", i)
			}
		}

		badNATPMPExt := [][]byte{
			{0, 128, 0},                             // truncated
			{1, 128, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4},  // bad version
			{0, 129, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4},  // wrong opcode
			makeNATPMPExtAddrReply(0, net.IPv4zero), // 0.0.0.0
		}
		for i, pkt := range badNATPMPExt {
			if _, _, err := parseNATPMPExtAddrResponse(pkt); err == nil {
				t.Errorf("badNATPMPExt[%d] unexpectedly accepted", i)
			}
		}

		badNATPMPMap := [][]byte{
			{0, 130, 0, 0},                          // truncated
			makeNATPMPMapReply(0, 8888, 7777, 3600), // internal port mismatch
			makeNATPMPMapReply(0, 7777, 0, 3600),    // external port 0
			makeNATPMPMapReply(0, 7777, 7777, 0),    // zero lifetime
		}
		for i, pkt := range badNATPMPMap {
			if _, _, _, err := parseNATPMPMapResponse(pkt, 7777, false); err == nil {
				t.Errorf("badNATPMPMap[%d] unexpectedly accepted", i)
			}
		}
	})
}

func TestPortmapSecurityUPnPSSRFAndXMLCaps(t *testing.T) {
	t.Run("validate_upnp_url_blocks_ssrf", func(t *testing.T) {
		gw := net.IPv4(192, 168, 1, 1)
		allowed := []string{
			"http://192.168.1.1:5000/desc.xml",
			"http://192.168.1.1/ctl/IPConn",
		}
		for _, u := range allowed {
			if _, _, _, err := validateUPnPURL(u, gw); err != nil {
				t.Errorf("validateUPnPURL(%q) unexpectedly failed: %v", u, err)
			}
		}

		blocked := []string{
			"http://192.168.1.2:5000/desc.xml",         // different IP
			"http://169.254.169.254/latest/meta-data/", // cloud metadata SSRF
			"http://router.local:5000/desc.xml",        // hostname (no DNS)
			"https://192.168.1.1:5000/desc.xml",        // non-http scheme
			"file:///etc/passwd",                       // file scheme
			"http://user:pass@192.168.1.1/desc.xml",    // userinfo
			"http://192.168.1.1:99999/desc.xml",        // invalid port
			"http://192.168.1.1/foo\r\nX-Evil: 1",      // CRLF injection
		}
		for _, u := range blocked {
			if _, _, _, err := validateUPnPURL(u, gw); err == nil {
				t.Errorf("validateUPnPURL(%q) unexpectedly allowed", u)
			}
		}
	})

	t.Run("ssdp_location_pointing_to_other_host_blocked", func(t *testing.T) {
		_, ssdpPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, _ []byte) {
			reply := "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.2:9999/desc.xml\r\n\r\n"
			_, _ = pc.WriteToUDP([]byte(reply), src)
		})
		_, _, _, err := discoverUPnP(context.Background(), net.IPv4(127, 0, 0, 1), fmt.Sprintf("127.0.0.1:%d", ssdpPort), 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "does not match responding gateway") {
			t.Fatalf("expected SSRF host mismatch error, got %v", err)
		}
	})

	t.Run("ssdp_response_from_non_gateway_rejected", func(t *testing.T) {
		_, ssdpPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, _ []byte) {
			reply := "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:80/desc.xml\r\n\r\n"
			_, _ = pc.WriteToUDP([]byte(reply), src)
		})
		// Expect gateway 192.0.2.1 while fake responder sends from 127.0.0.1.
		_, _, _, err := discoverUPnP(context.Background(), net.IPv4(192, 0, 2, 1), fmt.Sprintf("127.0.0.1:%d", ssdpPort), 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "ignored (want gateway") {
			t.Fatalf("expected gateway mismatch rejection, got %v", err)
		}
	})

	t.Run("malicious_control_url_and_urlbase_blocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			xml  string
		}{
			{
				name: "controlURL_other_host",
				xml:  `<root><device><serviceList><service><serviceType>` + upnpServiceWANIP1 + `</serviceType><controlURL>http://169.254.169.254/latest/meta-data/</controlURL></service></serviceList></device></root>`,
			},
			{
				name: "URLBase_other_host",
				xml:  `<root><URLBase>http://10.0.0.99:5000/</URLBase><device><serviceList><service><serviceType>` + upnpServiceWANIP1 + `</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpAddr := startFakeHTTPServer(t, func(_ *httpReq, _ []byte, w io.Writer) {
					_ = writeResponse(w, 200, "text/xml", int64(len(tc.xml)), "", strings.NewReader(tc.xml))
				})
				_, ssdpPort := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, _ []byte) {
					reply := fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://%s/desc.xml\r\n\r\n", httpAddr)
					_, _ = pc.WriteToUDP([]byte(reply), src)
				})
				_, _, _, err := discoverUPnP(context.Background(), net.IPv4(127, 0, 0, 1), fmt.Sprintf("127.0.0.1:%d", ssdpPort), 150*time.Millisecond)
				if err == nil || !strings.Contains(err.Error(), "does not match responding gateway") {
					t.Fatalf("expected SSRF rejection, got %v", err)
				}
			})
		}
	})

	t.Run("oversized_http_responses_rejected", func(t *testing.T) {
		big := strings.Repeat("A", upnpMaxDescBytes+1024)
		for _, mode := range []string{"content-length", "chunked", "eof"} {
			t.Run(mode, func(t *testing.T) {
				httpAddr := startFakeHTTPServer(t, func(_ *httpReq, _ []byte, w io.Writer) {
					switch mode {
					case "content-length":
						_ = writeResponse(w, 200, "text/xml", int64(len(big)), "", strings.NewReader(big))
					case "chunked":
						fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(big), big)
					case "eof":
						fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n%s", big)
					}
				})
				_, _, err := portmapHTTPDo(context.Background(), "GET", "http://"+httpAddr+"/desc.xml", net.IPv4(127, 0, 0, 1), nil, nil, upnpMaxDescBytes, time.Second)
				if err == nil {
					t.Fatalf("expected oversized %s response to fail", mode)
				}
			})
		}
	})

	t.Run("deeply_nested_xml_rejected", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 64; i++ {
			b.WriteString("<device>")
		}
		for i := 0; i < 64; i++ {
			b.WriteString("</device>")
		}
		_, _, err := parseUPnPDescription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), "max depth") {
			t.Fatalf("expected max depth error, got %v", err)
		}
	})
}

func TestPortmapContextCancellation(t *testing.T) {
	t.Run("udp_respects_ctx_cancel", func(t *testing.T) {
		_, silentPort := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
		_, silentSSDP := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := mapPort(ctx, 7777, time.Hour, portmapOpts{
			Gateway:     net.IPv4(127, 0, 0, 1),
			GatewayPort: silentPort,
			SSDPAddr:    fmt.Sprintf("127.0.0.1:%d", silentSSDP),
			Timeout:     5 * time.Second,
		})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected context deadline error")
		}
		if elapsed > time.Second {
			t.Fatalf("mapPort did not cancel promptly: took %v", elapsed)
		}
	})

	t.Run("http_respects_ctx_cancel", func(t *testing.T) {
		unblock := make(chan struct{})
		hangAddr := startRawTCPServer(t, func(_ net.Conn) {
			<-unblock
		})
		// Registered after the server's cleanup, so it runs first (LIFO).
		t.Cleanup(func() { close(unblock) })

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, _, err := portmapHTTPDo(ctx, "GET", "http://"+hangAddr+"/desc.xml", net.IPv4(127, 0, 0, 1), nil, nil, upnpMaxDescBytes, 5*time.Second)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("portmapHTTPDo did not cancel promptly: took %v", elapsed)
		}
	})
}

func TestGatewayParsers(t *testing.T) {
	t.Run("linux_proc_net_route", func(t *testing.T) {
		sample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlan0	00000000	0102A8C0	0003	0	0	600	00000000	0	0	0
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
down0	00000000	FE00000A	0002	0	0	1	00000000	0	0	0
`
		// 0101A8C0 in little-endian is 192.168.1.1 (metric 100 beats wlan0 metric 600; down0 lacks RTF_UP).
		ip, err := parseLinuxProcRouteOrder(sample, binary.LittleEndian)
		if err != nil {
			t.Fatalf("parseLinuxProcRouteOrder(LE) failed: %v", err)
		}
		if !ip.Equal(net.IPv4(192, 168, 1, 1)) {
			t.Fatalf("got %v, want 192.168.1.1", ip)
		}

		// Big-endian representation of 10.0.0.1 is 0A000001.
		beSample := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0A000001\t0003\t0\t0\t10\t00000000\t0\t0\t0\n"
		ipBE, err := parseLinuxProcRouteOrder(beSample, binary.BigEndian)
		if err != nil || !ipBE.Equal(net.IPv4(10, 0, 0, 1)) {
			t.Fatalf("parseLinuxProcRouteOrder(BE) = %v, %v; want 10.0.0.1", ipBE, err)
		}

		if _, err := parseLinuxProcRouteOrder("Iface\tDestination\tGateway\n", binary.LittleEndian); err == nil {
			t.Fatal("expected error for empty /proc/net/route")
		}
	})

	t.Run("bsd_macos_route_get_default", func(t *testing.T) {
		macosSample := `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
		ip, err := parseBSDRouteGet(macosSample)
		if err != nil || !ip.Equal(net.IPv4(192, 168, 1, 1)) {
			t.Fatalf("parseBSDRouteGet(macOS) = %v, %v; want 192.168.1.1", ip, err)
		}

		// Point-to-point / VPN interface gateway like link#14 must fail cleanly.
		if _, err := parseBSDRouteGet("   route to: default\n    gateway: link#14\n"); err == nil {
			t.Fatal("expected error for non-IP link#14 gateway")
		}
		if _, err := parseBSDRouteGet("route: writing to routing socket: not in table\n"); err == nil {
			t.Fatal("expected error when no gateway line exists")
		}
	})

	t.Run("windows_route_print_4", func(t *testing.T) {
		winSample := `===========================================================================
Interface List
 12...00 15 5d 01 02 03 ......Intel Ethernet
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0          On-link      192.168.1.9     10
          0.0.0.0          0.0.0.0         10.0.0.1        10.0.0.5    500
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.42     25
        127.0.0.0        255.0.0.0         On-link        127.0.0.1    331
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0      172.16.0.1  Default
===========================================================================
`
		ip, err := parseWindowsRoutePrint(winSample)
		if err != nil || !ip.Equal(net.IPv4(192, 168, 1, 1)) {
			t.Fatalf("parseWindowsRoutePrint = %v, %v; want 192.168.1.1", ip, err)
		}

		// Localized German output (different headings and "Auf Verbindung").
		deSample := `Aktive Routen:
     Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik
          0.0.0.0          0.0.0.0   Auf Verbindung    192.168.178.5     10
          0.0.0.0          0.0.0.0    192.168.178.1   192.168.178.20     35
`
		ipDE, err := parseWindowsRoutePrint(deSample)
		if err != nil || !ipDE.Equal(net.IPv4(192, 168, 178, 1)) {
			t.Fatalf("parseWindowsRoutePrint(DE) = %v, %v; want 192.168.178.1", ipDE, err)
		}

		if _, err := parseWindowsRoutePrint("Active Routes:\nNone\n"); err == nil {
			t.Fatal("expected error when no active default route exists")
		}
	})
}

func TestIPv6Filtering(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		// Global unicast IPv6 (must include)
		{"2001:4860:4860::8888", true},
		{"2606:4700:4700::1111", true},
		{"2a02:26f0:6c::1", true},
		{"2001:200::1", true},
		{"2400:cb00::1", true},

		// Excluded ranges
		{"::", false},                 // unspecified
		{"::1", false},                // loopback
		{"fe80::1", false},            // link-local
		{"fc00::1", false},            // ULA fc00::/8
		{"fd12:3456:789a::1", false},  // ULA fd00::/8
		{"fec0::1", false},            // deprecated site-local
		{"3ffe::1", false},            // deprecated 6bone
		{"2002:c000:0201::1", false},  // deprecated 6to4
		{"2001::1", false},            // Teredo / IETF protocol assignment
		{"2001:10::1", false},         // deprecated ORCHID
		{"2001:db8::1", false},        // documentation (RFC 3849)
		{"3fff::1", false},            // documentation (RFC 9637)
		{"ff02::1", false},            // multicast
		{"::ffff:192.0.2.1", false},   // IPv4-mapped
		{"::192.0.2.1", false},        // deprecated IPv4-compatible
		{"64:ff9b::192.0.2.1", false}, // NAT64 well-known
		{"100::1", false},             // discard-only
		{"192.0.2.1", false},          // IPv4
	}

	var addrs []net.Addr
	for _, tc := range cases {
		ip := net.ParseIP(tc.addr)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", tc.addr)
		}
		if got := isGlobalIPv6(ip); got != tc.want {
			t.Errorf("isGlobalIPv6(%q) = %v, want %v", tc.addr, got, tc.want)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: net.CIDRMask(64, 128)})
	}
	// Duplicate a valid IP to verify deduplication.
	addrs = append(addrs, &net.IPAddr{IP: net.ParseIP("2606:4700:4700::1111")})

	filtered := filterGlobalIPv6(addrs)
	if len(filtered) != 5 {
		t.Fatalf("filterGlobalIPv6 returned %d addrs (%v), want 5", len(filtered), filtered)
	}

	// Smoke test real host enumeration: every returned IP must pass isGlobalIPv6.
	for _, ip := range globalIPv6() {
		if !isGlobalIPv6(ip) {
			t.Errorf("globalIPv6() returned non-global IP %v", ip)
		}
	}
}

func TestPortmapUntrustedReplyHandling(t *testing.T) {
	var nonce [12]byte
	copy(nonce[:], "0123456789ab")

	// An error reply that does not echo the nonce must not abort the exchange.
	short := []byte{2, 0x81, 0, pcpResultNotAuth, 23: 0}
	if _, retry, err := parsePCPMapResponse(short, nonce, 7777, false); err == nil || !retry {
		t.Errorf("short PCP error without nonce: retry=%v err=%v, want ignored", retry, err)
	}

	for _, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(224, 0, 0, 1), net.IPv4bcast, net.IPv4(169, 254, 1, 1)} {
		if _, _, err := parseNATPMPExtAddrResponse(makeNATPMPExtAddrReply(0, ip)); err == nil {
			t.Errorf("external IP %v accepted", ip)
		}
	}

	fault := "<f><errorCode>718</errorCode><errorDescription>a&#10;b&#x9b;c&#x202e;d" + strings.Repeat("x", 500) + "</errorDescription></f>"
	code, desc := parseUPnPFault([]byte(fault))
	if code != 718 || len(desc) > 120 || !strings.HasPrefix(desc, "abcd") {
		t.Errorf("fault = %d %q, want sanitised and capped", code, desc)
	}

	if _, _, _, err := validateUPnPURL("http://192.168.1.1/a?x=1 HTTP/1.1", net.IPv4(192, 168, 1, 1)); err == nil {
		t.Error("URL with a space in the request target accepted")
	}
}

func TestPortmapCancelDuringUDPWaitAndInvalidInput(t *testing.T) {
	_, port := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	start := time.Now()
	_, err := mapPort(ctx, 7777, time.Hour, portmapOpts{
		Gateway:     net.IPv4(127, 0, 0, 1),
		GatewayPort: port,
		SSDPAddr:    fmt.Sprintf("127.0.0.1:%d", port),
		Timeout:     20 * time.Second,
	})
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("cancel: err=%v after %v", err, time.Since(start))
	}
	for _, p := range []int{0, -1, 65536} {
		if _, err := mapPort(context.Background(), p, time.Hour, portmapOpts{}); err == nil {
			t.Errorf("internal port %d accepted", p)
		}
	}
	if err := unmapPort(context.Background(), portMapping{InternalPort: 1}); err == nil {
		t.Error("unmap of a zero mapping succeeded")
	}
}
