package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// PCP (Port Control Protocol, RFC 6887) client for TCP MAP requests.

const (
	pcpVersion        = 2
	pcpOpcodeMap      = 1
	pcpResponseFlag   = 0x80
	pcpProtoTCP       = 6
	pcpHeaderLen      = 24
	pcpMapPayloadLen  = 36
	pcpMapPacketLen   = pcpHeaderLen + pcpMapPayloadLen // 60 bytes
	pcpMaxPacketLen   = 1100                            // RFC 6887 §7
	pcpResultSuccess  = 0
	pcpResultUnsuppV  = 1
	pcpResultNotAuth  = 2
	pcpResultMalform  = 3
	pcpResultUnsuppOp = 4
)

func pcpResultName(code byte) string {
	switch code {
	case 0:
		return "SUCCESS"
	case 1:
		return "UNSUPP_VERSION"
	case 2:
		return "NOT_AUTHORIZED"
	case 3:
		return "MALFORMED_REQUEST"
	case 4:
		return "UNSUPP_OPCODE"
	case 5:
		return "UNSUPP_OPTION"
	case 6:
		return "MALFORMED_OPTION"
	case 7:
		return "NETWORK_FAILURE"
	case 8:
		return "NO_RESOURCES"
	case 9:
		return "UNSUPP_PROTOCOL"
	case 10:
		return "USER_EX_QUOTA"
	case 11:
		return "CANNOT_PROVIDE_EXTERNAL"
	case 12:
		return "ADDRESS_MISMATCH"
	case 13:
		return "EXCESSIVE_REMOTE_PEERS"
	default:
		return fmt.Sprintf("CODE_%d", code)
	}
}

func pcpEncodeIP(ip net.IP) [16]byte {
	var out [16]byte
	if ip == nil {
		copy(out[:], net.IPv4zero.To16())
		return out
	}
	if ip16 := ip.To16(); len(ip16) == 16 {
		copy(out[:], ip16)
		return out
	}
	copy(out[:], net.IPv4zero.To16())
	return out
}

func pcpDecodeIP(b []byte) net.IP {
	if len(b) != 16 {
		return nil
	}
	ip16 := make(net.IP, 16)
	copy(ip16, b)
	if v4 := ip16.To4(); v4 != nil {
		out := make(net.IP, 4)
		copy(out, v4)
		return out
	}
	return ip16
}

func buildPCPMapRequest(clientIP net.IP, nonce [12]byte, internalPort, suggestedExtPort int, suggestedExtIP net.IP, lifetimeSecs uint32) []byte {
	pkt := make([]byte, pcpMapPacketLen)
	pkt[0] = pcpVersion
	pkt[1] = pcpOpcodeMap
	// pkt[2:4] reserved = 0
	binary.BigEndian.PutUint32(pkt[4:8], lifetimeSecs)
	cid := pcpEncodeIP(clientIP)
	copy(pkt[8:24], cid[:])

	copy(pkt[24:36], nonce[:])
	pkt[36] = pcpProtoTCP
	// pkt[37:40] reserved = 0
	binary.BigEndian.PutUint16(pkt[40:42], uint16(internalPort))
	binary.BigEndian.PutUint16(pkt[42:44], uint16(suggestedExtPort))
	sid := pcpEncodeIP(suggestedExtIP)
	copy(pkt[44:60], sid[:])
	return pkt
}

type pcpMapResult struct {
	externalIP   net.IP
	externalPort int
	lifetime     time.Duration
}

func parsePCPMapResponse(resp []byte, nonce [12]byte, internalPort int, deleting bool) (res pcpMapResult, retry bool, err error) {
	// A NAT-PMP-only server responds to PCP v2 with an 8-byte v0 UNSUPP_VERSION reply.
	if len(resp) >= 8 && resp[0] == natpmpVersion && (resp[1]&0x80) != 0 {
		return res, false, errors.New("unsupported version (gateway replied with NAT-PMP v0)")
	}
	if len(resp) < pcpHeaderLen || len(resp) > pcpMaxPacketLen || len(resp)%4 != 0 {
		return res, true, fmt.Errorf("malformed PCP response length %d", len(resp))
	}
	if resp[0] != pcpVersion {
		if resp[3] == pcpResultUnsuppV {
			return res, false, fmt.Errorf("PCP error %s (version %d)", pcpResultName(resp[3]), resp[0])
		}
		return res, true, fmt.Errorf("unexpected PCP version %d", resp[0])
	}
	if resp[1] != (pcpResponseFlag | pcpOpcodeMap) {
		return res, true, fmt.Errorf("unexpected PCP opcode 0x%02x", resp[1])
	}

	resultCode := resp[3]
	if resultCode != pcpResultSuccess {
		// Only a version refusal may come back without the echoed nonce.
		if resultCode != pcpResultUnsuppV && (len(resp) < pcpMapPacketLen || !bytes.Equal(resp[24:36], nonce[:])) {
			return res, true, errors.New("PCP nonce mismatch")
		}
		return res, false, fmt.Errorf("PCP server returned %s (%d)", pcpResultName(resultCode), resultCode)
	}

	if len(resp) < pcpMapPacketLen {
		return res, true, fmt.Errorf("truncated PCP MAP response (%d bytes)", len(resp))
	}
	if !bytes.Equal(resp[24:36], nonce[:]) {
		return res, true, errors.New("PCP nonce mismatch")
	}
	if resp[36] != pcpProtoTCP {
		return res, true, fmt.Errorf("unexpected PCP protocol %d", resp[36])
	}
	respIntPort := int(binary.BigEndian.Uint16(resp[40:42]))
	if respIntPort != internalPort {
		return res, true, fmt.Errorf("PCP internal port mismatch: got %d, want %d", respIntPort, internalPort)
	}

	lifeSecs := binary.BigEndian.Uint32(resp[4:8])
	extPort := int(binary.BigEndian.Uint16(resp[42:44]))
	extIP := pcpDecodeIP(resp[44:60])

	if deleting {
		if lifeSecs != 0 {
			return res, true, fmt.Errorf("PCP delete returned non-zero lifetime %ds", lifeSecs)
		}
		return pcpMapResult{lifetime: 0}, false, nil
	}

	if lifeSecs == 0 {
		return res, true, errors.New("PCP response granted zero lifetime")
	}
	if extPort == 0 {
		return res, true, errors.New("PCP response assigned port 0")
	}
	if !validExternalIP(extIP) {
		return res, true, fmt.Errorf("PCP response assigned invalid external IP %v", extIP)
	}

	return pcpMapResult{
		externalIP:   extIP,
		externalPort: extPort,
		lifetime:     time.Duration(lifeSecs) * time.Second,
	}, false, nil
}

func mapPortPCP(ctx context.Context, gw net.IP, gwPort int, localIP net.IP, internalPort, reqExtPort int, lifetimeSecs uint32, timeout time.Duration) (portMapping, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return portMapping{}, fmt.Errorf("generate PCP nonce: %w", err)
	}
	return doPCPMap(ctx, gw, gwPort, localIP, nonce, internalPort, reqExtPort, net.IPv4zero, lifetimeSecs, timeout)
}

func renewPortPCP(ctx context.Context, m portMapping, lifetimeSecs uint32) (portMapping, error) {
	if m.gateway == nil || m.internalIP == nil {
		return portMapping{}, errors.New("pcp renew: missing gateway or internal IP")
	}
	gwPort := m.gatewayPort
	if gwPort == 0 {
		gwPort = defaultPortmapPort
	}
	sugPort := m.ExternalPort
	if sugPort == 0 {
		sugPort = m.InternalPort
	}
	sugIP := m.ExternalIP
	if sugIP == nil {
		sugIP = net.IPv4zero
	}
	return doPCPMap(ctx, m.gateway, gwPort, m.internalIP, m.pcpNonce, m.InternalPort, sugPort, sugIP, lifetimeSecs, m.timeout)
}

func doPCPMap(ctx context.Context, gw net.IP, gwPort int, localIP net.IP, nonce [12]byte, internalPort, sugExtPort int, sugExtIP net.IP, lifetimeSecs uint32, timeout time.Duration) (portMapping, error) {
	req := buildPCPMapRequest(localIP, nonce, internalPort, sugExtPort, sugExtIP, lifetimeSecs)
	var parsed pcpMapResult
	_, err := udpExchange(ctx, gw, gwPort, req, pcpMaxPacketLen, timeout, func(resp []byte) (bool, error) {
		r, retry, verr := parsePCPMapResponse(resp, nonce, internalPort, false)
		if verr == nil {
			parsed = r
		}
		return retry, verr
	})
	if err != nil {
		return portMapping{}, err
	}
	return portMapping{
		ExternalIP:   parsed.externalIP,
		ExternalPort: parsed.externalPort,
		InternalPort: internalPort,
		Protocol:     "pcp",
		Lifetime:     parsed.lifetime,
		gateway:      normalizeIPv4(gw),
		gatewayPort:  gwPort,
		internalIP:   normalizeIPv4(localIP),
		pcpNonce:     nonce,
		timeout:      timeout,
	}, nil
}

func unmapPortPCP(ctx context.Context, m portMapping) error {
	if m.gateway == nil || m.internalIP == nil {
		return errors.New("pcp unmap: missing gateway or internal IP")
	}
	gwPort := m.gatewayPort
	if gwPort == 0 {
		gwPort = defaultPortmapPort
	}
	// RFC 6887 §15.1: delete MAP by setting lifetime=0, suggested external port=0, suggested IP=::ffff:0.0.0.0.
	req := buildPCPMapRequest(m.internalIP, m.pcpNonce, m.InternalPort, 0, net.IPv4zero, 0)
	_, err := udpExchange(ctx, m.gateway, gwPort, req, pcpMaxPacketLen, m.timeout, func(resp []byte) (bool, error) {
		_, retry, verr := parsePCPMapResponse(resp, m.pcpNonce, m.InternalPort, true)
		return retry, verr
	})
	return err
}
