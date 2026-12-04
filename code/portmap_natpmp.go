package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// NAT-PMP (RFC 6886) client for external address lookup and TCP port mappings.

const (
	natpmpVersion        = 0
	natpmpOpcodeExtAddr  = 0
	natpmpOpcodeMapTCP   = 2
	natpmpResponseFlag   = 0x80
	natpmpMinErrorLen    = 8
	natpmpExtAddrRespLen = 12
	natpmpMapRespLen     = 16
	natpmpMaxRespLen     = 64
)

func natpmpResultName(code uint16) string {
	switch code {
	case 0:
		return "SUCCESS"
	case 1:
		return "UNSUPPORTED_VERSION"
	case 2:
		return "NOT_AUTHORIZED"
	case 3:
		return "NETWORK_FAILURE"
	case 4:
		return "OUT_OF_RESOURCES"
	case 5:
		return "UNSUPPORTED_OPCODE"
	default:
		return fmt.Sprintf("CODE_%d", code)
	}
}

func parseNATPMPExtAddrResponse(resp []byte) (ip net.IP, retry bool, err error) {
	if len(resp) < natpmpMinErrorLen {
		return nil, true, fmt.Errorf("truncated NAT-PMP external address response (%d bytes)", len(resp))
	}
	if resp[0] != natpmpVersion {
		return nil, true, fmt.Errorf("unexpected NAT-PMP version %d", resp[0])
	}
	if resp[1] != (natpmpResponseFlag | natpmpOpcodeExtAddr) {
		return nil, true, fmt.Errorf("unexpected NAT-PMP opcode 0x%02x", resp[1])
	}
	code := binary.BigEndian.Uint16(resp[2:4])
	if code != 0 {
		return nil, false, fmt.Errorf("NAT-PMP external address error %s (%d)", natpmpResultName(code), code)
	}
	if len(resp) != natpmpExtAddrRespLen {
		return nil, true, fmt.Errorf("malformed NAT-PMP external address response length %d", len(resp))
	}
	extIP := make(net.IP, net.IPv4len)
	copy(extIP, resp[8:12])
	if !validExternalIP(extIP) {
		return nil, true, fmt.Errorf("NAT-PMP returned unusable external IP %v", extIP)
	}
	return extIP, false, nil
}

func buildNATPMPMapRequest(internalPort, reqExtPort int, lifetimeSecs uint32) []byte {
	req := make([]byte, 12)
	req[0] = natpmpVersion
	req[1] = natpmpOpcodeMapTCP
	// req[2:4] reserved = 0
	binary.BigEndian.PutUint16(req[4:6], uint16(internalPort))
	binary.BigEndian.PutUint16(req[6:8], uint16(reqExtPort))
	binary.BigEndian.PutUint32(req[8:12], lifetimeSecs)
	return req
}

func parseNATPMPMapResponse(resp []byte, internalPort int, deleting bool) (extPort int, lifetime time.Duration, retry bool, err error) {
	if len(resp) < natpmpMinErrorLen {
		return 0, 0, true, fmt.Errorf("truncated NAT-PMP map response (%d bytes)", len(resp))
	}
	if resp[0] != natpmpVersion {
		return 0, 0, true, fmt.Errorf("unexpected NAT-PMP version %d", resp[0])
	}
	if resp[1] != (natpmpResponseFlag | natpmpOpcodeMapTCP) {
		return 0, 0, true, fmt.Errorf("unexpected NAT-PMP opcode 0x%02x", resp[1])
	}
	code := binary.BigEndian.Uint16(resp[2:4])
	if code != 0 {
		return 0, 0, false, fmt.Errorf("NAT-PMP map error %s (%d)", natpmpResultName(code), code)
	}
	if len(resp) != natpmpMapRespLen {
		return 0, 0, true, fmt.Errorf("malformed NAT-PMP map response length %d", len(resp))
	}
	respIntPort := int(binary.BigEndian.Uint16(resp[8:10]))
	if respIntPort != internalPort {
		return 0, 0, true, fmt.Errorf("NAT-PMP internal port mismatch: got %d, want %d", respIntPort, internalPort)
	}
	extPort = int(binary.BigEndian.Uint16(resp[10:12]))
	lifeSecs := binary.BigEndian.Uint32(resp[12:16])

	if deleting {
		if extPort != 0 || lifeSecs != 0 {
			return 0, 0, true, fmt.Errorf("NAT-PMP delete returned port %d lifetime %ds", extPort, lifeSecs)
		}
		return 0, 0, false, nil
	}

	if extPort == 0 {
		return 0, 0, true, errors.New("NAT-PMP returned external port 0")
	}
	if lifeSecs == 0 {
		return 0, 0, true, errors.New("NAT-PMP returned zero lifetime")
	}
	return extPort, time.Duration(lifeSecs) * time.Second, false, nil
}

func natpmpExternalIP(ctx context.Context, gw net.IP, gwPort int, timeout time.Duration) (net.IP, error) {
	req := []byte{natpmpVersion, natpmpOpcodeExtAddr}
	var extIP net.IP
	_, err := udpExchange(ctx, gw, gwPort, req, natpmpMaxRespLen, timeout, func(resp []byte) (bool, error) {
		ip, retry, verr := parseNATPMPExtAddrResponse(resp)
		if verr == nil {
			extIP = ip
		}
		return retry, verr
	})
	return extIP, err
}

func mapPortNATPMP(ctx context.Context, gw net.IP, gwPort int, internalPort, reqExtPort int, lifetimeSecs uint32, timeout time.Duration) (portMapping, error) {
	extIP, err := natpmpExternalIP(ctx, gw, gwPort, timeout)
	if err != nil {
		return portMapping{}, err
	}
	req := buildNATPMPMapRequest(internalPort, reqExtPort, lifetimeSecs)
	var extPort int
	var granted time.Duration
	_, err = udpExchange(ctx, gw, gwPort, req, natpmpMaxRespLen, timeout, func(resp []byte) (bool, error) {
		p, lt, retry, verr := parseNATPMPMapResponse(resp, internalPort, false)
		if verr == nil {
			extPort = p
			granted = lt
		}
		return retry, verr
	})
	if err != nil {
		return portMapping{}, err
	}
	return portMapping{
		ExternalIP:   extIP,
		ExternalPort: extPort,
		InternalPort: internalPort,
		Protocol:     "nat-pmp",
		Lifetime:     granted,
		gateway:      normalizeIPv4(gw),
		gatewayPort:  gwPort,
		timeout:      timeout,
	}, nil
}

func renewPortNATPMP(ctx context.Context, m portMapping, lifetimeSecs uint32) (portMapping, error) {
	if m.gateway == nil {
		return portMapping{}, errors.New("nat-pmp renew: missing gateway")
	}
	gwPort := m.gatewayPort
	if gwPort == 0 {
		gwPort = defaultPortmapPort
	}
	reqExt := m.ExternalPort
	if reqExt == 0 {
		reqExt = m.InternalPort
	}
	return mapPortNATPMP(ctx, m.gateway, gwPort, m.InternalPort, reqExt, lifetimeSecs, m.timeout)
}

func unmapPortNATPMP(ctx context.Context, m portMapping) error {
	if m.gateway == nil {
		return errors.New("nat-pmp unmap: missing gateway")
	}
	gwPort := m.gatewayPort
	if gwPort == 0 {
		gwPort = defaultPortmapPort
	}
	// RFC 6886 §3.4: destroy a mapping by sending requested external port = 0 and lifetime = 0.
	req := buildNATPMPMapRequest(m.InternalPort, 0, 0)
	_, err := udpExchange(ctx, m.gateway, gwPort, req, natpmpMaxRespLen, m.timeout, func(resp []byte) (bool, error) {
		_, _, retry, verr := parseNATPMPMapResponse(resp, m.InternalPort, true)
		return retry, verr
	})
	return err
}
