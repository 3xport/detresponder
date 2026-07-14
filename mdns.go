package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
)

const (
	mdnsPort          = 5353
	mdnsMulticastIPv4 = "224.0.0.251"
	mdnsQueryFlag     = 0x0000
	mdnsResponseFlag  = 0x8400
)

type mdnsResponse struct {
	RecvIface     string
	SenderIP      net.IP
	SenderPort    int
	TransactionID uint16
	Flags         uint16
	QuestionCount uint16
	AnswerCount   uint16
	AnswerName    string
	RecordType    uint16
	RecordClass   uint16
	TTL           uint32
	ClaimedIP     net.IP
	RawHex        string
}

func randomMDNSName() (string, error) {
	label, err := randomLLMNRName()
	if err != nil {
		return "", err
	}
	return strings.ToLower(label) + ".local", nil
}

func normalizeMDNSName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	if !strings.HasSuffix(name, ".local") {
		name += ".local"
	}
	return name
}

func buildMDNSQuery(name string) ([]byte, error) {
	normalized := normalizeMDNSName(name)
	if normalized == "" {
		return nil, fmt.Errorf("empty mDNS name after normalization")
	}
	wireName, err := buildDNSNameWire(normalized)
	if err != nil {
		return nil, err
	}

	packet := make([]byte, 12+len(wireName)+4)
	binary.BigEndian.PutUint16(packet[2:4], mdnsQueryFlag)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	copy(packet[12:], wireName)
	offset := 12 + len(wireName)
	binary.BigEndian.PutUint16(packet[offset:offset+2], dnsTypeA)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], dnsClassIN)
	return packet, nil
}

func buildDNSNameWire(name string) ([]byte, error) {
	labels := strings.Split(strings.Trim(name, "."), ".")
	if len(labels) == 0 {
		return nil, fmt.Errorf("invalid DNS name")
	}

	size := 1
	for _, label := range labels {
		if label == "" {
			return nil, fmt.Errorf("invalid empty label in %q", name)
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label %q too long", label)
		}
		size += 1 + len(label)
	}

	wire := make([]byte, 0, size)
	for _, label := range labels {
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	wire = append(wire, 0x00)
	return wire, nil
}

func parseMDNSResponse(packet []byte, sender *net.UDPAddr) (*mdnsResponse, error) {
	if len(packet) < 12+1+1+10 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(packet))
	}

	resp := &mdnsResponse{
		SenderIP:      sender.IP,
		SenderPort:    sender.Port,
		TransactionID: binary.BigEndian.Uint16(packet[0:2]),
		Flags:         binary.BigEndian.Uint16(packet[2:4]),
		QuestionCount: binary.BigEndian.Uint16(packet[4:6]),
		AnswerCount:   binary.BigEndian.Uint16(packet[6:8]),
		RawHex:        hex.EncodeToString(packet),
	}

	answerName, nextOffset, err := parseDNSName(packet, 12)
	if err != nil {
		return nil, fmt.Errorf("parse answer name: %w", err)
	}
	resp.AnswerName = answerName
	offset := nextOffset
	if len(packet) < offset+10 {
		return nil, fmt.Errorf("truncated answer record")
	}

	resp.RecordType = binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	resp.RecordClass = binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	resp.TTL = binary.BigEndian.Uint32(packet[offset : offset+4])
	offset += 4
	rdLength := int(binary.BigEndian.Uint16(packet[offset : offset+2]))
	offset += 2
	if rdLength != 4 {
		return nil, fmt.Errorf("unexpected RDATA length: %d", rdLength)
	}
	if len(packet) < offset+rdLength {
		return nil, fmt.Errorf("truncated RDATA")
	}
	resp.ClaimedIP = net.IPv4(packet[offset], packet[offset+1], packet[offset+2], packet[offset+3]).To4()
	return resp, nil
}

func parseDNSName(packet []byte, offset int) (string, int, error) {
	var labels []string
	for {
		if len(packet) <= offset {
			return "", 0, fmt.Errorf("missing label length")
		}
		labelLen := int(packet[offset])
		offset++
		if labelLen == 0 {
			break
		}
		if labelLen&0xc0 != 0 {
			return "", 0, fmt.Errorf("compressed DNS names are not supported")
		}
		if len(packet) < offset+labelLen {
			return "", 0, fmt.Errorf("truncated label")
		}
		labels = append(labels, string(packet[offset:offset+labelLen]))
		offset += labelLen
	}
	return strings.Join(labels, "."), offset, nil
}

func mdnsResponseSummary(resp *mdnsResponse) string {
	return fmt.Sprintf(
		"[MDNS] recv_iface=%s sender=%s:%d txid=0x%04x flags=0x%04x questions=%d answers=%d name=%q claimed_ip=%s ttl=%d raw=%s",
		resp.RecvIface,
		resp.SenderIP,
		resp.SenderPort,
		resp.TransactionID,
		resp.Flags,
		resp.QuestionCount,
		resp.AnswerCount,
		resp.AnswerName,
		resp.ClaimedIP,
		resp.TTL,
		resp.RawHex,
	)
}
