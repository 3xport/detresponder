package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
)

const (
	llmnrPort          = 5355
	llmnrMulticastIPv4 = "224.0.0.252"
	llmnrQueryFlag     = 0x0000
	llmnrResponseFlag  = 0x8000
	dnsTypeA           = 0x0001
	dnsClassIN         = 0x0001
)

type llmnrResponse struct {
	RecvIface     string
	SenderIP      net.IP
	SenderPort    int
	TransactionID uint16
	Flags         uint16
	QuestionCount uint16
	AnswerCount   uint16
	QuestionName  string
	AnswerName    string
	RecordType    uint16
	RecordClass   uint16
	TTL           uint32
	ClaimedIP     net.IP
	RawHex        string
}

func randomLLMNRName() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate probe name: %w", err)
	}

	label := "llmnr"
	for _, v := range b {
		label += string(alphabet[int(v)%len(alphabet)])
	}
	return label, nil
}

func normalizeLLMNRName(name string) string {
	return normalizeNBNSName(name)
}

func buildLLMNRQuery(transactionID uint16, name string) ([]byte, error) {
	label := normalizeLLMNRName(name)
	if label == "" {
		return nil, fmt.Errorf("empty LLMNR name after normalization")
	}
	if len(label) > 63 {
		return nil, fmt.Errorf("LLMNR name too long: %d", len(label))
	}

	packet := make([]byte, 12+1+len(label)+1+4)
	binary.BigEndian.PutUint16(packet[0:2], transactionID)
	binary.BigEndian.PutUint16(packet[2:4], llmnrQueryFlag)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	packet[12] = byte(len(label))
	copy(packet[13:13+len(label)], []byte(label))
	packet[13+len(label)] = 0x00
	offset := 14 + len(label)
	binary.BigEndian.PutUint16(packet[offset:offset+2], dnsTypeA)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], dnsClassIN)
	return packet, nil
}

func parseLLMNRResponse(packet []byte, sender *net.UDPAddr) (*llmnrResponse, error) {
	if len(packet) < 12+1+1+4+1+1+10 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(packet))
	}

	resp := &llmnrResponse{
		SenderIP:      sender.IP,
		SenderPort:    sender.Port,
		TransactionID: binary.BigEndian.Uint16(packet[0:2]),
		Flags:         binary.BigEndian.Uint16(packet[2:4]),
		QuestionCount: binary.BigEndian.Uint16(packet[4:6]),
		AnswerCount:   binary.BigEndian.Uint16(packet[6:8]),
		RawHex:        hex.EncodeToString(packet),
	}

	offset := 12
	questionName, nextOffset, err := parseDNSStyleLabel(packet, offset)
	if err != nil {
		return nil, fmt.Errorf("parse question name: %w", err)
	}
	resp.QuestionName = questionName
	offset = nextOffset

	if len(packet) < offset+4 {
		return nil, fmt.Errorf("truncated question record")
	}
	offset += 4

	answerName, nextOffset, err := parseDNSStyleLabel(packet, offset)
	if err != nil {
		return nil, fmt.Errorf("parse answer name: %w", err)
	}
	resp.AnswerName = answerName
	offset = nextOffset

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

func parseDNSStyleLabel(packet []byte, offset int) (string, int, error) {
	if len(packet) <= offset {
		return "", 0, fmt.Errorf("missing label length")
	}
	labelLen := int(packet[offset])
	offset++
	if len(packet) < offset+labelLen+1 {
		return "", 0, fmt.Errorf("truncated label")
	}
	label := string(packet[offset : offset+labelLen])
	offset += labelLen
	if packet[offset] != 0x00 {
		return "", 0, fmt.Errorf("expected terminating null label")
	}
	offset++
	return label, offset, nil
}

func llmnrResponseSummary(resp *llmnrResponse) string {
	return fmt.Sprintf(
		"[LLMNR] recv_iface=%s sender=%s:%d txid=0x%04x flags=0x%04x questions=%d answers=%d name=%q answer_name=%q claimed_ip=%s ttl=%d raw=%s",
		resp.RecvIface,
		resp.SenderIP,
		resp.SenderPort,
		resp.TransactionID,
		resp.Flags,
		resp.QuestionCount,
		resp.AnswerCount,
		resp.QuestionName,
		resp.AnswerName,
		resp.ClaimedIP,
		resp.TTL,
		resp.RawHex,
	)
}
