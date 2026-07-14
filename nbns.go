package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"unicode"
)

const (
	nbnsPort      = 137
	nbnsQueryFlag = 0x0110
	nbnsNameQuery = 0x0020
	nbnsClassIN   = 0x0001
)

type probeTarget struct {
	ifaceName string
	localIP   net.IP
	targetIP  net.IP
}

type nbnsResponse struct {
	RecvIface     string
	SenderIP      net.IP
	SenderPort    int
	TransactionID uint16
	Flags         uint16
	AnswerCount   uint16
	EncodedName   string
	DecodedName   string
	RecordType    uint16
	RecordClass   uint16
	TTL           uint32
	RecordFlags   uint16
	ClaimedIP     net.IP
	RawHex        string
}

func randomTransactionID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("generate transaction id: %w", err)
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func randomNBNSName() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate probe name: %w", err)
	}

	name := strings.Builder{}
	name.WriteString("HP")
	for _, v := range b {
		name.WriteByte(alphabet[int(v)%len(alphabet)])
	}
	return name.String(), nil
}

func normalizeNBNSName(name string) string {
	name = strings.ToUpper(strings.TrimSpace(name))
	name = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return -1
	}, name)
	if len(name) > 15 {
		name = name[:15]
	}
	return name
}

func encodeNetBIOSName(name string, suffix byte) ([]byte, string, error) {
	name = normalizeNBNSName(name)
	if name == "" {
		return nil, "", fmt.Errorf("empty NetBIOS name after normalization")
	}

	padded := fmt.Sprintf("%-15s", name)
	fullName := []byte(padded + string([]byte{suffix}))
	encoded := make([]byte, 32)
	for i, b := range fullName {
		encoded[i*2] = 'A' + ((b >> 4) & 0x0f)
		encoded[i*2+1] = 'A' + (b & 0x0f)
	}

	wire := make([]byte, 34)
	wire[0] = 0x20
	copy(wire[1:], encoded)
	wire[33] = 0x00
	return wire, string(encoded), nil
}

func decodeNetBIOSName(encoded []byte) (string, error) {
	if len(encoded) != 32 {
		return "", fmt.Errorf("encoded name must be 32 bytes, got %d", len(encoded))
	}

	decoded := make([]byte, 16)
	for i := 0; i < 32; i += 2 {
		hi := encoded[i]
		lo := encoded[i+1]
		if hi < 'A' || hi > 'P' || lo < 'A' || lo > 'P' {
			return "", fmt.Errorf("invalid NetBIOS name encoding")
		}
		decoded[i/2] = ((hi - 'A') << 4) | (lo - 'A')
	}

	name := strings.TrimRight(string(decoded[:15]), " ")
	return strings.TrimRight(name, "\x00"), nil
}

func buildNBNSQuery(transactionID uint16, name string) ([]byte, string, error) {
	encodedName, encodedText, err := encodeNetBIOSName(name, 0x00)
	if err != nil {
		return nil, "", err
	}

	packet := make([]byte, 12+len(encodedName)+4)
	binary.BigEndian.PutUint16(packet[0:2], transactionID)
	binary.BigEndian.PutUint16(packet[2:4], nbnsQueryFlag)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	copy(packet[12:], encodedName)
	binary.BigEndian.PutUint16(packet[12+len(encodedName):12+len(encodedName)+2], nbnsNameQuery)
	binary.BigEndian.PutUint16(packet[12+len(encodedName)+2:], nbnsClassIN)
	return packet, encodedText, nil
}

func parseNBNSResponse(packet []byte, sender *net.UDPAddr) (*nbnsResponse, error) {
	if len(packet) < 12+34+14 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(packet))
	}

	resp := &nbnsResponse{
		SenderIP:      sender.IP,
		SenderPort:    sender.Port,
		TransactionID: binary.BigEndian.Uint16(packet[0:2]),
		Flags:         binary.BigEndian.Uint16(packet[2:4]),
		AnswerCount:   binary.BigEndian.Uint16(packet[6:8]),
		RawHex:        hex.EncodeToString(packet),
	}

	offset := 12
	labelLen := int(packet[offset])
	offset++
	if labelLen != 32 {
		return nil, fmt.Errorf("unexpected NBNS name length: %d", labelLen)
	}
	if len(packet) < offset+labelLen+1+14 {
		return nil, fmt.Errorf("truncated NBNS answer")
	}

	encoded := packet[offset : offset+labelLen]
	resp.EncodedName = string(encoded)
	decoded, err := decodeNetBIOSName(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode name: %w", err)
	}
	resp.DecodedName = decoded
	offset += labelLen

	if packet[offset] != 0x00 {
		return nil, fmt.Errorf("expected terminating null label")
	}
	offset++

	resp.RecordType = binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	resp.RecordClass = binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	resp.TTL = binary.BigEndian.Uint32(packet[offset : offset+4])
	offset += 4

	rdLength := int(binary.BigEndian.Uint16(packet[offset : offset+2]))
	offset += 2
	if rdLength != 6 {
		return nil, fmt.Errorf("unexpected RDATA length: %d", rdLength)
	}
	if len(packet) < offset+rdLength {
		return nil, fmt.Errorf("truncated RDATA")
	}

	resp.RecordFlags = binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	resp.ClaimedIP = net.IPv4(packet[offset], packet[offset+1], packet[offset+2], packet[offset+3]).To4()
	return resp, nil
}

func responseSummary(resp *nbnsResponse) string {
	return fmt.Sprintf(
		"[NBNS] recv_iface=%s sender=%s:%d txid=0x%04x flags=0x%04x answers=%d name=%q claimed_ip=%s ttl=%d record_flags=0x%04x raw=%s",
		resp.RecvIface,
		resp.SenderIP,
		resp.SenderPort,
		resp.TransactionID,
		resp.Flags,
		resp.AnswerCount,
		resp.DecodedName,
		resp.ClaimedIP,
		resp.TTL,
		resp.RecordFlags,
		resp.RawHex,
	)
}
