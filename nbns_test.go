package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestEncodeDecodeNetBIOSName(t *testing.T) {
	wire, encoded, err := encodeNetBIOSName("wpad-host", 0x00)
	if err != nil {
		t.Fatalf("encodeNetBIOSName() error = %v", err)
	}
	if got, want := len(wire), 34; got != want {
		t.Fatalf("wire length = %d, want %d", got, want)
	}
	if got, want := encoded, "FHFAEBEECNEIEPFDFECACACACACACAAA"; got != want {
		t.Fatalf("encoded name = %q, want %q", got, want)
	}

	decoded, err := decodeNetBIOSName([]byte(encoded))
	if err != nil {
		t.Fatalf("decodeNetBIOSName() error = %v", err)
	}
	if got, want := decoded, "WPAD-HOST"; got != want {
		t.Fatalf("decoded name = %q, want %q", got, want)
	}
}

func TestBuildAndParseNBNSResponse(t *testing.T) {
	query, encoded, err := buildNBNSQuery(0x1337, "honeypot")
	if err != nil {
		t.Fatalf("buildNBNSQuery() error = %v", err)
	}
	if got := binary.BigEndian.Uint16(query[2:4]); got != nbnsQueryFlag {
		t.Fatalf("query flags = 0x%04x, want 0x%04x", got, nbnsQueryFlag)
	}
	if got := binary.BigEndian.Uint16(query[4:6]); got != 1 {
		t.Fatalf("question count = %d, want 1", got)
	}

	response := make([]byte, 62)
	binary.BigEndian.PutUint16(response[0:2], 0x1337)
	binary.BigEndian.PutUint16(response[2:4], 0x8500)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response[12] = 0x20
	copy(response[13:45], []byte(encoded))
	binary.BigEndian.PutUint16(response[46:48], nbnsNameQuery)
	binary.BigEndian.PutUint16(response[48:50], nbnsClassIN)
	binary.BigEndian.PutUint32(response[50:54], 0x000493e0)
	binary.BigEndian.PutUint16(response[54:56], 6)
	binary.BigEndian.PutUint16(response[56:58], 0)
	copy(response[58:62], net.IPv4(127, 0, 0, 1).To4())

	parsed, err := parseNBNSResponse(response, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 137})
	if err != nil {
		t.Fatalf("parseNBNSResponse() error = %v", err)
	}
	if got, want := parsed.DecodedName, "HONEYPOT"; got != want {
		t.Fatalf("decoded name = %q, want %q", got, want)
	}
	if got, want := parsed.ClaimedIP.String(), "127.0.0.1"; got != want {
		t.Fatalf("claimed ip = %q, want %q", got, want)
	}
	if got, want := parsed.Flags, uint16(0x8500); got != want {
		t.Fatalf("flags = 0x%04x, want 0x%04x", got, want)
	}
}

func TestBuildAndParseLLMNRResponse(t *testing.T) {
	query, err := buildLLMNRQuery(0x4242, "fileshare")
	if err != nil {
		t.Fatalf("buildLLMNRQuery() error = %v", err)
	}
	if got := binary.BigEndian.Uint16(query[2:4]); got != llmnrQueryFlag {
		t.Fatalf("query flags = 0x%04x, want 0x%04x", got, llmnrQueryFlag)
	}
	if got := binary.BigEndian.Uint16(query[4:6]); got != 1 {
		t.Fatalf("question count = %d, want 1", got)
	}

	response := make([]byte, 12)
	binary.BigEndian.PutUint16(response[0:2], 0x4242)
	binary.BigEndian.PutUint16(response[2:4], llmnrResponseFlag)
	binary.BigEndian.PutUint16(response[4:6], 1)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, byte(len("fileshare")))
	response = append(response, []byte("fileshare")...)
	response = append(response, 0x00)
	response = binary.BigEndian.AppendUint16(response, dnsTypeA)
	response = binary.BigEndian.AppendUint16(response, dnsClassIN)
	response = append(response, byte(len("fileshare")))
	response = append(response, []byte("fileshare")...)
	response = append(response, 0x00)
	response = binary.BigEndian.AppendUint16(response, dnsTypeA)
	response = binary.BigEndian.AppendUint16(response, dnsClassIN)
	response = binary.BigEndian.AppendUint32(response, 0x0000001e)
	response = binary.BigEndian.AppendUint16(response, 4)
	response = append(response, 10, 44, 55, 1)

	parsed, err := parseLLMNRResponse(response, &net.UDPAddr{IP: net.IPv4(10, 44, 55, 1), Port: llmnrPort})
	if err != nil {
		t.Fatalf("parseLLMNRResponse() error = %v", err)
	}
	if got, want := parsed.QuestionName, "fileshare"; got != want {
		t.Fatalf("question name = %q, want %q", got, want)
	}
	if got, want := parsed.AnswerName, "fileshare"; got != want {
		t.Fatalf("answer name = %q, want %q", got, want)
	}
	if got, want := parsed.ClaimedIP.String(), "10.44.55.1"; got != want {
		t.Fatalf("claimed ip = %q, want %q", got, want)
	}
}

func TestBuildAndParseMDNSResponse(t *testing.T) {
	query, err := buildMDNSQuery("printer.local")
	if err != nil {
		t.Fatalf("buildMDNSQuery() error = %v", err)
	}
	if got := binary.BigEndian.Uint16(query[2:4]); got != mdnsQueryFlag {
		t.Fatalf("query flags = 0x%04x, want 0x%04x", got, mdnsQueryFlag)
	}
	if got := binary.BigEndian.Uint16(query[4:6]); got != 1 {
		t.Fatalf("question count = %d, want 1", got)
	}

	nameWire, err := buildDNSNameWire("printer.local")
	if err != nil {
		t.Fatalf("buildDNSNameWire() error = %v", err)
	}
	response := make([]byte, 12)
	binary.BigEndian.PutUint16(response[2:4], mdnsResponseFlag)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, nameWire...)
	response = binary.BigEndian.AppendUint16(response, dnsTypeA)
	response = binary.BigEndian.AppendUint16(response, dnsClassIN)
	response = binary.BigEndian.AppendUint32(response, 0x00000078)
	response = binary.BigEndian.AppendUint16(response, 4)
	response = append(response, 10, 44, 55, 1)

	parsed, err := parseMDNSResponse(response, &net.UDPAddr{IP: net.IPv4(10, 44, 55, 1), Port: mdnsPort})
	if err != nil {
		t.Fatalf("parseMDNSResponse() error = %v", err)
	}
	if got, want := parsed.AnswerName, "printer.local"; got != want {
		t.Fatalf("answer name = %q, want %q", got, want)
	}
	if got, want := parsed.ClaimedIP.String(), "10.44.55.1"; got != want {
		t.Fatalf("claimed ip = %q, want %q", got, want)
	}
}
