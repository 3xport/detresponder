package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const (
	dhcpClientPort   = 68
	dhcpServerPort   = 67
	dhcpv6ClientPort = 546
	dhcpv6ServerPort = 547

	dhcpBootRequest = 1
	dhcpBootReply   = 2

	dhcpMessageDiscover = 1
	dhcpMessageOffer    = 2
	dhcpMessageRequest  = 3
	dhcpMessageAck      = 5
	dhcpMessageInform   = 8

	dhcpOptSubnetMask   = 1
	dhcpOptRouter       = 3
	dhcpOptDNS          = 6
	dhcpOptHostname     = 12
	dhcpOptDomainName   = 15
	dhcpOptRequestedIP  = 50
	dhcpOptLeaseTime    = 51
	dhcpOptMessageType  = 53
	dhcpOptServerID     = 54
	dhcpOptParamReqList = 55
	dhcpOptClientID     = 61
	dhcpOptWPAD         = 252

	dhcpv6MsgSolicit            = 1
	dhcpv6MsgAdvertise          = 2
	dhcpv6MsgReply              = 7
	dhcpv6MsgInformationRequest = 11

	dhcpv6OptClientID   = 1
	dhcpv6OptServerID   = 2
	dhcpv6OptORO        = 6
	dhcpv6OptElapsed    = 8
	dhcpv6OptDNS        = 23
	dhcpv6OptDomainList = 24
	dhcpv6OptInfMaxRT   = 83
)

type dhcpResponse struct {
	RecvIface      string
	SenderIP       net.IP
	TransactionID  uint32
	MessageType    byte
	ServerID       net.IP
	YourIP         net.IP
	Router         []net.IP
	DNSServers     []net.IP
	DomainName     string
	WPAD           string
	LeaseTime      uint32
	RawHex         string
	Classification string
	Reasons        []string
}

type dhcpv6Response struct {
	RecvIface      string
	SenderIP       net.IP
	TransactionID  [3]byte
	MessageType    byte
	DNSServers     []net.IP
	DomainList     []string
	RawHex         string
	Classification string
	Reasons        []string
}

func runDHCP(ctx context.Context, ifaceName string, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) error {
	fmt.Printf("Protocol: DHCP\n")
	iface, ip, broadcast, err := ifaceIPv4Config(ifaceName)
	if err != nil {
		return err
	}
	fmt.Printf("DHCP interface IP: %s\n", ip)
	fmt.Printf("DHCP interface MAC: %s\n", iface.HardwareAddr)

	responses, err := sendDHCPProbesAndCollect(ctx, iface, ip, broadcast, dedup, retriesSpecified, retries, interval, timeout)
	if err != nil {
		return err
	}
	if !retriesSpecified {
		return nil
	}
	if len(responses) == 0 {
		return fmt.Errorf("no DHCP responses received before timeout")
	}
	fmt.Printf("Detected %d DHCP response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(dhcpResponseSummary(resp))
	}
	return nil
}

func runDHCPBounded(ctx context.Context, ifaceName string, dedup bool, retries int, interval, timeout time.Duration, detected *bool) error {
	fmt.Printf("Protocol: DHCP\n")
	iface, ip, broadcast, err := ifaceIPv4Config(ifaceName)
	if err != nil {
		return err
	}
	fmt.Printf("DHCP interface IP: %s\n", ip)
	fmt.Printf("DHCP interface MAC: %s\n", iface.HardwareAddr)
	responses, err := sendDHCPProbesAndCollect(ctx, iface, ip, broadcast, dedup, true, retries, interval, timeout)
	if err != nil {
		return err
	}
	if len(responses) == 0 {
		fmt.Println("[DHCP] Detected 0 response(s)")
		return nil
	}
	*detected = true
	fmt.Printf("Detected %d DHCP response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(dhcpResponseSummary(resp))
	}
	return nil
}

func ifaceIPv4Config(ifaceName string) (*net.Interface, net.IP, net.IP, error) {
	if ifaceName == "" {
		return nil, nil, nil, fmt.Errorf("DHCP probing requires -iface")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resolve interface %q: %w", ifaceName, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list addresses for %q: %w", ifaceName, err)
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
			local := ipNet.IP.To4()
			broadcast := make(net.IP, len(local))
			for i := range local {
				broadcast[i] = local[i] | ^ipNet.Mask[i]
			}
			return iface, local, broadcast.To4(), nil
		}
	}
	return nil, nil, nil, fmt.Errorf("interface %q has no IPv4 address for DHCPINFORM", ifaceName)
}

func sendDHCPProbesAndCollect(ctx context.Context, iface *net.Interface, ifaceIP, broadcastIP net.IP, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) ([]*dhcpResponse, error) {
	localAddr := &net.UDPAddr{IP: ifaceIP, Port: dhcpClientPort}
	conn, err := net.ListenUDP("udp4", localAddr)
	if err != nil {
		return nil, fmt.Errorf("listen DHCP client socket on %s: %w", localAddr, err)
	}
	defer conn.Close()
	if err := enableBroadcast(conn); err != nil {
		return nil, err
	}
	if err := enablePktInfo(conn, "udp4"); err != nil {
		return nil, fmt.Errorf("enable packet info on %s: %w", localAddr, err)
	}

	xid, packet, err := buildDHCPInform(iface, ifaceIP)
	if err != nil {
		return nil, err
	}
	fmt.Printf("DHCP transaction ID: 0x%08x\n", xid)

	sendRound := func() error {
		remote := &net.UDPAddr{IP: broadcastIP, Port: dhcpServerPort}
		_, err := conn.WriteToUDP(packet, remote)
		if err != nil {
			return fmt.Errorf("send DHCPINFORM to %s: %w", remote, err)
		}
		return nil
	}

	type dedupeKey struct {
		senderIP string
		rawHex   string
	}
	seen := make(map[dedupeKey]bool)
	var responses []*dhcpResponse
	buf := make([]byte, 4096)

	collectOnce := func() error {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		for {
			n, addr, recvIface, err := readFromUDPWithIface(conn, buf, "udp4")
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					return nil
				}
				return fmt.Errorf("read DHCP response: %w", err)
			}
			resp, err := parseDHCPResponse(buf[:n], addr, xid)
			if err != nil {
				fmt.Fprintf(os.Stderr, "warning: unable to parse DHCP packet from %s: %v\n", addr, err)
				continue
			}
			resp.RecvIface = recvIface
			key := dedupeKey{senderIP: resp.SenderIP.String(), rawHex: resp.RawHex}
			if dedup && seen[key] {
				continue
			}
			if dedup {
				seen[key] = true
			}
			responses = append(responses, resp)
			if !retriesSpecified {
				fmt.Println(dhcpResponseSummary(resp))
			}
		}
	}

	if retriesSpecified {
		for round := 0; round < retries; round++ {
			if err := sendRound(); err != nil {
				return nil, err
			}
			if round+1 < retries {
				time.Sleep(interval)
			}
		}
		return responses, collectOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if err := sendRound(); err != nil {
		return nil, err
	}
	for {
		if err := collectOnce(); err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return responses, nil
		case <-ticker.C:
			if err := sendRound(); err != nil {
				return nil, err
			}
		}
	}
}

func buildDHCPInform(iface *net.Interface, ifaceIP net.IP) (uint32, []byte, error) {
	var xidBytes [4]byte
	if _, err := rand.Read(xidBytes[:]); err != nil {
		return 0, nil, err
	}
	xid := binary.BigEndian.Uint32(xidBytes[:])
	mac := iface.HardwareAddr
	if len(mac) < 6 {
		return 0, nil, fmt.Errorf("interface %q does not expose a usable MAC for DHCP", iface.Name)
	}

	packet := make([]byte, 240)
	packet[0] = dhcpBootRequest
	packet[1] = 1
	packet[2] = 6
	binary.BigEndian.PutUint32(packet[4:8], xid)
	binary.BigEndian.PutUint16(packet[10:12], 0x8000)
	copy(packet[12:16], ifaceIP.To4())
	copy(packet[28:34], mac[:6])
	copy(packet[236:240], []byte{0x63, 0x82, 0x53, 0x63})

	options := make([]byte, 0, 64)
	options = append(options, dhcpOptMessageType, 1, dhcpMessageInform)
	options = append(options, dhcpOptClientID, 7, 1)
	options = append(options, mac[:6]...)
	host := []byte(normalizeNBNSName(iface.Name))
	if len(host) == 0 {
		host = []byte("HONEYPOT")
	}
	options = append(options, dhcpOptHostname, byte(len(host)))
	options = append(options, host...)
	prl := []byte{dhcpOptSubnetMask, dhcpOptRouter, dhcpOptDNS, dhcpOptDomainName, dhcpOptServerID, dhcpOptLeaseTime, dhcpOptWPAD}
	options = append(options, dhcpOptParamReqList, byte(len(prl)))
	options = append(options, prl...)
	options = append(options, 255)
	return xid, append(packet, options...), nil
}

func parseDHCPResponse(packet []byte, sender *net.UDPAddr, expectedXID uint32) (*dhcpResponse, error) {
	if len(packet) < 240 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(packet))
	}
	if packet[0] != dhcpBootReply {
		return nil, fmt.Errorf("not a BOOTREPLY")
	}
	xid := binary.BigEndian.Uint32(packet[4:8])
	if xid != expectedXID {
		return nil, fmt.Errorf("transaction id mismatch")
	}
	if !equalBytes(packet[236:240], []byte{0x63, 0x82, 0x53, 0x63}) {
		return nil, fmt.Errorf("missing DHCP magic cookie")
	}

	opts := parseDHCPv4Options(packet[240:])
	resp := &dhcpResponse{
		SenderIP:      sender.IP,
		TransactionID: xid,
		YourIP:        net.IPv4(packet[16], packet[17], packet[18], packet[19]).To4(),
		RawHex:        hex.EncodeToString(packet),
	}
	if v, ok := opts[dhcpOptMessageType]; ok && len(v) > 0 {
		resp.MessageType = v[0]
	}
	if v, ok := opts[dhcpOptServerID]; ok && len(v) == 4 {
		resp.ServerID = net.IP(v).To4()
	}
	if v, ok := opts[dhcpOptRouter]; ok {
		resp.Router = parseIPv4List(v)
	}
	if v, ok := opts[dhcpOptDNS]; ok {
		resp.DNSServers = parseIPv4List(v)
	}
	if v, ok := opts[dhcpOptDomainName]; ok {
		resp.DomainName = string(v)
	}
	if v, ok := opts[dhcpOptWPAD]; ok {
		resp.WPAD = string(v)
	}
	if v, ok := opts[dhcpOptLeaseTime]; ok && len(v) == 4 {
		resp.LeaseTime = binary.BigEndian.Uint32(v)
	}
	resp.Classification, resp.Reasons = classifyDHCPResponse(resp)
	return resp, nil
}

func parseDHCPv4Options(data []byte) map[byte][]byte {
	opts := make(map[byte][]byte)
	for i := 0; i < len(data); {
		code := data[i]
		i++
		if code == 0 {
			continue
		}
		if code == 255 {
			break
		}
		if i >= len(data) {
			break
		}
		l := int(data[i])
		i++
		if i+l > len(data) {
			break
		}
		opts[code] = append([]byte(nil), data[i:i+l]...)
		i += l
	}
	return opts
}

func parseIPv4List(data []byte) []net.IP {
	var ips []net.IP
	for i := 0; i+4 <= len(data); i += 4 {
		ips = append(ips, net.IPv4(data[i], data[i+1], data[i+2], data[i+3]).To4())
	}
	return ips
}

func classifyDHCPResponse(resp *dhcpResponse) (string, []string) {
	var reasons []string
	if resp.WPAD != "" {
		reasons = append(reasons, "contains option 252 WPAD URL")
	}
	if resp.ServerID != nil && resp.ServerID.Equal(resp.SenderIP) {
		reasons = append(reasons, "server identifier matches sender IP")
	}
	for _, dns := range resp.DNSServers {
		if dns.Equal(resp.SenderIP) || (resp.ServerID != nil && dns.Equal(resp.ServerID)) {
			reasons = append(reasons, "advertised DNS server matches responder IP")
			break
		}
	}
	if resp.LeaseTime > 0 && resp.LeaseTime <= 30 {
		reasons = append(reasons, fmt.Sprintf("very short lease time %ds", resp.LeaseTime))
	}
	if len(reasons) > 0 {
		return "rogue-like", reasons
	}
	return "ordinary/unknown", reasons
}

func dhcpResponseSummary(resp *dhcpResponse) string {
	return fmt.Sprintf(
		"[DHCP] recv_iface=%s sender=%s xid=0x%08x msg=%s server_id=%s yiaddr=%s router=%s dns=%s domain=%q wpad=%q lease=%ds classification=%s reasons=%q raw=%s",
		resp.RecvIface,
		resp.SenderIP,
		resp.TransactionID,
		dhcpMessageName(resp.MessageType),
		resp.ServerID,
		resp.YourIP,
		ipListString(resp.Router),
		ipListString(resp.DNSServers),
		resp.DomainName,
		resp.WPAD,
		resp.LeaseTime,
		resp.Classification,
		strings.Join(resp.Reasons, "; "),
		resp.RawHex,
	)
}

func dhcpMessageName(t byte) string {
	switch t {
	case dhcpMessageOffer:
		return "OFFER"
	case dhcpMessageAck:
		return "ACK"
	case dhcpMessageInform:
		return "INFORM"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

func ipListString(ips []net.IP) string {
	if len(ips) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ips))
	for _, ip := range ips {
		parts = append(parts, ip.String())
	}
	return strings.Join(parts, ",")
}

func runDHCPv6(ctx context.Context, ifaceName string, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) error {
	fmt.Printf("Protocol: DHCPv6\n")
	iface, mac, err := ifaceMAC(ifaceName)
	if err != nil {
		return err
	}
	fmt.Printf("DHCPv6 interface MAC: %s\n", mac)

	responses, err := sendDHCPv6ProbesAndCollect(ctx, iface, mac, dedup, retriesSpecified, retries, interval, timeout)
	if err != nil {
		return err
	}
	if !retriesSpecified {
		return nil
	}
	if len(responses) == 0 {
		return fmt.Errorf("no DHCPv6 responses received before timeout")
	}
	fmt.Printf("Detected %d DHCPv6 response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(dhcpv6ResponseSummary(resp))
	}
	return nil
}

func runDHCPv6Bounded(ctx context.Context, ifaceName string, dedup bool, retries int, interval, timeout time.Duration, detected *bool) error {
	fmt.Printf("Protocol: DHCPv6\n")
	iface, mac, err := ifaceMAC(ifaceName)
	if err != nil {
		return err
	}
	fmt.Printf("DHCPv6 interface MAC: %s\n", mac)
	responses, err := sendDHCPv6ProbesAndCollect(ctx, iface, mac, dedup, true, retries, interval, timeout)
	if err != nil {
		return err
	}
	if len(responses) == 0 {
		fmt.Println("[DHCPv6] Detected 0 response(s)")
		return nil
	}
	*detected = true
	fmt.Printf("Detected %d DHCPv6 response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(dhcpv6ResponseSummary(resp))
	}
	return nil
}

func ifaceMAC(ifaceName string) (*net.Interface, net.HardwareAddr, error) {
	if ifaceName == "" {
		return nil, nil, fmt.Errorf("DHCPv6 probing requires -iface")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, nil, err
	}
	if len(iface.HardwareAddr) < 6 {
		return nil, nil, fmt.Errorf("interface %q does not expose a MAC for DHCPv6 client-id", ifaceName)
	}
	return iface, iface.HardwareAddr, nil
}

func sendDHCPv6ProbesAndCollect(ctx context.Context, iface *net.Interface, mac net.HardwareAddr, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) ([]*dhcpv6Response, error) {
	localAddr := &net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6ClientPort, Zone: iface.Name}
	conn, err := net.ListenUDP("udp6", localAddr)
	if err != nil {
		return nil, fmt.Errorf("listen DHCPv6 client socket on %s: %w", localAddr, err)
	}
	defer conn.Close()
	if err := enablePktInfo(conn, "udp6"); err != nil {
		return nil, fmt.Errorf("enable packet info on %s: %w", localAddr, err)
	}

	txid, packet, err := buildDHCPv6InformationRequest(mac)
	if err != nil {
		return nil, err
	}
	fmt.Printf("DHCPv6 transaction ID: %x\n", txid)

	sendRound := func() error {
		remote := &net.UDPAddr{IP: net.ParseIP("ff02::1:2"), Port: dhcpv6ServerPort, Zone: iface.Name}
		_, err := conn.WriteToUDP(packet, remote)
		if err != nil {
			return fmt.Errorf("send DHCPv6 INFORMATION-REQUEST to %s: %w", remote, err)
		}
		return nil
	}

	type dedupeKey struct {
		senderIP string
		rawHex   string
	}
	seen := make(map[dedupeKey]bool)
	var responses []*dhcpv6Response
	buf := make([]byte, 4096)

	collectOnce := func() error {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		for {
			n, addr, recvIface, err := readFromUDPWithIface(conn, buf, "udp6")
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					return nil
				}
				return fmt.Errorf("read DHCPv6 response: %w", err)
			}
			resp, err := parseDHCPv6Response(buf[:n], addr, txid)
			if err != nil {
				fmt.Fprintf(os.Stderr, "warning: unable to parse DHCPv6 packet from %s: %v\n", addr, err)
				continue
			}
			resp.RecvIface = recvIface
			key := dedupeKey{senderIP: resp.SenderIP.String(), rawHex: resp.RawHex}
			if dedup && seen[key] {
				continue
			}
			if dedup {
				seen[key] = true
			}
			responses = append(responses, resp)
			if !retriesSpecified {
				fmt.Println(dhcpv6ResponseSummary(resp))
			}
		}
	}

	if retriesSpecified {
		for round := 0; round < retries; round++ {
			if err := sendRound(); err != nil {
				return nil, err
			}
			if round+1 < retries {
				time.Sleep(interval)
			}
		}
		return responses, collectOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if err := sendRound(); err != nil {
		return nil, err
	}
	for {
		if err := collectOnce(); err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return responses, nil
		case <-ticker.C:
			if err := sendRound(); err != nil {
				return nil, err
			}
		}
	}
}

func buildDHCPv6InformationRequest(mac net.HardwareAddr) ([3]byte, []byte, error) {
	var txid [3]byte
	if _, err := rand.Read(txid[:]); err != nil {
		return txid, nil, err
	}
	packet := []byte{dhcpv6MsgInformationRequest, txid[0], txid[1], txid[2]}
	packet = append(packet, buildDHCPv6Option(dhcpv6OptClientID, buildDUIDLL(mac))...)
	packet = append(packet, buildDHCPv6Option(dhcpv6OptElapsed, []byte{0x00, 0x00})...)
	oro := make([]byte, 0, 6)
	oro = binary.BigEndian.AppendUint16(oro, dhcpv6OptDNS)
	oro = binary.BigEndian.AppendUint16(oro, dhcpv6OptDomainList)
	oro = binary.BigEndian.AppendUint16(oro, dhcpv6OptInfMaxRT)
	packet = append(packet, buildDHCPv6Option(dhcpv6OptORO, oro)...)
	return txid, packet, nil
}

func buildDUIDLL(mac net.HardwareAddr) []byte {
	data := make([]byte, 0, 10)
	data = binary.BigEndian.AppendUint16(data, 3)
	data = binary.BigEndian.AppendUint16(data, 1)
	data = append(data, mac[:6]...)
	return data
}

func buildDHCPv6Option(code uint16, value []byte) []byte {
	out := make([]byte, 0, 4+len(value))
	out = binary.BigEndian.AppendUint16(out, code)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	out = append(out, value...)
	return out
}

func parseDHCPv6Response(packet []byte, sender *net.UDPAddr, expectedTxid [3]byte) (*dhcpv6Response, error) {
	if len(packet) < 4 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(packet))
	}
	if packet[0] != dhcpv6MsgReply && packet[0] != dhcpv6MsgAdvertise {
		return nil, fmt.Errorf("unexpected DHCPv6 message type %d", packet[0])
	}
	var txid [3]byte
	copy(txid[:], packet[1:4])
	if txid != expectedTxid {
		return nil, fmt.Errorf("transaction id mismatch")
	}
	opts := parseDHCPv6Options(packet[4:])
	resp := &dhcpv6Response{
		SenderIP:      sender.IP,
		TransactionID: txid,
		MessageType:   packet[0],
		RawHex:        hex.EncodeToString(packet),
	}
	if v, ok := opts[dhcpv6OptDNS]; ok {
		resp.DNSServers = parseIPv6List(v)
	}
	if v, ok := opts[dhcpv6OptDomainList]; ok {
		resp.DomainList = parseDHCPv6DomainList(v)
	}
	resp.Classification, resp.Reasons = classifyDHCPv6Response(resp)
	return resp, nil
}

func parseDHCPv6Options(data []byte) map[uint16][]byte {
	opts := make(map[uint16][]byte)
	for i := 0; i+4 <= len(data); {
		code := binary.BigEndian.Uint16(data[i : i+2])
		l := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
		i += 4
		if i+l > len(data) {
			break
		}
		opts[code] = append([]byte(nil), data[i:i+l]...)
		i += l
	}
	return opts
}

func parseIPv6List(data []byte) []net.IP {
	var ips []net.IP
	for i := 0; i+16 <= len(data); i += 16 {
		ips = append(ips, net.IP(data[i:i+16]))
	}
	return ips
}

func parseDHCPv6DomainList(data []byte) []string {
	var domains []string
	for i := 0; i < len(data); {
		var labels []string
		for {
			if i >= len(data) {
				return domains
			}
			l := int(data[i])
			i++
			if l == 0 {
				break
			}
			if i+l > len(data) {
				return domains
			}
			labels = append(labels, string(data[i:i+l]))
			i += l
		}
		if len(labels) > 0 {
			domains = append(domains, strings.Join(labels, "."))
		}
	}
	return domains
}

func classifyDHCPv6Response(resp *dhcpv6Response) (string, []string) {
	var reasons []string
	for _, dns := range resp.DNSServers {
		if dns.Equal(resp.SenderIP) {
			reasons = append(reasons, "advertised DNS server matches responder IP")
			break
		}
		if dns.IsLinkLocalUnicast() && resp.SenderIP.IsLinkLocalUnicast() && dns.Equal(resp.SenderIP) {
			reasons = append(reasons, "link-local DNS server matches DHCPv6 responder")
			break
		}
	}
	if len(resp.DNSServers) == 1 && len(resp.DomainList) <= 1 {
		reasons = append(reasons, "sparse INFORMATION-REQUEST response profile")
	}
	if len(reasons) > 0 {
		return "rogue-like", reasons
	}
	return "ordinary/unknown", reasons
}

func dhcpv6ResponseSummary(resp *dhcpv6Response) string {
	return fmt.Sprintf(
		"[DHCPv6] recv_iface=%s sender=%s txid=%x msg=%s dns=%s domains=%q classification=%s reasons=%q raw=%s",
		resp.RecvIface,
		resp.SenderIP,
		resp.TransactionID,
		dhcpv6MessageName(resp.MessageType),
		ipListString(resp.DNSServers),
		strings.Join(resp.DomainList, ","),
		resp.Classification,
		strings.Join(resp.Reasons, "; "),
		resp.RawHex,
	)
}

func dhcpv6MessageName(t byte) string {
	switch t {
	case dhcpv6MsgAdvertise:
		return "ADVERTISE"
	case dhcpv6MsgReply:
		return "REPLY"
	case dhcpv6MsgInformationRequest:
		return "INFORMATION-REQUEST"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
