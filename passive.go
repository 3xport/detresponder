package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

type passiveConfig struct {
	protocol  string
	iface     string
	bindIP    net.IP
	hostname  string
	workgroup string
	mac       net.HardwareAddr
	intervals intervalOptions
}

func runPassive(ctx context.Context, protocol, ifaceName, name string, intervals intervalOptions) error {
	selectedProtocol, err := parseProtocol(protocol)
	if err != nil {
		return err
	}

	cfg, err := buildPassiveConfig(ifaceName, name, intervals)
	if err != nil {
		return err
	}

	fmt.Printf("Mode: PASSIVE\n")
	fmt.Printf("Protocol: %s\n", strings.ToUpper(selectedProtocol))
	fmt.Printf("Bind IP: %s\n", cfg.bindIP)
	fmt.Printf("Hostname: %s\n", cfg.hostname)
	fmt.Printf("Workgroup: %s\n", cfg.workgroup)
	fmt.Printf("MAC: %s\n", cfg.mac.String())
	fmt.Printf("Response delays: NBNS=%s LLMNR=%s MDNS=%s\n", cfg.intervals.resolve("nbns"), cfg.intervals.resolve("llmnr"), cfg.intervals.resolve("mdns"))

	errCh := make(chan error, 4)
	started := 0

	start := func(fn func(context.Context, passiveConfig) error) {
		started++
		go func() {
			errCh <- fn(ctx, cfg)
		}()
	}

	switch selectedProtocol {
	case "nbns":
		start(serveNBNSPassive)
	case "llmnr":
		start(serveLLMNRPassive)
	case "mdns":
		start(serveMDNSPassive)
	case "dhcp", "dhcpv6":
		return fmt.Errorf("passive mode for %s is not implemented", selectedProtocol)
	case "all":
		start(serveNBNSPassive)
		start(serveLLMNRPassive)
		start(serveMDNSPassive)
	default:
		return fmt.Errorf("unsupported passive protocol %q", selectedProtocol)
	}

	for i := 0; i < started; i++ {
		err := <-errCh
		if err != nil && ctx.Err() == nil {
			return err
		}
	}
	return nil
}

func buildPassiveConfig(ifaceName, name string, intervals intervalOptions) (passiveConfig, error) {
	ip, err := firstIPv4ForInterface(ifaceName)
	if err != nil {
		return passiveConfig{}, err
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return passiveConfig{}, fmt.Errorf("resolve interface %q: %w", ifaceName, err)
	}

	host := normalizeNBNSName(name)
	if host == "" {
		host = "HONEYPOT"
	}

	mac := iface.HardwareAddr
	if len(mac) < 6 {
		mac = net.HardwareAddr([]byte{0x02, 0x42, 0xac, 0x11, 0x00, 0x01})
	}

	return passiveConfig{
		iface:     ifaceName,
		bindIP:    ip,
		hostname:  host,
		workgroup: "WORKGROUP",
		mac:       mac,
		intervals: intervals,
	}, nil
}

func firstIPv4ForInterface(ifaceName string) (net.IP, error) {
	if ifaceName == "" {
		return nil, fmt.Errorf("passive mode requires -iface")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("resolve interface %q: %w", ifaceName, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("list addresses for %q: %w", ifaceName, err)
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if ok && ipNet.IP.To4() != nil {
			return ipNet.IP.To4(), nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address found for interface %q", ifaceName)
}

func listenUDPReuse(addr *net.UDPAddr) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var innerErr error
			if err := c.Control(func(fd uintptr) {
				innerErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return innerErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr.String())
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type %T", pc)
	}
	return conn, nil
}

func joinMulticast(conn *net.UDPConn, ifaceName string, group string) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return err
	}
	p := ipv4PacketConn{conn: conn}
	return p.joinGroup(iface, net.ParseIP(group))
}

func serveNBNSPassive(ctx context.Context, cfg passiveConfig) error {
	conn, err := listenUDPReuse(&net.UDPAddr{IP: net.IPv4zero, Port: nbnsPort})
	if err != nil {
		return fmt.Errorf("listen NBNS passive: %w", err)
	}
	defer conn.Close()
	fmt.Printf("Passive NBNS listener on %s:%d\n", net.IPv4zero, nbnsPort)
	return serveLoop(ctx, conn, cfg.intervals.resolve("nbns"), func(packet []byte, addr *net.UDPAddr) ([]byte, error) {
		return handleNBNSPassive(packet, cfg)
	})
}

func serveLLMNRPassive(ctx context.Context, cfg passiveConfig) error {
	conn, err := listenUDPReuse(&net.UDPAddr{IP: net.IPv4zero, Port: llmnrPort})
	if err != nil {
		return fmt.Errorf("listen LLMNR passive: %w", err)
	}
	defer conn.Close()
	if err := joinMulticast(conn, cfg.iface, llmnrMulticastIPv4); err != nil {
		return fmt.Errorf("join LLMNR multicast: %w", err)
	}
	fmt.Printf("Passive LLMNR listener on %s:%d\n", net.IPv4zero, llmnrPort)
	return serveLoop(ctx, conn, cfg.intervals.resolve("llmnr"), func(packet []byte, addr *net.UDPAddr) ([]byte, error) {
		return handleLLMNRPassive(packet, cfg)
	})
}

func serveMDNSPassive(ctx context.Context, cfg passiveConfig) error {
	conn, err := listenUDPReuse(&net.UDPAddr{IP: net.IPv4zero, Port: mdnsPort})
	if err != nil {
		return fmt.Errorf("listen MDNS passive: %w", err)
	}
	defer conn.Close()
	if err := joinMulticast(conn, cfg.iface, mdnsMulticastIPv4); err != nil {
		return fmt.Errorf("join MDNS multicast: %w", err)
	}
	fmt.Printf("Passive MDNS listener on %s:%d\n", net.IPv4zero, mdnsPort)
	return serveLoop(ctx, conn, cfg.intervals.resolve("mdns"), func(packet []byte, addr *net.UDPAddr) ([]byte, error) {
		return handleMDNSPassive(packet, cfg)
	})
}

func serveLoop(ctx context.Context, conn *net.UDPConn, responseDelay time.Duration, handler func([]byte, *net.UDPAddr) ([]byte, error)) error {
	buf := make([]byte, 4096)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			return err
		}
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				if ctx.Err() != nil {
					return nil
				}
				continue
			}
			return err
		}

		resp, err := handler(buf[:n], addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: passive handler error for %s: %v\n", addr, err)
			continue
		}
		if len(resp) == 0 {
			continue
		}
		if responseDelay > 0 {
			timer := time.NewTimer(responseDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		if _, err := conn.WriteToUDP(resp, addr); err != nil {
			fmt.Fprintf(os.Stderr, "warning: passive send error to %s: %v\n", addr, err)
		}
	}
}

func handleNBNSPassive(packet []byte, cfg passiveConfig) ([]byte, error) {
	if len(packet) < 50 {
		return nil, nil
	}
	tid := binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 != 0 {
		return nil, nil
	}
	nameLen := int(packet[12])
	if nameLen != 32 || len(packet) < 12+1+nameLen+1+4 {
		return nil, nil
	}
	encodedName := packet[13 : 13+nameLen]
	offset := 12 + 1 + nameLen + 1
	qtype := binary.BigEndian.Uint16(packet[offset : offset+2])
	qclass := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
	if qclass != nbnsClassIN {
		return nil, nil
	}

	switch qtype {
	case 0x0021:
		return buildNBSTATResponse(tid, encodedName, cfg), nil
	case 0x0020:
		return buildNBQueryResponse(tid, encodedName, cfg), nil
	default:
		return nil, nil
	}
}

func buildNBSTATResponse(tid uint16, encodedName []byte, cfg passiveConfig) []byte {
	names := [][]byte{
		nbstatNameEntry(cfg.hostname, 0x00, 0x0400),
		nbstatNameEntry(cfg.hostname, 0x20, 0x0400),
		nbstatNameEntry(cfg.workgroup, 0x00, 0x8400),
		nbstatNameEntry(cfg.workgroup, 0x1e, 0x8400),
	}
	stats := make([]byte, 46)
	copy(stats[0:6], cfg.mac)
	rdataLen := 1 + len(names)*18 + len(stats)

	packet := make([]byte, 12+34+2+2+4+2+rdataLen)
	binary.BigEndian.PutUint16(packet[0:2], tid)
	binary.BigEndian.PutUint16(packet[2:4], 0x8500)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	packet[12] = 0x20
	copy(packet[13:45], encodedName)
	packet[45] = 0x00
	binary.BigEndian.PutUint16(packet[46:48], 0x0021)
	binary.BigEndian.PutUint16(packet[48:50], 0x0001)
	binary.BigEndian.PutUint32(packet[50:54], 300000)
	binary.BigEndian.PutUint16(packet[54:56], uint16(rdataLen))
	packet[56] = byte(len(names))
	pos := 57
	for _, entry := range names {
		copy(packet[pos:pos+18], entry)
		pos += 18
	}
	copy(packet[pos:], stats)
	return packet
}

func buildNBQueryResponse(tid uint16, encodedName []byte, cfg passiveConfig) []byte {
	rdataLen := 6
	packet := make([]byte, 12+34+2+2+4+2+rdataLen)
	binary.BigEndian.PutUint16(packet[0:2], tid)
	binary.BigEndian.PutUint16(packet[2:4], 0x8500)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	packet[12] = 0x20
	copy(packet[13:45], encodedName)
	packet[45] = 0x00
	binary.BigEndian.PutUint16(packet[46:48], 0x0020)
	binary.BigEndian.PutUint16(packet[48:50], 0x0001)
	binary.BigEndian.PutUint32(packet[50:54], 300000)
	binary.BigEndian.PutUint16(packet[54:56], uint16(rdataLen))
	binary.BigEndian.PutUint16(packet[56:58], 0)
	copy(packet[58:62], cfg.bindIP.To4())
	return packet
}

func nbstatNameEntry(name string, suffix byte, flags uint16) []byte {
	entry := make([]byte, 18)
	copy(entry[:15], []byte(fmt.Sprintf("%-15s", normalizeNBNSName(name))))
	entry[15] = suffix
	binary.BigEndian.PutUint16(entry[16:18], flags)
	return entry
}

func handleLLMNRPassive(packet []byte, cfg passiveConfig) ([]byte, error) {
	if len(packet) < 12+1+1+4 {
		return nil, nil
	}
	if binary.BigEndian.Uint16(packet[2:4]) != llmnrQueryFlag {
		return nil, nil
	}
	name, offset, err := parseDNSStyleLabel(packet, 12)
	if err != nil {
		return nil, nil
	}
	if len(packet) < offset+4 {
		return nil, nil
	}
	qtype := binary.BigEndian.Uint16(packet[offset : offset+2])
	if qtype != dnsTypeA {
		return nil, nil
	}
	return buildLLMNRPassiveResponse(binary.BigEndian.Uint16(packet[0:2]), name, cfg.bindIP), nil
}

func buildLLMNRPassiveResponse(tid uint16, name string, ip net.IP) []byte {
	query, _ := buildLLMNRQuery(tid, name)
	labelLen := int(query[12])
	label := query[13 : 13+labelLen]
	packet := make([]byte, 0, 12+1+labelLen+1+4+1+labelLen+1+10+4)
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], tid)
	binary.BigEndian.PutUint16(header[2:4], llmnrResponseFlag)
	binary.BigEndian.PutUint16(header[4:6], 1)
	binary.BigEndian.PutUint16(header[6:8], 1)
	packet = append(packet, header...)
	packet = append(packet, byte(labelLen))
	packet = append(packet, label...)
	packet = append(packet, 0x00)
	packet = binary.BigEndian.AppendUint16(packet, dnsTypeA)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = append(packet, byte(labelLen))
	packet = append(packet, label...)
	packet = append(packet, 0x00)
	packet = binary.BigEndian.AppendUint16(packet, dnsTypeA)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 30)
	packet = binary.BigEndian.AppendUint16(packet, 4)
	packet = append(packet, ip.To4()...)
	return packet
}

func handleMDNSPassive(packet []byte, cfg passiveConfig) ([]byte, error) {
	if len(packet) < 12+5 {
		return nil, nil
	}
	if binary.BigEndian.Uint16(packet[2:4])&0x8000 != 0 {
		return nil, nil
	}
	name, offset, err := parseDNSName(packet, 12)
	if err != nil {
		return nil, nil
	}
	if len(packet) < offset+4 {
		return nil, nil
	}
	qtype := binary.BigEndian.Uint16(packet[offset : offset+2])
	switch {
	case qtype == 0x000c && strings.EqualFold(name, "_services._dns-sd._udp.local"):
		return buildMDNSServiceCatalogResponse(), nil
	case qtype == 0x000c && strings.EqualFold(name, "_http._tcp.local"):
		return buildMDNSHTTPServiceResponse(cfg), nil
	case qtype == dnsTypeA:
		return buildMDNSAResponse(name, cfg.bindIP), nil
	default:
		return nil, nil
	}
}

func buildMDNSServiceCatalogResponse() []byte {
	qname, _ := buildDNSNameWire("_services._dns-sd._udp.local")
	target, _ := buildDNSNameWire("_http._tcp.local")
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[2:4], mdnsResponseFlag)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	packet = append(packet, qname...)
	packet = binary.BigEndian.AppendUint16(packet, 0x000c)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 4500)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(target)))
	packet = append(packet, target...)
	return packet
}

func buildMDNSHTTPServiceResponse(cfg passiveConfig) []byte {
	service, _ := buildDNSNameWire("_http._tcp.local")
	instanceName := "Responder Honeypot._http._tcp.local"
	instance, _ := buildDNSNameWire(instanceName)
	targetHost := strings.ToLower(cfg.hostname) + ".local"
	target, _ := buildDNSNameWire(targetHost)
	txt := []byte{6, 'p', 'a', 't', 'h', '=', '/'}

	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[2:4], mdnsResponseFlag)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	binary.BigEndian.PutUint16(packet[10:12], 3)

	packet = append(packet, service...)
	packet = binary.BigEndian.AppendUint16(packet, 0x000c)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 4500)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(instance)))
	packet = append(packet, instance...)

	packet = append(packet, instance...)
	packet = binary.BigEndian.AppendUint16(packet, 0x0021)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 120)
	srvLen := 6 + len(target)
	packet = binary.BigEndian.AppendUint16(packet, uint16(srvLen))
	packet = binary.BigEndian.AppendUint16(packet, 0)
	packet = binary.BigEndian.AppendUint16(packet, 0)
	packet = binary.BigEndian.AppendUint16(packet, 80)
	packet = append(packet, target...)

	packet = append(packet, instance...)
	packet = binary.BigEndian.AppendUint16(packet, 0x0010)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 120)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(txt)))
	packet = append(packet, txt...)

	packet = append(packet, target...)
	packet = binary.BigEndian.AppendUint16(packet, dnsTypeA)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 120)
	packet = binary.BigEndian.AppendUint16(packet, 4)
	packet = append(packet, cfg.bindIP.To4()...)

	return packet
}

func buildMDNSAResponse(name string, ip net.IP) []byte {
	wire, _ := buildDNSNameWire(name)
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[2:4], mdnsResponseFlag)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	packet = append(packet, wire...)
	packet = binary.BigEndian.AppendUint16(packet, dnsTypeA)
	packet = binary.BigEndian.AppendUint16(packet, dnsClassIN)
	packet = binary.BigEndian.AppendUint32(packet, 120)
	packet = binary.BigEndian.AppendUint16(packet, 4)
	packet = append(packet, ip.To4()...)
	return packet
}

type ipv4PacketConn struct {
	conn *net.UDPConn
}

func (p ipv4PacketConn) joinGroup(iface *net.Interface, group net.IP) error {
	raw, err := p.conn.SyscallConn()
	if err != nil {
		return err
	}
	var innerErr error
	if err := raw.Control(func(fd uintptr) {
		mreq := &syscall.IPMreq{}
		copy(mreq.Multiaddr[:], group.To4())
		if iface != nil {
			copy(mreq.Interface[:], firstIPv4FromInterface(iface))
		}
		innerErr = syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
	}); err != nil {
		return err
	}
	return innerErr
}

func firstIPv4FromInterface(iface *net.Interface) net.IP {
	addrs, _ := iface.Addrs()
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
			return ipNet.IP.To4()
		}
	}
	return net.IPv4zero
}
