package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	defaultNBNSInterval   = 250 * time.Millisecond
	defaultLLMNRInterval  = 410 * time.Millisecond
	defaultMDNSInterval   = 1 * time.Second
	defaultDHCPInterval   = 1 * time.Hour
	defaultDHCPv6Interval = 1 * time.Hour
)

type intervalOptions struct {
	global    time.Duration
	nbns      time.Duration
	llmnr     time.Duration
	mdns      time.Duration
	dhcp      time.Duration
	dhcpv6    time.Duration
	globalSet bool
	nbnsSet   bool
	llmnrSet  bool
	mdnsSet   bool
	dhcpSet   bool
	dhcpv6Set bool
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	mode := flag.String("mode", "active", "mode to run: active or passive")
	protocol := flag.String("protocol", "nbns", "protocol to probe: nbns, llmnr, mdns, dhcp, dhcpv6, or all")
	ifaceName := flag.String("iface", "", "interface to probe from, e.g. lo or eth0")
	target := flag.String("target", "", "specific IPv4 target to probe instead of broadcast discovery")
	name := flag.String("name", "", "name to query; random if omitted")
	dedup := flag.Bool("dedup", false, "suppress duplicate responses with the same sender IP and packet payload")
	timeout := flag.Duration("timeout", 3*time.Second, "how long to wait for responses in bounded mode or per-read poll interval in continuous mode")
	retries := flag.Int("retries", 1, "how many probe rounds to send")
	interval := flag.Duration("interval", 0, "global delay between probe rounds; protocol-specific flags override this")
	nbnsInterval := flag.Duration("nbns-interval", 0, "delay between NBNS probe rounds; default 250ms")
	llmnrInterval := flag.Duration("llmnr-interval", 0, "delay between LLMNR probe rounds; default 410ms")
	mdnsInterval := flag.Duration("mdns-interval", 0, "delay between MDNS probe rounds; default 1s")
	dhcpInterval := flag.Duration("dhcp-interval", 0, "delay between DHCPINFORM probe rounds; default 1h")
	dhcpv6Interval := flag.Duration("dhcpv6-interval", 0, "delay between DHCPv6 Information-request probe rounds; default 1h")
	flag.Parse()

	retriesSpecified := false
	intervals := intervalOptions{}
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "retries" {
			retriesSpecified = true
		}
		switch f.Name {
		case "interval":
			intervals.globalSet = true
		case "nbns-interval":
			intervals.nbnsSet = true
		case "llmnr-interval":
			intervals.llmnrSet = true
		case "mdns-interval":
			intervals.mdnsSet = true
		case "dhcp-interval":
			intervals.dhcpSet = true
		case "dhcpv6-interval":
			intervals.dhcpv6Set = true
		}
	})
	intervals.global = *interval
	intervals.nbns = *nbnsInterval
	intervals.llmnr = *llmnrInterval
	intervals.mdns = *mdnsInterval
	intervals.dhcp = *dhcpInterval
	intervals.dhcpv6 = *dhcpv6Interval

	selectedProtocol, err := parseProtocol(*protocol)
	if err != nil {
		return err
	}
	selectedMode := strings.ToLower(strings.TrimSpace(*mode))
	if selectedMode != "active" && selectedMode != "passive" {
		return fmt.Errorf("invalid mode %q; expected active or passive", *mode)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if selectedMode == "passive" {
		return runPassive(ctx, selectedProtocol, *ifaceName, *name, intervals)
	}

	if !retriesSpecified {
		fmt.Printf(
			"Continuous mode enabled; NBNS=%s LLMNR=%s MDNS=%s DHCP=%s DHCPv6=%s until interrupted\n",
			intervals.resolve("nbns"),
			intervals.resolve("llmnr"),
			intervals.resolve("mdns"),
			intervals.resolve("dhcp"),
			intervals.resolve("dhcpv6"),
		)
	}

	switch selectedProtocol {
	case "nbns":
		return runNBNS(ctx, *ifaceName, *target, *name, *dedup, retriesSpecified, *retries, intervals.resolve("nbns"), *timeout)
	case "llmnr":
		return runLLMNR(ctx, *ifaceName, *target, *name, *dedup, retriesSpecified, *retries, intervals.resolve("llmnr"), *timeout)
	case "mdns":
		return runMDNS(ctx, *ifaceName, *target, *name, *dedup, retriesSpecified, *retries, intervals.resolve("mdns"), *timeout)
	case "dhcp":
		return runDHCP(ctx, *ifaceName, *dedup, retriesSpecified, *retries, intervals.resolve("dhcp"), *timeout)
	case "dhcpv6":
		return runDHCPv6(ctx, *ifaceName, *dedup, retriesSpecified, *retries, intervals.resolve("dhcpv6"), *timeout)
	case "all":
		return runAll(ctx, *ifaceName, *target, *name, *dedup, retriesSpecified, *retries, intervals, *timeout)
	default:
		return fmt.Errorf("unsupported protocol %q", selectedProtocol)
	}
}

func (o intervalOptions) resolve(protocol string) time.Duration {
	switch protocol {
	case "nbns":
		if o.nbnsSet {
			return o.nbns
		}
	case "llmnr":
		if o.llmnrSet {
			return o.llmnr
		}
	case "mdns":
		if o.mdnsSet {
			return o.mdns
		}
	case "dhcp":
		if o.dhcpSet {
			return o.dhcp
		}
	case "dhcpv6":
		if o.dhcpv6Set {
			return o.dhcpv6
		}
	}
	if o.globalSet {
		return o.global
	}
	switch protocol {
	case "nbns":
		return defaultNBNSInterval
	case "llmnr":
		return defaultLLMNRInterval
	case "mdns":
		return defaultMDNSInterval
	case "dhcp":
		return defaultDHCPInterval
	case "dhcpv6":
		return defaultDHCPv6Interval
	default:
		return defaultNBNSInterval
	}
}

func parseProtocol(protocol string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "nbns", "llmnr", "mdns", "dhcp", "dhcpv6", "all":
		return strings.ToLower(strings.TrimSpace(protocol)), nil
	default:
		return "", fmt.Errorf("invalid protocol %q; expected nbns, llmnr, mdns, dhcp, dhcpv6, or all", protocol)
	}
}

func runNBNS(ctx context.Context, ifaceName, target, name string, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) error {
	probeName := name
	if probeName == "" {
		randomName, err := randomNBNSName()
		if err != nil {
			return err
		}
		probeName = randomName
	}

	targets, err := resolveTargets(ifaceName, target, "nbns")
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no IPv4 targets resolved")
	}

	transactionID, err := randomTransactionID()
	if err != nil {
		return err
	}
	query, encodedName, err := buildNBNSQuery(transactionID, probeName)
	if err != nil {
		return err
	}

	fmt.Printf("Protocol: NBNS\n")
	fmt.Printf("NBNS probe name: %s\n", normalizeNBNSName(probeName))
	fmt.Printf("Encoded NetBIOS name: %s\n", encodedName)
	fmt.Printf("Transaction ID: 0x%04x\n", transactionID)
	fmt.Printf("Resolved probe targets: %s\n", formatTargets(targets))

	responses, err := sendNBNSProbesAndCollect(ctx, targets, query, transactionID, dedup, retriesSpecified, retries, interval, timeout)
	if err != nil {
		return err
	}
	if !retriesSpecified {
		return nil
	}
	if len(responses) == 0 {
		return fmt.Errorf("no NBNS responses received before timeout")
	}

	fmt.Printf("Detected %d NBNS response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(responseSummary(resp))
	}
	return nil
}

func runLLMNR(ctx context.Context, ifaceName, target, name string, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) error {
	probeName := name
	if probeName == "" {
		randomName, err := randomLLMNRName()
		if err != nil {
			return err
		}
		probeName = randomName
	}

	targets, err := resolveTargets(ifaceName, target, "llmnr")
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no IPv4 targets resolved")
	}

	transactionID, err := randomTransactionID()
	if err != nil {
		return err
	}
	query, err := buildLLMNRQuery(transactionID, probeName)
	if err != nil {
		return err
	}

	fmt.Printf("Protocol: LLMNR\n")
	fmt.Printf("LLMNR probe name: %s\n", normalizeLLMNRName(probeName))
	fmt.Printf("Transaction ID: 0x%04x\n", transactionID)
	fmt.Printf("Resolved probe targets: %s\n", formatTargets(targets))

	responses, err := sendLLMNRProbesAndCollect(ctx, targets, query, transactionID, dedup, retriesSpecified, retries, interval, timeout)
	if err != nil {
		return err
	}
	if !retriesSpecified {
		return nil
	}
	if len(responses) == 0 {
		return fmt.Errorf("no LLMNR responses received before timeout")
	}

	fmt.Printf("Detected %d LLMNR response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(llmnrResponseSummary(resp))
	}
	return nil
}

func runMDNS(ctx context.Context, ifaceName, target, name string, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) error {
	probeName := name
	if probeName == "" {
		randomName, err := randomMDNSName()
		if err != nil {
			return err
		}
		probeName = randomName
	}

	targets, err := resolveTargets(ifaceName, target, "mdns")
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no IPv4 targets resolved")
	}

	query, err := buildMDNSQuery(probeName)
	if err != nil {
		return err
	}

	fmt.Printf("Protocol: MDNS\n")
	fmt.Printf("MDNS probe name: %s\n", normalizeMDNSName(probeName))
	fmt.Printf("Resolved probe targets: %s\n", formatTargets(targets))

	responses, err := sendMDNSProbesAndCollect(ctx, targets, query, dedup, retriesSpecified, retries, interval, timeout)
	if err != nil {
		return err
	}
	if !retriesSpecified {
		return nil
	}
	if len(responses) == 0 {
		return fmt.Errorf("no MDNS responses received before timeout")
	}

	fmt.Printf("Detected %d MDNS response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(mdnsResponseSummary(resp))
	}
	return nil
}

func runAll(ctx context.Context, ifaceName, target, name string, dedup, retriesSpecified bool, retries int, intervals intervalOptions, timeout time.Duration) error {
	fmt.Printf("Protocol: ALL\n")

	if !retriesSpecified {
		errCh := make(chan error, 3)
		errCh = make(chan error, 5)

		go func() {
			errCh <- runNBNS(ctx, ifaceName, target, name, dedup, false, retries, intervals.resolve("nbns"), timeout)
		}()
		go func() {
			errCh <- runLLMNR(ctx, ifaceName, target, name, dedup, false, retries, intervals.resolve("llmnr"), timeout)
		}()
		go func() {
			errCh <- runMDNS(ctx, ifaceName, target, name, dedup, false, retries, intervals.resolve("mdns"), timeout)
		}()
		go func() {
			errCh <- runDHCP(ctx, ifaceName, dedup, false, retries, intervals.resolve("dhcp"), timeout)
		}()
		go func() {
			errCh <- runDHCPv6(ctx, ifaceName, dedup, false, retries, intervals.resolve("dhcpv6"), timeout)
		}()

		for i := 0; i < 5; i++ {
			err := <-errCh
			if err != nil && ctx.Err() == nil {
				return err
			}
		}
		return nil
	}

	var detected bool
	if err := runNBNSBounded(ctx, ifaceName, target, name, dedup, retries, intervals.resolve("nbns"), timeout, &detected); err != nil {
		return err
	}
	if err := runLLMNRBounded(ctx, ifaceName, target, name, dedup, retries, intervals.resolve("llmnr"), timeout, &detected); err != nil {
		return err
	}
	if err := runMDNSBounded(ctx, ifaceName, target, name, dedup, retries, intervals.resolve("mdns"), timeout, &detected); err != nil {
		return err
	}
	if err := runDHCPBounded(ctx, ifaceName, dedup, retries, intervals.resolve("dhcp"), timeout, &detected); err != nil {
		return err
	}
	if err := runDHCPv6Bounded(ctx, ifaceName, dedup, retries, intervals.resolve("dhcpv6"), timeout, &detected); err != nil {
		return err
	}
	if !detected {
		return fmt.Errorf("no responses received across NBNS, LLMNR, MDNS, DHCP, or DHCPv6 before timeout")
	}
	return nil
}

func runNBNSBounded(ctx context.Context, ifaceName, target, name string, dedup bool, retries int, interval, timeout time.Duration, detected *bool) error {
	probeName := name
	if probeName == "" {
		randomName, err := randomNBNSName()
		if err != nil {
			return err
		}
		probeName = randomName
	}

	targets, err := resolveTargets(ifaceName, target, "nbns")
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no IPv4 targets resolved")
	}

	transactionID, err := randomTransactionID()
	if err != nil {
		return err
	}
	query, encodedName, err := buildNBNSQuery(transactionID, probeName)
	if err != nil {
		return err
	}

	fmt.Printf("Protocol: NBNS\n")
	fmt.Printf("NBNS probe name: %s\n", normalizeNBNSName(probeName))
	fmt.Printf("Encoded NetBIOS name: %s\n", encodedName)
	fmt.Printf("Transaction ID: 0x%04x\n", transactionID)
	fmt.Printf("Resolved probe targets: %s\n", formatTargets(targets))

	responses, err := sendNBNSProbesAndCollect(ctx, targets, query, transactionID, dedup, true, retries, interval, timeout)
	if err != nil {
		return err
	}
	if len(responses) == 0 {
		fmt.Println("Detected 0 NBNS response(s)")
		return nil
	}

	*detected = true
	fmt.Printf("Detected %d NBNS response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(responseSummary(resp))
	}
	return nil
}

func runLLMNRBounded(ctx context.Context, ifaceName, target, name string, dedup bool, retries int, interval, timeout time.Duration, detected *bool) error {
	probeName := name
	if probeName == "" {
		randomName, err := randomLLMNRName()
		if err != nil {
			return err
		}
		probeName = randomName
	}

	targets, err := resolveTargets(ifaceName, target, "llmnr")
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no IPv4 targets resolved")
	}

	transactionID, err := randomTransactionID()
	if err != nil {
		return err
	}
	query, err := buildLLMNRQuery(transactionID, probeName)
	if err != nil {
		return err
	}

	fmt.Printf("Protocol: LLMNR\n")
	fmt.Printf("LLMNR probe name: %s\n", normalizeLLMNRName(probeName))
	fmt.Printf("Transaction ID: 0x%04x\n", transactionID)
	fmt.Printf("Resolved probe targets: %s\n", formatTargets(targets))

	responses, err := sendLLMNRProbesAndCollect(ctx, targets, query, transactionID, dedup, true, retries, interval, timeout)
	if err != nil {
		return err
	}
	if len(responses) == 0 {
		fmt.Println("Detected 0 LLMNR response(s)")
		return nil
	}

	*detected = true
	fmt.Printf("Detected %d LLMNR response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(llmnrResponseSummary(resp))
	}
	return nil
}

func runMDNSBounded(ctx context.Context, ifaceName, target, name string, dedup bool, retries int, interval, timeout time.Duration, detected *bool) error {
	probeName := name
	if probeName == "" {
		randomName, err := randomMDNSName()
		if err != nil {
			return err
		}
		probeName = randomName
	}

	targets, err := resolveTargets(ifaceName, target, "mdns")
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no IPv4 targets resolved")
	}

	query, err := buildMDNSQuery(probeName)
	if err != nil {
		return err
	}

	fmt.Printf("Protocol: MDNS\n")
	fmt.Printf("MDNS probe name: %s\n", normalizeMDNSName(probeName))
	fmt.Printf("Resolved probe targets: %s\n", formatTargets(targets))

	responses, err := sendMDNSProbesAndCollect(ctx, targets, query, dedup, true, retries, interval, timeout)
	if err != nil {
		return err
	}
	if len(responses) == 0 {
		fmt.Println("Detected 0 MDNS response(s)")
		return nil
	}

	*detected = true
	fmt.Printf("Detected %d MDNS response(s):\n", len(responses))
	for _, resp := range responses {
		fmt.Println(mdnsResponseSummary(resp))
	}
	return nil
}

func resolveTargets(ifaceName, target, protocol string) ([]probeTarget, error) {
	if target != "" {
		ip := net.ParseIP(target)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("target %q is not a valid IPv4 address", target)
		}
		return []probeTarget{{targetIP: ip.To4()}}, nil
	}

	if ifaceName == "" {
		if protocol == "llmnr" {
			return []probeTarget{{targetIP: net.ParseIP(llmnrMulticastIPv4).To4()}}, nil
		}
		if protocol == "mdns" {
			return []probeTarget{{targetIP: net.ParseIP(mdnsMulticastIPv4).To4()}}, nil
		}
		return []probeTarget{{targetIP: net.IPv4(255, 255, 255, 255)}}, nil
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("resolve interface %q: %w", ifaceName, err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("list addresses for %q: %w", ifaceName, err)
	}

	var targets []probeTarget
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP.To4() == nil {
			continue
		}

		local := ipNet.IP.To4()
		mask := ipNet.Mask
		broadcast := make(net.IP, len(local))
		for i := range local {
			broadcast[i] = local[i] | ^mask[i]
		}

		targets = append(targets, probeTarget{
			ifaceName: ifaceName,
			localIP:   local,
			targetIP:  targetForProtocol(protocol, broadcast.To4()),
		})

		// Loopback often does not behave like a real broadcast segment. Probe its unicast too.
		if local.IsLoopback() {
			targets = append(targets, probeTarget{
				ifaceName: ifaceName,
				localIP:   local,
				targetIP:  local,
			})
		}
	}

	return dedupeTargets(targets), nil
}

func targetForProtocol(protocol string, broadcast net.IP) net.IP {
	if protocol == "llmnr" {
		return net.ParseIP(llmnrMulticastIPv4).To4()
	}
	if protocol == "mdns" {
		return net.ParseIP(mdnsMulticastIPv4).To4()
	}
	return broadcast
}

func dedupeTargets(targets []probeTarget) []probeTarget {
	seen := make(map[string]bool)
	var deduped []probeTarget
	for _, target := range targets {
		key := target.ifaceName + "|" + target.localIP.String() + "|" + target.targetIP.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, target)
	}
	return deduped
}

func formatTargets(targets []probeTarget) string {
	parts := make([]string, 0, len(targets))
	for _, target := range targets {
		part := target.targetIP.String()
		if target.ifaceName != "" || target.localIP != nil {
			part = fmt.Sprintf("%s via %s", target.targetIP, target.localIP)
		}
		parts = append(parts, part)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func sendNBNSProbesAndCollect(ctx context.Context, targets []probeTarget, query []byte, transactionID uint16, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) ([]*nbnsResponse, error) {
	type dedupeKey struct {
		senderIP string
		rawHex   string
	}

	var sockets []*net.UDPConn
	for _, target := range targets {
		localAddr := &net.UDPAddr{Port: 0}
		if target.localIP != nil {
			localAddr.IP = target.localIP
		}

		conn, err := net.ListenUDP("udp4", localAddr)
		if err != nil {
			return nil, fmt.Errorf("listen on %s: %w", localAddr, err)
		}
		if err := enableBroadcast(conn); err != nil {
			conn.Close()
			return nil, fmt.Errorf("enable broadcast on %s: %w", localAddr, err)
		}
		if err := enablePktInfo(conn, "udp4"); err != nil {
			conn.Close()
			return nil, fmt.Errorf("enable packet info on %s: %w", localAddr, err)
		}
		sockets = append(sockets, conn)
	}
	defer func() {
		for _, conn := range sockets {
			conn.Close()
		}
	}()

	sendRound := func() error {
		for i, target := range targets {
			remote := &net.UDPAddr{IP: target.targetIP, Port: nbnsPort}
			if _, err := sockets[i].WriteToUDP(query, remote); err != nil {
				return fmt.Errorf("send probe to %s: %w", remote, err)
			}
		}
		return nil
	}

	seen := make(map[dedupeKey]bool)
	var responses []*nbnsResponse
	buffer := make([]byte, 2048)

	collectOnce := func() error {
		for _, conn := range sockets {
			if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
				return fmt.Errorf("set read deadline: %w", err)
			}

			for {
				n, addr, recvIface, err := readFromUDPWithIface(conn, buffer, "udp4")
				if err != nil {
					if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
						break
					}
					return fmt.Errorf("read response: %w", err)
				}

				resp, err := parseNBNSResponse(buffer[:n], addr)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: unable to parse packet from %s: %v\n", addr, err)
					continue
				}
				if resp.TransactionID != transactionID {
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
					fmt.Println(responseSummary(resp))
				}
			}
		}
		return nil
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

func sendLLMNRProbesAndCollect(ctx context.Context, targets []probeTarget, query []byte, transactionID uint16, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) ([]*llmnrResponse, error) {
	type dedupeKey struct {
		senderIP string
		rawHex   string
	}

	var sockets []*net.UDPConn
	for _, target := range targets {
		localAddr := &net.UDPAddr{Port: 0}
		if target.localIP != nil {
			localAddr.IP = target.localIP
		}

		conn, err := net.ListenUDP("udp4", localAddr)
		if err != nil {
			return nil, fmt.Errorf("listen on %s: %w", localAddr, err)
		}
		if err := enablePktInfo(conn, "udp4"); err != nil {
			conn.Close()
			return nil, fmt.Errorf("enable packet info on %s: %w", localAddr, err)
		}
		sockets = append(sockets, conn)
	}
	defer func() {
		for _, conn := range sockets {
			conn.Close()
		}
	}()

	sendRound := func() error {
		for i, target := range targets {
			remote := &net.UDPAddr{IP: target.targetIP, Port: llmnrPort}
			if _, err := sockets[i].WriteToUDP(query, remote); err != nil {
				return fmt.Errorf("send probe to %s: %w", remote, err)
			}
		}
		return nil
	}

	seen := make(map[dedupeKey]bool)
	var responses []*llmnrResponse
	buffer := make([]byte, 2048)

	collectOnce := func() error {
		for _, conn := range sockets {
			if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
				return fmt.Errorf("set read deadline: %w", err)
			}

			for {
				n, addr, recvIface, err := readFromUDPWithIface(conn, buffer, "udp4")
				if err != nil {
					if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
						break
					}
					return fmt.Errorf("read response: %w", err)
				}

				resp, err := parseLLMNRResponse(buffer[:n], addr)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: unable to parse packet from %s: %v\n", addr, err)
					continue
				}
				if resp.TransactionID != transactionID {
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
					fmt.Println(llmnrResponseSummary(resp))
				}
			}
		}
		return nil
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

func sendMDNSProbesAndCollect(ctx context.Context, targets []probeTarget, query []byte, dedup, retriesSpecified bool, retries int, interval, timeout time.Duration) ([]*mdnsResponse, error) {
	type dedupeKey struct {
		senderIP string
		rawHex   string
	}

	var sockets []*net.UDPConn
	for _, target := range targets {
		localAddr := &net.UDPAddr{Port: 0}
		if target.localIP != nil {
			localAddr.IP = target.localIP
		}

		conn, err := net.ListenUDP("udp4", localAddr)
		if err != nil {
			return nil, fmt.Errorf("listen on %s: %w", localAddr, err)
		}
		if err := enablePktInfo(conn, "udp4"); err != nil {
			conn.Close()
			return nil, fmt.Errorf("enable packet info on %s: %w", localAddr, err)
		}
		sockets = append(sockets, conn)
	}
	defer func() {
		for _, conn := range sockets {
			conn.Close()
		}
	}()

	sendRound := func() error {
		for i, target := range targets {
			remote := &net.UDPAddr{IP: target.targetIP, Port: mdnsPort}
			if _, err := sockets[i].WriteToUDP(query, remote); err != nil {
				return fmt.Errorf("send probe to %s: %w", remote, err)
			}
		}
		return nil
	}

	seen := make(map[dedupeKey]bool)
	var responses []*mdnsResponse
	buffer := make([]byte, 2048)

	collectOnce := func() error {
		for _, conn := range sockets {
			if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
				return fmt.Errorf("set read deadline: %w", err)
			}

			for {
				n, addr, recvIface, err := readFromUDPWithIface(conn, buffer, "udp4")
				if err != nil {
					if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
						break
					}
					return fmt.Errorf("read response: %w", err)
				}

				resp, err := parseMDNSResponse(buffer[:n], addr)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: unable to parse packet from %s: %v\n", addr, err)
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
					fmt.Println(mdnsResponseSummary(resp))
				}
			}
		}
		return nil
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

func enableBroadcast(conn *net.UDPConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}); err != nil {
		return err
	}
	return sockErr
}
