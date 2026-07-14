package main

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

func enablePktInfo(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		switch network {
		case "udp4":
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
		case "udp6":
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1)
		default:
			sockErr = fmt.Errorf("unsupported network %q", network)
		}
	}); err != nil {
		return err
	}
	return sockErr
}

func readFromUDPWithIface(conn *net.UDPConn, payloadBuf []byte, network string) (int, *net.UDPAddr, string, error) {
	oob := make([]byte, 256)
	n, oobn, _, addr, err := conn.ReadMsgUDP(payloadBuf, oob)
	if err != nil {
		return 0, nil, "", err
	}
	ifaceName, err := parseRecvIface(oob[:oobn], network)
	if err != nil {
		return n, addr, "", nil
	}
	return n, addr, ifaceName, nil
}

func parseRecvIface(oob []byte, network string) (string, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return "", err
	}
	for _, msg := range msgs {
		switch network {
		case "udp4":
			if msg.Header.Level == syscall.IPPROTO_IP && msg.Header.Type == syscall.IP_PKTINFO {
				var pktinfo syscall.Inet4Pktinfo
				if len(msg.Data) < int(unsafe.Sizeof(pktinfo)) {
					return "", fmt.Errorf("short IPv4 packet info: %d", len(msg.Data))
				}
				copy((*(*[unsafe.Sizeof(pktinfo)]byte)(unsafe.Pointer(&pktinfo)))[:], msg.Data[:unsafe.Sizeof(pktinfo)])
				iface, err := net.InterfaceByIndex(int(pktinfo.Ifindex))
				if err != nil {
					return "", err
				}
				return iface.Name, nil
			}
		case "udp6":
			if msg.Header.Level == syscall.IPPROTO_IPV6 && msg.Header.Type == syscall.IPV6_PKTINFO {
				var pktinfo syscall.Inet6Pktinfo
				if len(msg.Data) < int(unsafe.Sizeof(pktinfo)) {
					return "", fmt.Errorf("short IPv6 packet info: %d", len(msg.Data))
				}
				copy((*(*[unsafe.Sizeof(pktinfo)]byte)(unsafe.Pointer(&pktinfo)))[:], msg.Data[:unsafe.Sizeof(pktinfo)])
				iface, err := net.InterfaceByIndex(int(pktinfo.Ifindex))
				if err != nil {
					return "", err
				}
				return iface.Name, nil
			}
		}
	}
	return "", fmt.Errorf("no packet info present")
}
