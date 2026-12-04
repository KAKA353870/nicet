//go:build linux

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const originalDestinationSocketOption = 80

const (
	getSocketOptionSystemCall = 55
	socketLevelIP             = 0
	socketLevelIPv6           = 41
)

func StartTransparentProxy(address string, checker URLChecker) (*TransparentProxy, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("transparent proxy on Ubuntu must be started with sudo")
	}
	port, err := portFromAddress(address)
	if err != nil {
		return nil, err
	}
	chain := fmt.Sprintf("NICETOS_%d", os.Getpid())
	if err := configureFirewall(chain, port); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		_ = removeFirewall(chain)
		return nil, err
	}
	ca, err := newCertificateAuthority(checker)
	if err != nil {
		_ = listener.Close()
		_ = removeFirewall(chain)
		return nil, err
	}
	proxy := &TransparentProxy{listener: listener, chain: chain, done: make(chan struct{}), ca: ca}
	go proxy.acceptLoop(checker, ca)
	return proxy, nil
}

func (proxy *TransparentProxy) Serve() error {
	<-proxy.done
	return net.ErrClosed
}

// Close 可以安全地重複呼叫（Ctrl+C 和程式結束時都會呼叫一次）。
func (proxy *TransparentProxy) Close() error {
	proxy.closeOnce.Do(func() {
		proxy.closeErr = proxy.closeNow()
	})
	return proxy.closeErr
}

func (proxy *TransparentProxy) closeNow() error {
	listenerErr := proxy.listener.Close()
	firewallErr := removeFirewall(proxy.chain)
	caErr := proxy.ca.close()
	close(proxy.done)
	if listenerErr != nil {
		return listenerErr
	}
	if firewallErr != nil {
		return firewallErr
	}
	return caErr
}

func (proxy *TransparentProxy) acceptLoop(checker URLChecker, ca *certificateAuthority) {
	for {
		connection, err := proxy.listener.Accept()
		if err != nil {
			return
		}
		go handleTransparentConnection(connection, checker, ca)
	}
}

func handleTransparentConnection(connection net.Conn, checker URLChecker, ca *certificateAuthority) {
	defer connection.Close()
	original, err := originalDestination(connection)
	if err != nil {
		log.Printf("cannot determine original destination: %v", err)
		return
	}
	reader := bufio.NewReader(connection)
	firstByte, err := reader.Peek(1)
	if err != nil {
		return
	}
	if firstByte[0] == 0x16 {
		handleTLSConnection(connection, reader, original, checker, ca)
		return
	}
	handleHTTPConnection(connection, reader, original, checker)
}

func handleHTTPConnection(connection net.Conn, reader *bufio.Reader, original string, checker URLChecker) {
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	host := request.Host
	if host == "" {
		host = original
	}
	matchesDestination, err := requestHostMatchesDestination(host, original)
	if err != nil {
		log.Printf("[PROXY] cannot validate HTTP host %q for destination %s: %v", host, original, err)
		writeBlockedHTTPResponse(connection, checker, "無法驗證 HTTP Host 與實際連線目的地，依安全規則封鎖。")
		return
	}
	if !matchesDestination {
		log.Printf("[PROXY] HTTP host %q does not match destination %s", host, original)
		writeBlockedHTTPResponse(connection, checker, "HTTP Host 與實際連線目的地不一致，依安全規則封鎖。")
		return
	}
	target := "http://" + host + request.URL.RequestURI()
	known, allowed, reason := knownDecision(checker, target)
	if known && !allowed {
		writeBlockedHTTPResponse(connection, checker, reason)
		return
	}
	if !known {
		if blocked, reason := precheckBeforeForwarding(checker, request, target); blocked {
			writeBlockedHTTPResponse(connection, checker, reason)
			return
		}
	}

	request.RequestURI = ""
	request.URL.Scheme = "http"
	request.URL.Host = host
	request.Header.Del("Accept-Encoding")
	applySafetyHeaders(request, host)
	request.Close = true
	transport := &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
		return net.DialTimeout("tcp", original, 10*time.Second)
	}}
	response, err := transport.RoundTrip(request)
	if err != nil {
		log.Printf("[PROXY] upstream request failed for %s: %v; retrying AI check without page content", target, err)
		allowed, reason := checkURLWithoutPage(checker, target)
		if !allowed {
			writeBlockedHTTPResponse(connection, checker, reason)
			return
		}
		writeProxyError(connection, http.StatusBadGateway, "upstream request failed")
		return
	}
	if err := inspectAndWriteResponse(connection, checker, target, response); err != nil {
		log.Printf("[PROXY] failed to inspect %s: %v", target, err)
		writeProxyError(connection, http.StatusBadGateway, "upstream response inspection failed")
	}
}

func handleTLSConnection(connection net.Conn, reader *bufio.Reader, original string, checker URLChecker, ca *certificateAuthority) {
	clientHello, err := readClientHello(reader)
	if err != nil {
		return
	}
	host := tlsServerName(clientHello)
	if host == "" {
		log.Printf("blocked HTTPS connection without server name to %s", original)
		if err := serveBlockedTLSPage(connection, reader, checker, original, ca, "HTTPS 連線沒有提供網域名稱，無法判斷，依安全規則封鎖。"); err != nil {
			log.Printf("failed to render blocked TLS page for %s: %v", original, err)
		}
		return
	}
	matchesDestination, err := requestHostMatchesDestination(host, original)
	if err != nil {
		log.Printf("[PROXY] cannot validate HTTPS SNI %q for destination %s: %v", host, original, err)
		if err := serveBlockedTLSPage(connection, reader, checker, host, ca, "無法驗證 HTTPS SNI 與實際連線目的地，依安全規則封鎖。"); err != nil {
			log.Printf("failed to render blocked TLS page for %s: %v", host, err)
		}
		return
	}
	if !matchesDestination {
		log.Printf("[PROXY] HTTPS SNI %q does not match destination %s", host, original)
		if err := serveBlockedTLSPage(connection, reader, checker, host, ca, "HTTPS SNI 與實際連線目的地不一致，依安全規則封鎖。"); err != nil {
			log.Printf("failed to render blocked TLS page for %s: %v", host, err)
		}
		return
	}
	dialContext := func(_ context.Context, _, _ string) (net.Conn, error) {
		return net.DialTimeout("tcp", original, 10*time.Second)
	}
	if err := serveInspectedTLSConnection(connection, reader, host, checker, ca, dialContext); err != nil {
		log.Printf("[PROXY] HTTPS inspection failed for %s: %v", host, err)
	}
}

func serveBlockedTLSPage(connection net.Conn, reader *bufio.Reader, checker URLChecker, host string, ca *certificateAuthority, reason string) error {
	body, err := readBlockedPageBody(checker, reason)
	if err != nil {
		return err
	}
	config, err := ca.tlsConfig(host)
	if err != nil {
		return err
	}
	tlsConn := tls.Server(&readerConn{Conn: connection, reader: reader}, config)
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	defer tlsConn.Close()
	response := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	_, err = tlsConn.Write([]byte(response))
	return err
}

func readClientHello(reader *bufio.Reader) ([]byte, error) {
	header, err := reader.Peek(5)
	if err != nil || header[0] != 0x16 {
		return nil, errors.New("not a TLS handshake")
	}
	recordLength := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLength > 65535 {
		return nil, errors.New("TLS record is too large")
	}
	return reader.Peek(5 + recordLength)
}

func tlsServerName(record []byte) string {
	if len(record) < 9 {
		return ""
	}
	position := 5 + 4 + 2 + 32
	if position >= len(record) {
		return ""
	}
	sessionLength := int(record[position])
	position++
	position += sessionLength
	if position+2 > len(record) {
		return ""
	}
	cipherLength := int(binary.BigEndian.Uint16(record[position : position+2]))
	position += 2 + cipherLength
	if position >= len(record) {
		return ""
	}
	compressionLength := int(record[position])
	position++
	position += compressionLength
	if position+2 > len(record) {
		return ""
	}
	extensionsLength := int(binary.BigEndian.Uint16(record[position : position+2]))
	position += 2
	end := position + extensionsLength
	if end > len(record) {
		end = len(record)
	}
	for position+4 <= end {
		extensionType := binary.BigEndian.Uint16(record[position : position+2])
		extensionLength := int(binary.BigEndian.Uint16(record[position+2 : position+4]))
		position += 4
		if position+extensionLength > end {
			return ""
		}
		if extensionType == 0 && extensionLength >= 5 {
			nameListLength := int(binary.BigEndian.Uint16(record[position : position+2]))
			if nameListLength+2 > extensionLength || record[position+2] != 0 {
				return ""
			}
			nameLength := int(binary.BigEndian.Uint16(record[position+3 : position+5]))
			if nameLength+5 > extensionLength {
				return ""
			}
			return string(record[position+5 : position+5+nameLength])
		}
		position += extensionLength
	}
	return ""
}

func writeBlockedPage(connection net.Conn, checker URLChecker, reason string) {
	body, err := readBlockedPageBody(checker, reason)
	if err != nil {
		log.Printf("[PROXY] Failed to read blocked page %s: %v", checker.BlockedPagePath(), err)
		writeProxyError(connection, http.StatusForbidden, "access denied by NicetOS")
		return
	}

	_, _ = fmt.Fprintf(connection, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", http.StatusForbidden, http.StatusText(http.StatusForbidden), len(body), string(body))
}

func writeProxyError(connection net.Conn, status int, message string) {
	_, _ = fmt.Fprintf(connection, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(message), message)
}

func originalDestination(connection net.Conn) (string, error) {
	syscallConnection, ok := connection.(syscall.Conn)
	if !ok {
		return "", errors.New("connection does not expose a file descriptor")
	}
	var destination string
	var socketErr error
	raw, err := syscallConnection.SyscallConn()
	if err != nil {
		return "", err
	}
	err = raw.Control(func(fd uintptr) {
		destination, socketErr = getOriginalDestination(fd)
	})
	if err != nil {
		return "", err
	}
	return destination, socketErr
}

func getOriginalDestination(fd uintptr) (string, error) {
	var address [28]byte
	length := uint32(len(address))
	_, _, errno := syscall.Syscall6(getSocketOptionSystemCall, fd, socketLevelIP, originalDestinationSocketOption, uintptr(unsafe.Pointer(&address[0])), uintptr(unsafe.Pointer(&length)), 0)
	if errno == 0 {
		port := binary.BigEndian.Uint16(address[2:4])
		return net.JoinHostPort(net.IP(address[4:8]).String(), strconv.Itoa(int(port))), nil
	}

	var address6 [28]byte
	length = uint32(len(address6))
	_, _, ipv6Errno := syscall.Syscall6(getSocketOptionSystemCall, fd, socketLevelIPv6, originalDestinationSocketOption, uintptr(unsafe.Pointer(&address6[0])), uintptr(unsafe.Pointer(&length)), 0)
	if ipv6Errno == 0 {
		port := binary.BigEndian.Uint16(address6[2:4])
		return net.JoinHostPort(net.IP(address6[8:24]).String(), strconv.Itoa(int(port))), nil
	}
	return "", errno
}

func portFromAddress(address string) (string, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	return port, nil
}

func firewallCommand(binary string, arguments ...string) error {
	command := exec.Command(binary, arguments...)
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w (%s)", binary, strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func configureFirewall(chain, port string) error {
	uid := strconv.Itoa(os.Geteuid())
	for _, binary := range []string{"iptables", "ip6tables"} {
		if err := firewallCommand(binary, "-t", "nat", "-N", chain); err != nil {
			return fmt.Errorf("cannot create firewall chain: %w", err)
		}
		if err := firewallCommand(binary, "-t", "nat", "-A", chain, "-m", "owner", "--uid-owner", uid, "-j", "RETURN"); err != nil {
			_ = removeFirewall(chain)
			return err
		}
		for _, targetPort := range []string{"80", "443"} {
			if err := firewallCommand(binary, "-t", "nat", "-A", chain, "-p", "tcp", "--dport", targetPort, "-j", "REDIRECT", "--to-ports", port); err != nil {
				_ = removeFirewall(chain)
				return err
			}
		}
		if err := firewallCommand(binary, "-A", "OUTPUT", "-p", "udp", "--dport", "443", "-m", "owner", "--uid-owner", uid, "-j", "ACCEPT"); err != nil {
			_ = removeFirewall(chain)
			return err
		}
		if err := firewallCommand(binary, "-A", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "REJECT"); err != nil {
			_ = removeFirewall(chain)
			return err
		}
		if err := firewallCommand(binary, "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", chain); err != nil {
			_ = removeFirewall(chain)
			return err
		}
	}
	return nil
}

func removeFirewall(chain string) error {
	var firstErr error
	for _, binary := range []string{"iptables", "ip6tables"} {
		_ = firewallCommand(binary, "-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "REJECT")
		_ = firewallCommand(binary, "-D", "OUTPUT", "-p", "udp", "--dport", "443", "-m", "owner", "--uid-owner", strconv.Itoa(os.Geteuid()), "-j", "ACCEPT")
		_ = firewallCommand(binary, "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", chain)
		_ = firewallCommand(binary, "-t", "nat", "-F", chain)
		if err := firewallCommand(binary, "-t", "nat", "-X", chain); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
