package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const dnsServerTimeout = 4 * time.Second

// DNSRelay answers DNS on loopback by forwarding each query to the DNS servers
// from the WireGuard configuration, through the tunnel when it carries them.
type DNSRelay struct {
	tunnel  *Tunnel
	servers []string
	udp     net.PacketConn
	tcp     net.Listener
}

func NewDNSRelay(tunnel *Tunnel, servers []string) (*DNSRelay, error) {
	// UDP and TCP must share one port number; retry if TCP's is taken.
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("failed to listen for DNS: %w", err)
		}
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err != nil {
			udp.Close()
			lastErr = err
			continue
		}
		relay := &DNSRelay{tunnel: tunnel, servers: servers, udp: udp, tcp: tcp}
		go relay.serveUDP()
		go relay.serveTCP()
		return relay, nil
	}
	return nil, fmt.Errorf("failed to listen for DNS: %w", lastErr)
}

func (r *DNSRelay) Port() int { return r.udp.LocalAddr().(*net.UDPAddr).Port }

func (r *DNSRelay) Close() error {
	r.tcp.Close()
	return r.udp.Close()
}

func (r *DNSRelay) dial(network, server string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsServerTimeout)
	defer cancel()
	return r.tunnel.DialRouted(ctx, network, server, strconv.Itoa(53), (&net.Dialer{}).DialContext)
}

func (r *DNSRelay) serveUDP() {
	for {
		buf := make([]byte, 65535)
		n, from, err := r.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		go func() {
			if reply := r.exchange(buf[:n]); reply != nil {
				_, _ = r.udp.WriteTo(reply, from)
			}
		}()
	}
}

func (r *DNSRelay) exchange(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	for _, server := range r.servers {
		reply, err := r.ask(server, query)
		if err == nil {
			return reply
		}
		logger.Debugf("DNS server %s failed: %v", server, err)
	}
	// SERVFAIL lets the resolver give up immediately.
	reply := append([]byte(nil), query...)
	reply[2] |= 0x80
	reply[3] = reply[3]&0xf0 | 2
	return reply
}

func (r *DNSRelay) ask(server string, query []byte) ([]byte, error) {
	conn, err := r.dial("udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsServerTimeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && buf[0] == query[0] && buf[1] == query[1] {
			return buf[:n], nil
		}
	}
}

func (r *DNSRelay) serveTCP() {
	for {
		client, err := r.tcp.Accept()
		if err != nil {
			return
		}
		go func() {
			defer client.Close()
			for _, server := range r.servers {
				upstream, err := r.dial("tcp", server)
				if err != nil {
					logger.Debugf("DNS server %s failed: %v", server, err)
					continue
				}
				defer upstream.Close()
				go func() {
					_, _ = io.Copy(upstream, client)
					upstream.Close()
				}()
				_, _ = io.Copy(client, upstream)
				return
			}
		}()
	}
}
