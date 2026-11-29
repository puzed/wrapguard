package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

type PortForwarder struct {
	tunnel    *Tunnel
	msgChan   <-chan IPCMessage
	listeners map[int]net.Listener
	mutex     sync.RWMutex
}

func NewPortForwarder(tunnel *Tunnel, msgChan <-chan IPCMessage) *PortForwarder {
	return &PortForwarder{
		tunnel:    tunnel,
		msgChan:   msgChan,
		listeners: make(map[int]net.Listener),
	}
}

func (pf *PortForwarder) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			pf.closeAllListeners()
			return
		case msg := <-pf.msgChan:
			if msg.Type == "BIND" && !bindIsLoopbackOnly(msg.Addr) {
				if err := pf.handleBind(msg.Port); err != nil {
					logger.Errorf("Failed to handle bind for port %d: %v", msg.Port, err)
				}
			}
		}
	}
}

// bindIsLoopbackOnly reports whether an application deliberately bound to
// loopback only, in which case VPN peers must not be able to reach it.
func bindIsLoopbackOnly(addr string) bool {
	parsed, err := netip.ParseAddrPort(addr)
	return err == nil && parsed.Addr().Unmap().IsLoopback()
}

func (pf *PortForwarder) handleBind(port int) error {
	pf.mutex.Lock()
	defer pf.mutex.Unlock()

	// Check if we're already listening on this port
	if _, exists := pf.listeners[port]; exists {
		return nil // Already listening
	}

	// Listen inside the tunnel's network stack. This never touches host ports,
	// so it cannot collide with the wrapped application's own listener.
	listener, err := pf.tunnel.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("failed to listen on port %d inside the tunnel: %w", port, err)
	}
	logger.Infof("Port forwarder: accepting tunnel connections on port %d", port)

	pf.listeners[port] = listener

	// Start accepting connections in background
	go pf.acceptConnections(listener, port)

	return nil
}

func (pf *PortForwarder) acceptConnections(listener net.Listener, port int) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			// Listener was closed
			break
		}

		// Handle connection in background
		go pf.handleConnection(conn, port)
	}
}

func (pf *PortForwarder) handleConnection(wgConn net.Conn, port int) {
	defer wgConn.Close()

	// Connect to localhost port
	localConn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		// The application may listen on IPv6 only.
		localConn, err = net.Dial("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
	}
	if err != nil {
		logger.Errorf("Failed to connect to localhost:%d: %v", port, err)
		return
	}
	defer localConn.Close()

	// Relay data bidirectionally
	go func() {
		io.Copy(localConn, wgConn)
		localConn.Close()
	}()

	io.Copy(wgConn, localConn)
}

func (pf *PortForwarder) closeAllListeners() {
	pf.mutex.Lock()
	defer pf.mutex.Unlock()

	for port, listener := range pf.listeners {
		listener.Close()
		delete(pf.listeners, port)
	}
}
