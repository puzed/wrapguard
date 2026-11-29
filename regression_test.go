package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func silenceLogger(t *testing.T) {
	t.Helper()
	previous := CurrentLogger()
	SetGlobalLogger(NewLogger(LogLevelError, io.Discard))
	t.Cleanup(func() { SetGlobalLogger(previous) })
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func localEndpoint(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func mustTunnel(t *testing.T, cfg *WireGuardConfig) *Tunnel {
	t.Helper()
	tunnel, err := NewTunnel(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewTunnel: %v", err)
	}
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

func serveText(t *testing.T, tunnel *Tunnel, addr, text string) {
	t.Helper()
	listener, err := tunnel.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("Listen(%s): %v", addr, err)
	}
	go serveTextOn(listener, text)
}

func serveTextOn(listener net.Listener, text string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, text)
		conn.Close()
	}
}

func fetchThrough(tunnel *Tunnel, host string, port int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, err := tunnel.DialWireGuard(ctx, "tcp", host, strconv.Itoa(port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
	body, err := io.ReadAll(conn)
	return string(body), err
}

// --- inbound ---

func TestRegressionForwarderAcceptsConnectionsFromTunnel(t *testing.T) {
	silenceLogger(t)
	aPriv, aPub := mustGenerateWireGuardKeyPair(t)
	bPriv, bPub := mustGenerateWireGuardKeyPair(t)
	aPort, bPort := freeUDPPort(t), freeUDPPort(t)
	a := mustTunnel(t, &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: aPriv, Address: "10.98.0.1/24", ListenPort: aPort},
		Peers:     []PeerConfig{{PublicKey: bPub, Endpoint: localEndpoint(bPort), AllowedIPs: []string{"10.98.0.2/32"}}},
	})
	b := mustTunnel(t, &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: bPriv, Address: "10.98.0.2/24", ListenPort: bPort},
		Peers:     []PeerConfig{{PublicKey: aPub, Endpoint: localEndpoint(aPort), AllowedIPs: []string{"10.98.0.1/32"}}},
	})

	app, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	go serveTextOn(app, "inbound-ok")
	port := app.Addr().(*net.TCPAddr).Port

	forwarder := NewPortForwarder(b, nil)
	defer forwarder.closeAllListeners()
	if err := forwarder.handleBind(port); err != nil {
		t.Fatalf("handleBind: %v", err)
	}
	if got, err := fetchThrough(a, "10.98.0.2", port); err != nil || got != "inbound-ok" {
		t.Fatalf("inbound fetch = %q, %v", got, err)
	}
}

func TestRegressionForwarderDoesNotTakeHostPort(t *testing.T) {
	silenceLogger(t)
	priv, _ := mustGenerateWireGuardKeyPair(t)
	_, peerPub := mustGenerateWireGuardKeyPair(t)
	tunnel := mustTunnel(t, &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: priv, Address: "10.98.0.2/24"},
		Peers:     []PeerConfig{{PublicKey: peerPub, AllowedIPs: []string{"10.98.0.1/32"}}},
	})
	port := reserveUnusedPort(t)
	forwarder := NewPortForwarder(tunnel, nil)
	defer forwarder.closeAllListeners()
	if err := forwarder.handleBind(port); err != nil {
		t.Fatal(err)
	}
	app, err := net.Listen("tcp4", localEndpoint(port))
	if err != nil {
		t.Fatalf("the forwarder stole the application's port: %v", err)
	}
	app.Close()
}

func TestRegressionForwarderDoesNotExposeLoopbackOnlyBinds(t *testing.T) {
	silenceLogger(t)
	listened := make(chan int, 4)
	tunnel := &Tunnel{ourIP: netip.MustParseAddr("10.98.0.2"), listenFn: func(addr *net.TCPAddr) (net.Listener, error) {
		listened <- addr.Port
		return net.Listen("tcp", "127.0.0.1:0")
	}}
	messages := make(chan IPCMessage, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go NewPortForwarder(tunnel, messages).Run(ctx)
	messages <- IPCMessage{Type: "BIND", Port: 7001, Addr: "127.0.0.1:7001"}
	messages <- IPCMessage{Type: "BIND", Port: 7002, Addr: "[::1]:7002"}
	messages <- IPCMessage{Type: "BIND", Port: 7003, Addr: "0.0.0.0:7003"}
	select {
	case port := <-listened:
		if port != 7003 {
			t.Fatalf("loopback-only port %d was exposed to the tunnel", port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wildcard bind was not forwarded into the tunnel")
	}
}

// --- routing ---

func TestRegressionExitNodePolicyCarriesTraffic(t *testing.T) {
	silenceLogger(t)
	aPriv, aPub := mustGenerateWireGuardKeyPair(t)
	bPriv, bPub := mustGenerateWireGuardKeyPair(t)
	aPort, bPort := freeUDPPort(t), freeUDPPort(t)
	cfg := &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: aPriv, Address: "10.98.0.1/24", ListenPort: aPort},
		Peers:     []PeerConfig{{PublicKey: bPub, Endpoint: localEndpoint(bPort), AllowedIPs: []string{"10.98.0.2/32"}}},
	}
	if err := ApplyCLIRoutes(cfg, "10.98.0.2", nil); err != nil {
		t.Fatal(err)
	}
	a := mustTunnel(t, cfg)
	b := mustTunnel(t, &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: bPriv, Address: "198.51.100.7/32", ListenPort: bPort},
		Peers:     []PeerConfig{{PublicKey: aPub, Endpoint: localEndpoint(aPort), AllowedIPs: []string{"10.98.0.1/32"}}},
	})
	serveText(t, b, "198.51.100.7:80", "exit-ok")
	if got, err := fetchThrough(a, "198.51.100.7", 80); err != nil || got != "exit-ok" {
		t.Fatalf("exit node fetch = %q, %v", got, err)
	}
}

func TestRegressionExitNodeKeepsOtherPeersReachable(t *testing.T) {
	silenceLogger(t)
	cfg := &WireGuardConfig{Peers: []PeerConfig{
		{AllowedIPs: []string{"0.0.0.0/0"}}, {AllowedIPs: []string{"10.98.0.3/32"}}, {AllowedIPs: []string{"10.98.0.4/32"}},
	}}
	if err := ApplyCLIRoutes(&WireGuardConfig{Peers: cfg.Peers[1:]}, "10.98.0.3", nil); err != nil {
		t.Fatal(err)
	}
	engine := NewRoutingEngine(cfg)
	for ip, want := range map[string]int{"8.8.8.8": 1, "10.98.0.3": 1, "10.98.0.4": 2} {
		if _, got := engine.FindPeerForDestination(net.ParseIP(ip), 80, "tcp"); got != want {
			t.Errorf("%s -> peer %d, want %d", ip, got, want)
		}
	}
}

func TestRegressionPortPoliciesReachDifferentPeers(t *testing.T) {
	silenceLogger(t)
	aPriv, aPub := mustGenerateWireGuardKeyPair(t)
	cfg := &WireGuardConfig{Interface: InterfaceConfig{PrivateKey: aPriv, Address: "10.98.0.1/24"}}
	for i, port := range []int{80, 81} {
		priv, pub := mustGenerateWireGuardKeyPair(t)
		listen := freeUDPPort(t)
		cfg.Peers = append(cfg.Peers, PeerConfig{
			PublicKey: pub, Endpoint: localEndpoint(listen), AllowedIPs: []string{"0.0.0.0/0"},
			RoutingPolicies: []RoutingPolicy{{DestinationCIDR: "0.0.0.0/0", Protocol: "tcp", PortRange: PortRange{Start: port, End: port}}},
		})
		peer := mustTunnel(t, &WireGuardConfig{
			Interface: InterfaceConfig{PrivateKey: priv, Address: "198.51.100.7/32", ListenPort: listen},
			Peers:     []PeerConfig{{PublicKey: aPub, AllowedIPs: []string{"10.98.0.1/32"}}},
		})
		for _, p := range []int{80, 81} {
			serveText(t, peer, net.JoinHostPort("198.51.100.7", strconv.Itoa(p)), "peer"+strconv.Itoa(i))
		}
	}
	a := mustTunnel(t, cfg)
	for i, port := range []int{80, 81} {
		want := "peer" + strconv.Itoa(i)
		if got, err := fetchThrough(a, "198.51.100.7", port); err != nil || got != want {
			t.Errorf("port %d reached %q (%v), want %q", port, got, err, want)
		}
	}
}

func TestRegressionAllowedIPsUseLongestPrefix(t *testing.T) {
	for i := 0; i < 50; i++ {
		engine := NewRoutingEngine(&WireGuardConfig{Peers: []PeerConfig{
			{AllowedIPs: []string{"0.0.0.0/0"}}, {AllowedIPs: []string{"10.0.0.0/8"}}, {AllowedIPs: []string{"10.1.0.0/16"}},
		}})
		if _, idx := engine.FindPeerForDestination(net.ParseIP("10.1.2.3"), 80, "tcp"); idx != 2 {
			t.Fatalf("iteration %d picked peer %d, want 2", i, idx)
		}
	}
}

func TestRegressionFullTunnelNeverFallsBackToHost(t *testing.T) {
	silenceLogger(t)
	cfg := &WireGuardConfig{Peers: []PeerConfig{{AllowedIPs: []string{"0.0.0.0/0"}}}}
	tunnel := &Tunnel{router: NewRoutingEngine(cfg), config: cfg}
	direct := false
	dial := buildSOCKS5Dial(tunnel, 1, func(context.Context, string, string) (net.Conn, error) {
		direct = true
		return nil, errors.New("direct")
	}, nil)
	_, _ = dial(context.Background(), "tcp", "[2001:db8::1]:443")
	if direct {
		t.Fatal("IPv6 destination left a full tunnel through the host network")
	}
}

// --- launcher ---

func TestRegressionWaitForIPCMessagePreservesExitStatus(t *testing.T) {
	messages := make(chan IPCMessage, 1)
	want := errors.New("exit")
	for i := 0; i < 50; i++ {
		done := make(chan error, 1)
		messages <- IPCMessage{Type: "READY"}
		done <- want
		if _, err := waitForIPCMessage(messages, done, time.Second, "READY"); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-done:
			if got != want {
				t.Fatalf("exit status = %v", got)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatal("child exit status was swallowed; the launcher would hang forever")
		}
	}
}

func TestRegressionWaitForIPCMessageToleratesExitOvertakingReady(t *testing.T) {
	messages := make(chan IPCMessage, 1)
	done := make(chan error, 1)
	done <- nil
	time.AfterFunc(30*time.Millisecond, func() { messages <- IPCMessage{Type: "READY"} })
	if _, err := waitForIPCMessage(messages, done, time.Second, "READY"); err != nil {
		t.Fatalf("READY that was already in flight was discarded: %v", err)
	}
}

// --- config ---

func parseRegressionConfig(t *testing.T, iface, peer string) (*WireGuardConfig, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.conf")
	body := "[Interface] # local\nPrivateKey = " + generateTestKey() + " # key\n" + iface +
		"\n[Peer]\nPublicKey = " + generateTestKey() + "\n" + peer + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return ParseConfig(path)
}

func TestRegressionConfigAcceptsWgQuickSyntax(t *testing.T) {
	for _, iface := range []string{
		"Address = 10.0.0.2/32, fd00::2/128",
		"Address = 10.0.0.2/32\nAddress = fd00::2/128",
		"Address = 10.0.0.2",
		"Address = 10.0.0.2/32 # home",
	} {
		cfg, err := parseRegressionConfig(t, iface, "AllowedIPs = 0.0.0.0/0 # all")
		if err != nil {
			t.Errorf("%q: %v", iface, err)
			continue
		}
		if ip, err := cfg.GetInterfaceIP(); err != nil || ip.String() != "10.0.0.2" {
			t.Errorf("%q: interface IP = %v, %v", iface, ip, err)
		}
	}
}

func TestRegressionConfigAccumulatesAllowedIPs(t *testing.T) {
	cfg, err := parseRegressionConfig(t, "Address = 10.0.0.2/32", "AllowedIPs = 10.1.0.0/16\nAllowedIPs = 10.2.0.1")
	if err != nil {
		// A trailing comment on [Interface] is a separate case covered above.
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Peers[0].AllowedIPs, ","); got != "10.1.0.0/16,10.2.0.1/32" {
		t.Fatalf("AllowedIPs = %s", got)
	}
}

func TestRegressionTunnelAcceptsDualStackAddress(t *testing.T) {
	silenceLogger(t)
	aPriv, aPub := mustGenerateWireGuardKeyPair(t)
	bPriv, bPub := mustGenerateWireGuardKeyPair(t)
	bPort := freeUDPPort(t)
	b := mustTunnel(t, &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: bPriv, Address: "10.98.0.2/32, fd00::2/128", ListenPort: bPort},
		Peers:     []PeerConfig{{PublicKey: aPub, AllowedIPs: []string{"fd00::1/128"}}},
	})
	a := mustTunnel(t, &WireGuardConfig{
		Interface: InterfaceConfig{PrivateKey: aPriv, Address: "10.98.0.1/32, fd00::1/128"},
		Peers:     []PeerConfig{{PublicKey: bPub, Endpoint: localEndpoint(bPort), AllowedIPs: []string{"fd00::2/128"}}},
	})
	serveText(t, b, "[fd00::2]:80", "v6-ok")
	if got, err := fetchThrough(a, "fd00::2", 80); err != nil || got != "v6-ok" {
		t.Fatalf("IPv6 fetch = %q, %v", got, err)
	}
}

func TestRegressionNoStrayFilesInRepository(t *testing.T) {
	for _, name := range []string{"wget-log", "index.html"} {
		if _, err := os.Stat(name); err == nil {
			t.Errorf("stray download artifact %s is committed", name)
		}
	}
}
