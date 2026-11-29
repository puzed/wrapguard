//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// End-to-end tests: they build the real binary and wrap real processes.

var e2eBuild struct {
	sync.Once
	dir string
	err error
}

func e2eDir(t *testing.T) string {
	t.Helper()
	cc, err := findCCompiler()
	if err != nil {
		t.Skip(err)
	}
	e2eBuild.Do(func() {
		dir, err := os.MkdirTemp("", "wrapguard-e2e-")
		if err != nil {
			e2eBuild.err = err
			return
		}
		e2eBuild.dir = dir
		run := func(cgo, name string, args ...string) {
			if e2eBuild.err != nil {
				return
			}
			cmd := exec.Command(name, args...)
			cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo)
			if out, err := cmd.CombinedOutput(); err != nil {
				e2eBuild.err = fmt.Errorf("%s %v: %v\n%s", name, args, err, out)
			}
		}
		run("1", "go", "build", "-o", filepath.Join(dir, "wrapguard"), ".")
		// Fortified like distro toolchains, so an out-of-range FD_SET aborts.
		run("1", cc, "-shared", "-fPIC", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2", "lib/intercept.c", "-ldl", "-lpthread", "-o", filepath.Join(dir, "libwrapguard.so"))
		run("0", "go", "build", "-o", filepath.Join(dir, "goprobe"), "./testdata/probe/main.go")
		run("1", cc, "-x", "c", "testdata/probe/probe.c.txt", "-o", filepath.Join(dir, "cprobe"))
	})
	if e2eBuild.err != nil {
		t.Fatal(e2eBuild.err)
	}
	return e2eBuild.dir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if e2eBuild.dir != "" {
		os.RemoveAll(e2eBuild.dir)
	}
	os.Exit(code)
}

func e2eTool(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(e2eDir(t), name)
}

func hexToBase64(t *testing.T, key string) string {
	t.Helper()
	raw, err := hex.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func writeE2EConfig(t *testing.T, privHex, peerPubHex, iface, endpoint, allowed string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.conf")
	body := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.97.0.2/24\n%s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 1\n",
		hexToBase64(t, privHex), iface, hexToBase64(t, peerPubHex), endpoint, allowed)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// deadConfig points at an endpoint nobody answers on.
func deadConfig(t *testing.T, allowed string) string {
	t.Helper()
	priv, _ := mustGenerateWireGuardKeyPair(t)
	_, pub := mustGenerateWireGuardKeyPair(t)
	return writeE2EConfig(t, priv, pub, "", "127.0.0.1:9", allowed)
}

// liveServer starts a WireGuard peer in this process and returns a matching
// client config.
func liveServer(t *testing.T, iface string) (string, *netstack.Net) {
	t.Helper()
	serverPriv, serverPub := mustGenerateWireGuardKeyPair(t)
	clientPriv, clientPub := mustGenerateWireGuardKeyPair(t)
	port := freeUDPPort(t)
	tunDev, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.97.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.97.0.2/32\n", serverPriv, port, clientPub)
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	return writeE2EConfig(t, clientPriv, serverPub, iface, localEndpoint(port), "0.0.0.0/0"), stack
}

func wrapCommand(ctx context.Context, t *testing.T, config string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(ctx, e2eTool(t, "wrapguard"), append([]string{"--config=" + config, "--log-level=warn", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
	cmd.WaitDelay = time.Second
	return cmd
}

func runWrapped(t *testing.T, timeout time.Duration, config string, args ...string) (string, error) {
	t.Helper()
	e2eDir(t) // compile before the clock starts
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := wrapCommand(ctx, t, config, args...).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("wrapguard %v hung for %v\n%s", args, timeout, out)
	}
	return string(out), err
}

// hostIP is a real, non-loopback address of this machine: traffic to it is
// observable without the internet, yet must not bypass a full tunnel.
func hostIP(t *testing.T) string {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() {
			return ipNet.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return ""
}

func hostListener(t *testing.T, text string) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(hostIP(t), "0"))
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { listener.Close() })
	go serveTextOn(listener, text)
	return listener
}

func TestRegressionE2EFastCommandsSucceed(t *testing.T) {
	config := deadConfig(t, "0.0.0.0/0")
	for i := 0; i < 15; i++ {
		if out, err := runWrapped(t, 10*time.Second, config, "true"); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, out)
		}
	}
}

func TestRegressionE2EPropagatesExitCode(t *testing.T) {
	_, err := runWrapped(t, 10*time.Second, deadConfig(t, "0.0.0.0/0"), "sh", "-c", "exit 7")
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 7 {
		t.Fatalf("exit = %v, want 7", err)
	}
}

func TestRegressionE2ERemovesIPCSocket(t *testing.T) {
	e2eDir(t) // compile before the clock starts
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := wrapCommand(ctx, t, deadConfig(t, "0.0.0.0/0"), "sleep", "0.3")
	tmp := t.TempDir()
	cmd.Env = append(cmd.Env, "TMPDIR="+tmp)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "*")); len(left) != 0 {
		t.Fatalf("left behind %v", left)
	}
}

func TestRegressionE2ESelfTest(t *testing.T) {
	e2eDir(t) // compile before the clock starts
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e2eTool(t, "wrapguard"), "--config="+deadConfig(t, "0.0.0.0/0"), "--self-test")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestRegressionE2EStaticBinaryCannotBypassTunnel(t *testing.T) {
	listener := hostListener(t, "LEAKED")
	probe := e2eTool(t, "goprobe")
	for _, args := range [][]string{{probe}, {"sh", "-c", `"$0" "$@"; true`, probe}} {
		out, _ := runWrapped(t, 40*time.Second, deadConfig(t, "0.0.0.0/0"), append(args, "tcp", listener.Addr().String())...)
		if strings.Contains(out, "LEAKED") || !strings.Contains(out, "ERR") {
			t.Errorf("%v: output %q, want a connect error", args[:1], out)
		}
	}
}

func TestRegressionE2EUDPCannotBypassTunnel(t *testing.T) {
	ip := hostIP(t)
	pc, err := net.ListenPacket("udp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	for _, args := range [][]string{
		{e2eTool(t, "cprobe"), "udp", ip, port},
		{e2eTool(t, "goprobe"), "udp", net.JoinHostPort(ip, port)},
		{e2eTool(t, "goprobe"), "udpsendto", net.JoinHostPort(ip, port)},
	} {
		out, _ := runWrapped(t, 15*time.Second, deadConfig(t, "0.0.0.0/0"), args...)
		if !strings.Contains(out, "SEN") && !strings.Contains(out, "ERR") {
			t.Errorf("%v: probe did not run: %q", args, out)
		}
		_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 16)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			t.Errorf("%s leaked %q", args[1], buf[:n])
		}
	}
}

func TestRegressionE2ESplitTunnelKeepsUnroutedTrafficOnHost(t *testing.T) {
	listener := hostListener(t, "direct")
	out, _ := runWrapped(t, 20*time.Second, deadConfig(t, "203.0.113.0/24"), e2eTool(t, "goprobe"), "tcp", listener.Addr().String())
	if !strings.Contains(out, "GOT direct") {
		t.Fatalf("output %q", out)
	}
}

func TestRegressionE2ETCPIsTunneled(t *testing.T) {
	config, stack := liveServer(t, "")
	listener, err := stack.ListenTCP(&net.TCPAddr{Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	go serveTextOn(listener, "via-tunnel")
	for name, args := range map[string][]string{
		"static go":    {e2eTool(t, "goprobe"), "tcp", "10.97.0.1:8080"},
		"libc":         {e2eTool(t, "cprobe"), "tcp", "10.97.0.1", "8080"},
		"v4-mapped":    {e2eTool(t, "cprobe"), "v6", "::ffff:10.97.0.1", "8080"},
		"fd over 1023": {e2eTool(t, "cprobe"), "bigfd", "10.97.0.1", "8080"},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := runWrapped(t, 30*time.Second, config, args...); err != nil || !strings.Contains(out, "GOT via-tunnel") {
				t.Errorf("%q, %v", out, err)
			}
		})
	}
}

func TestRegressionE2EMappedLoopbackStaysLocal(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveTextOn(listener, "local")
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	out, _ := runWrapped(t, 20*time.Second, deadConfig(t, "0.0.0.0/0"), e2eTool(t, "cprobe"), "v6", "::ffff:127.0.0.1", port)
	if !strings.Contains(out, "GOT local") {
		t.Fatalf("output %q", out)
	}
}

func TestRegressionE2ENonBlockingFailureIsReported(t *testing.T) {
	out, _ := runWrapped(t, 40*time.Second, deadConfig(t, "0.0.0.0/0"), e2eTool(t, "cprobe"), "nonblock", "198.51.100.7", "80")
	if strings.Contains(out, "PENDING so_error=0 writable=1") || !strings.Contains(out, "DONE r=-1") {
		t.Fatalf("unreachable host looked connected: %q", out)
	}
}

func TestRegressionE2EInbound(t *testing.T) {
	config, stack := liveServer(t, "")
	for _, bind := range []string{"0.0.0.0", "[::]"} {
		t.Run(bind, func(t *testing.T) {
			port := strconv.Itoa(reserveUnusedPort(t))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := wrapCommand(ctx, t, config, e2eTool(t, "goprobe"), "serve", bind+":"+port)
			var out synchronizedBuffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			got := ""
			for deadline := time.Now().Add(12 * time.Second); got == "" && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
				dialCtx, stop := context.WithTimeout(ctx, 2*time.Second)
				if c, err := stack.DialContext(dialCtx, "tcp", "10.97.0.2:"+port); err == nil {
					buf := make([]byte, 16)
					_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, _ := c.Read(buf)
					got = string(buf[:n])
					c.Close()
				}
				stop()
			}
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
			if got != "served" {
				t.Errorf("inbound read %q\n%s", got, out.String())
			}
		})
	}
}

func TestRegressionE2EDNSUsesTunnelServers(t *testing.T) {
	config, stack := liveServer(t, "DNS = 10.97.0.1")
	pc, err := stack.ListenUDP(&net.UDPAddr{Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(dnsAnswer(buf[:n]), from)
		}
	}()
	for name, tool := range map[string]string{"libc": "cprobe", "static go": "goprobe"} {
		t.Run(name, func(t *testing.T) {
			out, _ := runWrapped(t, 40*time.Second, config, e2eTool(t, tool), "resolve", "only-in-tunnel.example")
			if !strings.Contains(out, "10.1.2.3") {
				t.Errorf("%q", out)
			}
		})
	}
}

// dnsAnswer answers A queries with 10.1.2.3 and everything else with no data.
func dnsAnswer(query []byte) []byte {
	end := 12
	for end < len(query) && query[end] != 0 {
		end += int(query[end]) + 1
	}
	end += 5
	if end > len(query) {
		return nil
	}
	reply := append([]byte(nil), query[:end]...)
	reply[2], reply[3] = 0x81, 0x80
	for i := 6; i < 12; i++ {
		reply[i] = 0
	}
	if query[end-4] == 0 && query[end-3] == 1 {
		reply[7] = 1
		reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 3)
	}
	return reply
}

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { master.Close() })
	var unlock, number int32
	for req, arg := range map[uintptr]*int32{0x40045431: &unlock, 0x80045430: &number} { // TIOCSPTLCK, TIOCGPTN
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), req, uintptr(unsafe.Pointer(arg))); errno != 0 {
			t.Skip(errno)
		}
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	return master, slave
}

func TestRegressionE2EInteractiveChildOwnsTerminal(t *testing.T) {
	master, slave := openPTY(t)
	e2eDir(t) // compile before the clock starts
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	script := `trap 'echo INTERRUPTED' INT; echo READY; read x; echo "LINE=$x"; sleep 1; echo AFTER; read y; echo "LAST=$y"`
	cmd := wrapCommand(ctx, t, deadConfig(t, "0.0.0.0/0"), "sh", "-c", script)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	var out synchronizedBuffer
	go func() {
		buf := make([]byte, 512)
		for {
			n, err := master.Read(buf)
			_, _ = out.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	expect := func(text string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if strings.Contains(out.String(), text) {
				return
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("never saw %q; terminal showed %q", text, out.String())
	}
	expect("READY")
	_, _ = master.Write([]byte("hello\n"))
	expect("LINE=hello")
	time.Sleep(200 * time.Millisecond)
	_, _ = master.Write([]byte{3}) // Ctrl-C belongs to the child.
	expect("INTERRUPTED")
	expect("AFTER")
	_, _ = master.Write([]byte("bye\n"))
	expect("LAST=bye")
	if err := cmd.Wait(); err != nil {
		t.Fatalf("exit: %v; terminal showed %q", err, out.String())
	}
}
