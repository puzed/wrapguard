//go:build linux && (amd64 || arm64)

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The leak guard.
//
// LD_PRELOAD only sees calls made through libc's exported symbols. Go programs,
// static binaries, and glibc's own resolver make system calls it never sees. The
// guard closes that gap: the child runs under an unprivileged seccomp filter that
// hands network system calls to this process, which tunnels, redirects, or refuses
// them. It prevents accidental leaks; it is not a sandbox against a hostile program,
// which could rewrite an address after it was checked.

const (
	guardExecArg    = "--internal-guard-exec"
	guardPreloadEnv = "WRAPGUARD_GUARD_PRELOAD"
	guardSocketFD   = 3

	seccompIoctlRecv    = 0xc0502100
	seccompIoctlSend    = 0xc0182101
	seccompIoctlIDValid = 0x40082102

	seccompSetModeFilter        = 1
	seccompFlagNewListener      = 1 << 3
	seccompFlagWaitKillableRecv = 1 << 5
	seccompRetAllow             = 0x7fff0000
	seccompRetUserNotif         = 0x7fc00000
	seccompRetErrno             = 0x00050000
	seccompRespContinue         = 1

	guardConnectTimeout = 20 * time.Second
)

type seccompNotif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	NR    int32
	Arch  uint32
	IP    uint64
	Args  [6]uint64
}

type seccompResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

// --- child side --------------------------------------------------------------

func guardFilter() []unix.SockFilter {
	const (
		ld  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret = unix.BPF_RET | unix.BPF_K
	)
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	// Offsets into struct seccomp_data; both supported architectures are little endian.
	const offNR, offArch, offArg4Lo, offArg4Hi = 0, 4, 48, 52

	nativeArch, foreign := uint32(unix.AUDIT_ARCH_X86_64), []uint32{102, 359} // i386 socketcall, socket
	if runtime.GOARCH == "arm64" {
		nativeArch, foreign = unix.AUDIT_ARCH_AARCH64, []uint32{102, 281} // arm socketcall, socket
	}
	const ioUringSetup = 425 // the same number on every architecture

	// 32-bit programs cannot be supervised, so they get no sockets at all.
	foreignProgram := []unix.SockFilter{stmt(ld, offNR)}
	for _, nr := range append(foreign, ioUringSetup) {
		foreignProgram = append(foreignProgram, jump(jeq, nr, 0, 1), stmt(ret, seccompRetErrno|uint32(unix.EACCES)))
	}
	foreignProgram = append(foreignProgram, stmt(ret, seccompRetAllow))

	program := []unix.SockFilter{stmt(ld, offArch), jump(jeq, nativeArch, uint8(len(foreignProgram)), 0)}
	program = append(program, foreignProgram...)
	program = append(program, stmt(ld, offNR))
	if runtime.GOARCH == "amd64" { // the x32 ABI
		program = append(program, jump(jge, 0x40000000, 0, 1), stmt(ret, seccompRetErrno|uint32(unix.ENOSYS)))
	}
	// io_uring performs network operations without further system calls.
	program = append(program, jump(jeq, ioUringSetup, 0, 1), stmt(ret, seccompRetErrno|uint32(unix.ENOSYS)))
	for _, nr := range []uint32{unix.SYS_CONNECT, unix.SYS_LISTEN, unix.SYS_SENDMSG, unix.SYS_SENDMMSG} {
		program = append(program, jump(jeq, nr, 0, 1), stmt(ret, seccompRetUserNotif))
	}
	// sendto without an address is plain send(): keep that hot path in the kernel.
	program = append(program,
		jump(jeq, unix.SYS_SENDTO, 0, 6),
		stmt(ld, offArg4Lo), jump(jeq, 0, 0, 3),
		stmt(ld, offArg4Hi), jump(jeq, 0, 0, 1),
		stmt(ret, seccompRetAllow), stmt(ret, seccompRetUserNotif),
		stmt(ret, seccompRetAllow))
	return program
}

func installGuardFilter() (int, error) {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return -1, fmt.Errorf("no_new_privs: %w", err)
	}
	filter := guardFilter()
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// WAIT_KILLABLE_RECV (Linux 5.19) stops signals from restarting a call we are
	// already handling. Older kernels work without it.
	for _, flags := range []uintptr{seccompFlagNewListener | seccompFlagWaitKillableRecv, seccompFlagNewListener} {
		fd, _, errno := unix.Syscall(unix.SYS_SECCOMP, seccompSetModeFilter, flags, uintptr(unsafe.Pointer(&prog)))
		runtime.KeepAlive(filter)
		if errno == 0 {
			return int(fd), nil
		}
		if errno != unix.EINVAL {
			return -1, fmt.Errorf("seccomp: %w", errno)
		}
	}
	return -1, fmt.Errorf("seccomp user notification is not supported by this kernel")
}

// maybeRunGuardExec turns this process into the guarded child when it was started
// as the guard helper. It only returns in a normal invocation.
func maybeRunGuardExec() {
	if len(os.Args) < 4 || os.Args[1] != guardExecArg {
		return
	}
	runtime.LockOSThread()
	unix.CloseOnExec(guardSocketFD)

	// The filter applies per thread, and filtered threads block in sendmsg until
	// someone supervises them. Hand the listener over from a thread that is
	// pinned before the filter exists.
	ready, listener, handedOver := make(chan struct{}), make(chan int), make(chan error)
	go func() {
		runtime.LockOSThread()
		close(ready)
		fd := <-listener
		err := unix.Sendmsg(guardSocketFD, []byte{'G'}, unix.UnixRights(fd), nil, 0)
		if err == nil {
			_, err = unix.Read(guardSocketFD, make([]byte, 1))
		}
		handedOver <- err
	}()
	<-ready

	fd, err := installGuardFilter()
	if err != nil {
		_, _ = unix.Write(guardSocketFD, []byte("E"+err.Error()))
	} else {
		listener <- fd
		if err := <-handedOver; err != nil {
			fmt.Fprintf(os.Stderr, "wrapguard: failed to hand over the leak guard: %v\n", err)
			os.Exit(126)
		}
	}

	env := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		if value, ok := strings.CutPrefix(entry, guardPreloadEnv+"="); ok {
			entry = "LD_PRELOAD=" + value
		}
		env = append(env, entry)
	}
	err = unix.Exec(os.Args[2], os.Args[3:], env)
	fmt.Fprintf(os.Stderr, "wrapguard: failed to execute %s: %v\n", os.Args[2], err)
	if errors.Is(err, unix.ENOENT) {
		os.Exit(127)
	}
	os.Exit(126)
}

// --- supervisor side ---------------------------------------------------------

type leakGuard struct {
	listener  int
	tunnel    *Tunnel
	socksPort int
	dnsPort   int // 0 leaves DNS to the host
	canDup    bool
	onListen  func(pid int, addr netip.AddrPort)
}

// startGuarded starts cmd under the leak guard. guarded is false when the kernel or
// container does not allow it; the command is running either way unless err is set.
func startGuarded(cmd *exec.Cmd, execPath string, guard *leakGuard) (guarded bool, reason string, err error) {
	if cmd.Err != nil {
		return false, "", cmd.Err
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, "", err
	}
	defer unix.Close(pair[0])
	childEnd := os.NewFile(uintptr(pair[1]), "guard")

	cmd.Args = append([]string{execPath, guardExecArg, cmd.Path}, cmd.Args...)
	cmd.Path = execPath
	cmd.ExtraFiles = []*os.File{childEnd}
	// The helper itself must not load the injected library.
	for i, entry := range cmd.Env {
		if value, ok := strings.CutPrefix(entry, "LD_PRELOAD="); ok {
			cmd.Env[i] = guardPreloadEnv + "=" + value
		}
	}
	err = cmd.Start()
	childEnd.Close()
	if err != nil {
		return false, "", err
	}

	fail := func(err error) (bool, string, error) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return false, "", fmt.Errorf("leak guard: %w", err)
	}
	_ = unix.SetsockoptTimeval(pair[0], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10})
	buf, oob := make([]byte, 256), make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(pair[0], buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return fail(err)
	}
	if n == 0 {
		return fail(io.ErrUnexpectedEOF)
	}
	if buf[0] != 'G' {
		return false, string(buf[1:n]), nil
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(messages) != 1 {
		return fail(fmt.Errorf("no listener received: %v", err))
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		return fail(fmt.Errorf("no listener received: %v", err))
	}

	guard.listener = fds[0]
	// Docker's default profile denies pidfd_getfd. Without it the guard can only
	// refuse traffic the injected library missed, not tunnel it.
	if dup, err := dupFromProcess(cmd.Process.Pid, guardSocketFD); err == nil {
		unix.Close(dup)
		guard.canDup = true
	}
	if !guard.canDup {
		guard.dnsPort = 0
	}
	go guard.serve()
	if _, err := unix.Write(pair[0], []byte{'K'}); err != nil {
		return fail(err)
	}
	return true, "", nil
}

func (g *leakGuard) serve() {
	defer unix.Close(g.listener)
	for {
		pfd := []unix.PollFd{{Fd: int32(g.listener), Events: unix.POLLIN}}
		if _, err := unix.Poll(pfd, -1); err == unix.EINTR {
			continue
		} else if err != nil {
			logger.Errorf("Leak guard stopped: %v", err)
			return
		}
		if pfd[0].Revents&unix.POLLIN == 0 {
			return // every guarded process has exited
		}
		var notif seccompNotif
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(g.listener), seccompIoctlRecv, uintptr(unsafe.Pointer(&notif))); errno != 0 {
			if errno == unix.EINTR || errno == unix.ENOENT {
				continue // the caller went away in the meantime
			}
			logger.Errorf("Leak guard stopped: %v", errno)
			return
		}
		go func() {
			resp := seccompResp{ID: notif.ID}
			if errno := g.handle(&notif); errno == errGuardContinue {
				resp.Flags = seccompRespContinue
			} else {
				resp.Error = -int32(errno)
			}
			_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(g.listener), seccompIoctlSend, uintptr(unsafe.Pointer(&resp)))
		}()
	}
}

// errGuardContinue lets the kernel run the call. An errno of 0 means the guard
// completed the call on the caller's behalf.
const errGuardContinue = unix.Errno(0xffff)

func (g *leakGuard) stillValid(id uint64) bool {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(g.listener), seccompIoctlIDValid, uintptr(unsafe.Pointer(&id)))
	return errno == 0
}

func (g *leakGuard) handle(n *seccompNotif) unix.Errno {
	pid, fd := int(n.PID), int(int32(n.Args[0]))
	switch uintptr(n.NR) {
	case unix.SYS_LISTEN:
		g.reportListen(n, pid, fd)
		return errGuardContinue
	case unix.SYS_CONNECT:
		return g.check(n, pid, fd, n.Args[1], uint32(n.Args[2]), true)
	case unix.SYS_SENDTO:
		return g.check(n, pid, fd, n.Args[4], uint32(n.Args[5]), false)
	case unix.SYS_SENDMSG:
		return g.checkMessages(n, pid, fd, 1, unix.SizeofMsghdr)
	case unix.SYS_SENDMMSG:
		count := int(uint32(n.Args[2]))
		if count > 1024 { // the kernel's own cap (UIO_MAXIOV)
			count = 1024
		}
		return g.checkMessages(n, pid, fd, count, unix.SizeofMsghdr+8)
	}
	return errGuardContinue
}

// checkMessages vets the destination of each msghdr in an array.
func (g *leakGuard) checkMessages(n *seccompNotif, pid, fd, count, stride int) unix.Errno {
	if count <= 0 {
		return errGuardContinue
	}
	headers := make([]byte, count*stride)
	if !readMemory(pid, n.Args[1], headers) {
		return unix.EFAULT
	}
	for i := 0; i < count; i++ {
		header := headers[i*stride:]
		name, nameLen := binary.LittleEndian.Uint64(header), binary.LittleEndian.Uint32(header[8:])
		if name == 0 || nameLen == 0 {
			continue
		}
		if errno := g.check(n, pid, fd, name, nameLen, false); errno != errGuardContinue {
			return errno
		}
	}
	return errGuardContinue
}

func (g *leakGuard) check(n *seccompNotif, pid, fd int, ptr uint64, size uint32, isConnect bool) unix.Errno {
	if ptr == 0 || size < 2 {
		return errGuardContinue
	}
	raw := make([]byte, min(size, 128))
	if !readMemory(pid, ptr, raw) {
		return unix.EFAULT
	}
	if !g.stillValid(n.ID) {
		return unix.EINTR
	}

	family := binary.LittleEndian.Uint16(raw)
	if family == unix.AF_UNIX {
		if isConnect && g.dnsPort != 0 && isResolverSocket(raw[2:]) {
			return unix.ECONNREFUSED // makes libc fall back to plain DNS
		}
		return errGuardContinue
	}
	target, ok := parseSockaddr(family, raw)
	if !ok {
		return errGuardContinue
	}

	addr := target.Addr()
	isDNS := target.Port() == 53 && g.dnsPort != 0
	if !isDNS && (addr.IsLoopback() || addr.IsUnspecified()) {
		return errGuardContinue
	}

	sock, sockType := -1, 0
	if g.canDup {
		var err error
		if sock, err = dupFromProcess(pid, fd); err != nil {
			return unix.EBADF
		}
		defer unix.Close(sock)
		if !g.stillValid(n.ID) {
			return unix.EINTR
		}
		if sockType, err = unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_TYPE); err != nil {
			return errGuardContinue
		}
	}

	if isDNS {
		// Resolvers on loopback are redirected too: they forward to the host's servers.
		if !isConnect || sock < 0 {
			return unix.ECONNREFUSED
		}
		return connectLoopback(sock, g.dnsPort)
	}

	protocol := "udp"
	if sockType == unix.SOCK_STREAM {
		protocol = "tcp"
	}
	carried := g.carries(target, protocol)
	if sock < 0 && !carried {
		carried = g.carries(target, "tcp") // type unknown: either answer counts
	}
	switch {
	case !carried:
		return errGuardContinue
	case target.Port() == 53 && sockType != unix.SOCK_STREAM:
		return errGuardContinue // no DNS servers configured: the host resolves
	case sockType == unix.SOCK_STREAM && isConnect:
		return g.proxyConnect(sock, target)
	case sockType == unix.SOCK_STREAM:
		return unix.EOPNOTSUPP // TCP Fast Open; callers retry with connect()
	}
	logger.Debugf("Leak guard: refused %s to %s from pid %d", protocol, target, pid)
	return unix.EHOSTUNREACH
}

// carries reports whether traffic to target belongs to the tunnel.
func (g *leakGuard) carries(target netip.AddrPort, protocol string) bool {
	router := g.tunnel.router
	peer, _ := router.FindPeerForDestination(target.Addr().AsSlice(), int(target.Port()), protocol)
	return peer != nil || router.IsFullTunnel()
}

func (g *leakGuard) reportListen(n *seccompNotif, pid, fd int) {
	if !g.canDup || g.onListen == nil {
		return
	}
	sock, err := dupFromProcess(pid, fd)
	if err != nil {
		return
	}
	defer unix.Close(sock)
	sockType, err := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || sockType != unix.SOCK_STREAM || !g.stillValid(n.ID) {
		return
	}
	local, err := unix.Getsockname(sock)
	if err != nil {
		return
	}
	var addr netip.AddrPort
	switch sa := local.(type) {
	case *unix.SockaddrInet4:
		addr = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port))
	case *unix.SockaddrInet6:
		addr = netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), uint16(sa.Port))
	}
	if addr.Port() != 0 {
		g.onListen(pid, addr)
	}
}

// proxyConnect connects the caller's own socket (sock shares its open file
// description) to the target through the SOCKS server.
func (g *leakGuard) proxyConnect(sock int, target netip.AddrPort) unix.Errno {
	if errno := connectLoopback(sock, g.socksPort); errno != 0 {
		return errno
	}
	errno := socksHandshake(sock, target, time.Now().Add(guardConnectTimeout))
	if errno != 0 {
		// Leave nothing that could be mistaken for an established connection.
		unspec := unix.RawSockaddr{Family: unix.AF_UNSPEC}
		_, _, _ = unix.Syscall(unix.SYS_CONNECT, uintptr(sock), uintptr(unsafe.Pointer(&unspec)), unix.SizeofSockaddrInet4)
	}
	return errno
}

func connectLoopback(sock, port int) unix.Errno {
	var sa unix.Sockaddr = &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
	if domain, err := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_DOMAIN); err == nil && domain == unix.AF_INET6 {
		_ = unix.SetsockoptInt(sock, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
		sa = &unix.SockaddrInet6{Port: port, Addr: netip.MustParseAddr("::ffff:127.0.0.1").As16()}
	}
	err := unix.Connect(sock, sa)
	if err == unix.EINPROGRESS {
		if errno := waitSocket(sock, unix.POLLOUT, time.Now().Add(5*time.Second)); errno != 0 {
			return errno
		}
		soError, soErr := unix.GetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_ERROR)
		if soErr == nil && soError != 0 {
			err = unix.Errno(soError)
		} else {
			err = soErr
		}
	}
	return toErrno(err)
}

func socksHandshake(sock int, target netip.AddrPort, deadline time.Time) unix.Errno {
	if errno := sendAll(sock, []byte{5, 1, 0}, deadline); errno != 0 {
		return errno
	}
	greeting := make([]byte, 2)
	if errno := recvAll(sock, greeting, deadline); errno != 0 {
		return errno
	}
	if greeting[0] != 5 || greeting[1] != 0 {
		return unix.ECONNREFUSED
	}

	request := []byte{5, 1, 0, 1}
	if !target.Addr().Is4() {
		request[3] = 4
	}
	request = append(request, target.Addr().AsSlice()...)
	request = binary.BigEndian.AppendUint16(request, target.Port())
	if errno := sendAll(sock, request, deadline); errno != 0 {
		return errno
	}

	// Read exactly the reply: bytes after it belong to the caller.
	header := make([]byte, 4)
	if errno := recvAll(sock, header, deadline); errno != 0 {
		return errno
	}
	if header[0] != 5 || header[1] != 0 {
		return unix.ECONNREFUSED
	}
	rest := 4 + 2
	switch header[3] {
	case 1:
	case 4:
		rest = 16 + 2
	default:
		return unix.ECONNREFUSED
	}
	return recvAll(sock, make([]byte, rest), deadline)
}

func waitSocket(sock int, events int16, deadline time.Time) unix.Errno {
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return unix.ETIMEDOUT
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(sock), Events: events}}, int(remaining.Milliseconds())+1)
		if err != nil && err != unix.EINTR {
			return toErrno(err)
		}
		if n > 0 {
			return 0
		}
	}
}

func sendAll(sock int, data []byte, deadline time.Time) unix.Errno {
	for len(data) > 0 {
		if errno := waitSocket(sock, unix.POLLOUT, deadline); errno != 0 {
			return errno
		}
		n, err := unix.SendmsgN(sock, data, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return toErrno(err)
		}
		data = data[n:]
	}
	return 0
}

func recvAll(sock int, data []byte, deadline time.Time) unix.Errno {
	for len(data) > 0 {
		if errno := waitSocket(sock, unix.POLLIN, deadline); errno != 0 {
			return errno
		}
		n, _, err := unix.Recvfrom(sock, data, unix.MSG_DONTWAIT)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return toErrno(err)
		}
		if n == 0 {
			return unix.ECONNREFUSED
		}
		data = data[n:]
	}
	return 0
}

func toErrno(err error) unix.Errno {
	if err == nil {
		return 0
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return unix.EIO
}

// dupFromProcess duplicates a descriptor of another thread's process.
func dupFromProcess(tid, fd int) (int, error) {
	pidfd, err := unix.PidfdOpen(tid, 0)
	if err != nil {
		// pidfds refer to whole processes; find the one this thread belongs to.
		pid, lookupErr := threadGroup(tid)
		if lookupErr != nil {
			return -1, err
		}
		if pidfd, err = unix.PidfdOpen(pid, 0); err != nil {
			return -1, err
		}
	}
	defer unix.Close(pidfd)
	return unix.PidfdGetfd(pidfd, fd, 0)
}

func threadGroup(tid int) (int, error) {
	status, err := os.ReadFile("/proc/" + strconv.Itoa(tid) + "/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if value, ok := strings.CutPrefix(line, "Tgid:"); ok {
			return strconv.Atoi(strings.TrimSpace(value))
		}
	}
	return 0, fmt.Errorf("no Tgid for thread %d", tid)
}

func readMemory(pid int, ptr uint64, buf []byte) bool {
	local := []unix.Iovec{{Base: &buf[0]}}
	local[0].SetLen(len(buf))
	remote := []unix.RemoteIovec{{Base: uintptr(ptr), Len: len(buf)}}
	n, err := unix.ProcessVMReadv(pid, local, remote, 0)
	return err == nil && n == len(buf)
}

func parseSockaddr(family uint16, raw []byte) (netip.AddrPort, bool) {
	switch {
	case family == unix.AF_INET && len(raw) >= 8:
		addr, _ := netip.AddrFromSlice(raw[4:8])
		return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(raw[2:])), true
	case family == unix.AF_INET6 && len(raw) >= 24:
		addr, _ := netip.AddrFromSlice(raw[8:24])
		return netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(raw[2:])), true
	}
	return netip.AddrPort{}, false
}

// isResolverSocket matches local services that resolve names on the host's behalf.
func isResolverSocket(path []byte) bool {
	name, _, _ := strings.Cut(string(path), "\x00")
	switch name {
	case "/var/run/nscd/socket", "/run/nscd/socket",
		"/run/systemd/resolve/io.systemd.Resolve", "/var/run/systemd/resolve/io.systemd.Resolve":
		return true
	}
	return false
}
