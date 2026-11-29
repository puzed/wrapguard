//go:build linux && cgo

package main

/*
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void wrapguard_probe_connect(const char *ip, int port) {
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((unsigned short)port);
	if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) return;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return;
	connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	close(fd);
}
*/
import "C"

// probeConnect goes through libc. On Linux, Go's own net package makes raw
// system calls, which would never exercise the injected library.
func probeConnect(ip string, port int) {
	// The probe process exits right after this call, so the C string is not freed.
	C.wrapguard_probe_connect(C.CString(ip), C.int(port))
}
