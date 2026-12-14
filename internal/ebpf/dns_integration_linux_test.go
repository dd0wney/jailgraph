//go:build linux && linux_integration

package ebpf

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/dd0wney/jailgraph/internal/collector"
)

// dnsHelperEnv selects which send path the re-executed test binary uses. The
// two paths reach udp_sendmsg with different iov_iter kinds, and the DNS hook
// must read the payload from both.
const dnsHelperEnv = "JAILGRAPH_DNS_HELPER"

// unixSockEnv carries the path of the test's own Unix socket to the "otherunix"
// helper mode.
const unixSockEnv = "JAILGRAPH_UNIX_SOCK"

// resolverSock is the systemd-resolved varlink socket that glibc connects to
// instead of sending DNS packets.
const resolverSock = "/run/systemd/resolve/io.systemd.Resolve"

// buildDNSQuery returns a minimal DNS A query for name, so the hook's sample
// starts with a parseable header + qname.
func buildDNSQuery(name string) []byte {
	q := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(q[0:], 0x1234) // id
	binary.BigEndian.PutUint16(q[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(q[4:], 1)      // qdcount
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
	return q
}

// TestDNSHelperProcess is not a test: it is the traced target, re-executed by
// TestEBPF_DNSCaptureBothIterKinds. Nothing listens on 127.0.0.1:53; a UDP send
// still traverses udp_sendmsg, which is all the hook needs.
func TestDNSHelperProcess(t *testing.T) {
	mode := os.Getenv(dnsHelperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	// The Unix modes never touch UDP, so they return before the dial below.
	switch mode {
	case "resolver":
		dialUnixAndClose(t, resolverSock)
		return
	case "otherunix":
		dialUnixAndClose(t, os.Getenv(unixSockEnv))
		return
	case "resolver-nonul":
		// addrlen stops before the NUL: the hook must not rely on a terminator.
		_ = rawConnectUnix(t, resolverSock, false)
		return
	case "resolver-longer":
		// Same prefix, one more byte. ENOENT is expected; the hook fires before
		// the kernel resolves the path, so the error does not matter.
		_ = rawConnectUnix(t, resolverSock+"X", true)
		return
	}
	conn, err := net.Dial("udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	switch mode {
	case "ubuf":
		// write() on a connected socket with one buffer: the kernel builds an
		// ITER_UBUF iterator (the glibc resolver's common path).
		if _, err := conn.Write(buildDNSQuery("ubuf.jailgraph.test")); err != nil {
			t.Fatalf("write: %v", err)
		}
	case "iovec":
		// sendmsg() with two segments stays ITER_IOVEC; only single-segment
		// imports collapse to ITER_UBUF. The whole query sits in segment one.
		raw, err := conn.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatalf("syscall conn: %v", err)
		}
		var sendErr error
		ctlErr := raw.Write(func(fd uintptr) bool {
			bufs := [][]byte{buildDNSQuery("iovec.jailgraph.test"), {0}}
			_, sendErr = unix.SendmsgBuffers(int(fd), bufs, nil, nil, 0)
			return true
		})
		if ctlErr != nil || sendErr != nil {
			t.Fatalf("sendmsg: ctl=%v send=%v", ctlErr, sendErr)
		}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

// TestEBPF_DNSCaptureBothIterKinds is the discriminating test for the
// fentry/udp_sendmsg hook. Before the fix it read only iov_iter.__iov, which on
// an ITER_UBUF iterator aliases the user buffer address, so the "ubuf" case
// produced no EventDNS at all while the run still finished cleanly.
func TestEBPF_DNSCaptureBothIterKinds(t *testing.T) {
	tests := []struct {
		mode   string
		domain string
	}{
		{mode: "ubuf", domain: "ubuf.jailgraph.test"},
		{mode: "iovec", domain: "iovec.jailgraph.test"},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			domains := map[string]bool{}
			for _, e := range traceHelper(t, tt.mode) {
				if e.Kind == collector.EventDNS {
					domains[e.Domain] = true
				}
			}
			if !domains[tt.domain] {
				t.Errorf("expected EventDNS for %q; saw %v", tt.domain, keysOfStr(domains))
			}
		})
	}
}

// traceHelper traces one TestDNSHelperProcess run in the given mode and returns
// every event. The child inherits the mode through the environment.
func traceHelper(t *testing.T, mode string) []collector.BehaviorEvent {
	t.Helper()
	t.Setenv(dnsHelperEnv, mode)
	coll, err := NewCollector(os.Args[0], []string{"-test.run=^TestDNSHelperProcess$"}, Config{})
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	defer func() { _ = coll.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	events, err := coll.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Do not return while this goroutine can still call t.Logf: logging after
	// a test completes panics.
	errsDone := make(chan struct{})
	go func() {
		defer close(errsDone)
		for e := range coll.Errors() {
			t.Logf("collector error: %v", e)
		}
	}()

	var all []collector.BehaviorEvent
	for e := range events {
		all = append(all, e)
	}
	<-errsDone
	if err := coll.Wait(); err != nil {
		t.Fatalf("helper process failed: %v", err)
	}
	return all
}

func dialUnixAndClose(t *testing.T, path string) {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial unix %s: %v", path, err)
	}
	_ = conn.Close()
}

// rawConnectUnix calls connect(2) with an addrlen that the caller controls.
// net.Dial and unix.Connect always count the NUL terminator, so they cannot
// produce the no-NUL form that some clients send. It returns the connect error:
// the hook fires before the kernel checks the path, so callers may ignore it.
func rawConnectUnix(t *testing.T, path string, withNUL bool) error {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()

	var sa unix.RawSockaddrUnix
	sa.Family = unix.AF_UNIX
	if len(path) >= len(sa.Path) {
		t.Fatalf("path %q too long for sockaddr_un", path)
	}
	for i := 0; i < len(path); i++ {
		sa.Path[i] = int8(path[i])
	}
	addrlen := int(unsafe.Offsetof(sa.Path)) + len(path)
	if withNUL {
		addrlen++
	}
	_, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd),
		uintptr(unsafe.Pointer(&sa)), uintptr(addrlen))
	if errno != 0 {
		return errno
	}
	return nil
}

// TestEBPF_ResolverContact checks that a connect to the systemd-resolved socket
// yields one EventResolverContact, and that a connect to any other Unix socket
// yields none. The otherunix subtest is the negative control: without it, a
// hook that matched every AF_UNIX connect would pass the resolver subtest.
func TestEBPF_ResolverContact(t *testing.T) {
	tests := []struct {
		mode string
		want int
	}{
		{mode: "resolver", want: 1},
		{mode: "resolver-nonul", want: 1},
		// Negative controls: a hook that matched any AF_UNIX connect, or only
		// the 39-byte prefix, would report a contact here.
		{mode: "otherunix", want: 0},
		{mode: "resolver-longer", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			switch tt.mode {
			case "resolver", "resolver-nonul":
				if _, err := os.Stat(resolverSock); err != nil {
					t.Skipf("resolver socket not present: %v", err)
				}
			case "otherunix":
				sock := t.TempDir() + "/other.sock"
				ln, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				defer func() { _ = ln.Close() }()
				t.Setenv(unixSockEnv, sock)
			}
			var got []collector.BehaviorEvent
			for _, e := range traceHelper(t, tt.mode) {
				if e.Kind == collector.EventResolverContact {
					got = append(got, e)
				}
			}
			if len(got) != tt.want {
				t.Fatalf("EventResolverContact count = %d, want %d: %+v", len(got), tt.want, got)
			}
			if tt.want == 1 && got[0].Resolver != "systemd-resolved" {
				t.Errorf("Resolver = %q, want systemd-resolved", got[0].Resolver)
			}
		})
	}
}
