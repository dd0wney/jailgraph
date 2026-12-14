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

	"golang.org/x/sys/unix"

	"github.com/dd0wney/jailgraph/internal/collector"
)

// dnsHelperEnv selects which send path the re-executed test binary uses. The
// two paths reach udp_sendmsg with different iov_iter kinds, and the DNS hook
// must read the payload from both.
const dnsHelperEnv = "JAILGRAPH_DNS_HELPER"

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
			// The collector's child inherits this environment.
			t.Setenv(dnsHelperEnv, tt.mode)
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
			// The subtest must not return while this goroutine can still call
			// t.Logf: logging after a test completes panics.
			errsDone := make(chan struct{})
			go func() {
				defer close(errsDone)
				for e := range coll.Errors() {
					t.Logf("collector error: %v", e)
				}
			}()

			domains := map[string]bool{}
			for e := range events {
				if e.Kind == collector.EventDNS {
					domains[e.Domain] = true
				}
			}
			<-errsDone
			if err := coll.Wait(); err != nil {
				t.Fatalf("helper process failed: %v", err)
			}
			if !domains[tt.domain] {
				t.Errorf("expected EventDNS for %q; saw %v", tt.domain, keysOfStr(domains))
			}
		})
	}
}
