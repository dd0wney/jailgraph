# Network capture — on-hardware validation runbook

Box: the development workstation itself (10.10.2.243, hostname `fedora`,
kernel 7.3.8 as of 2026-12-14). YubiKey sudo for privileged eBPF. Go is
`/usr/local/go/bin/go` (on the user's PATH; do not assume it is on sudo's).

Staging: /tmp/jgws (graphdb on :8080, key in smoke.key, jailgraph-bin). /tmp
is cleared between boots: as of 2026-12-14 /tmp/jgws did not exist and nothing
listened on :8080. Recreate it before the scenarios:
`mkdir -p /tmp/jgws && go build -o /tmp/jgws/jailgraph-bin ./cmd/jailgraph`,
then start graphdb on :8080 and put its key in /tmp/jgws/smoke.key.

Regenerate eBPF bindings first if trace.bpf.c changed. Only podman is
installed (the `make bpf-generate` target calls docker):
`podman build --target bpf-artifacts --output internal/ebpf .` then rebuild.
Confirm the verifier accepts all hooks (no load error from Start) before
trusting any result.

Privileged tests: compile unprivileged, run only the binary as root:
```
go test -c -tags linux_integration -o /tmp/jgws/ebpf.test ./internal/ebpf/
sudo /tmp/jgws/ebpf.test -test.run '^TestEBPF_' -test.count 1 -test.v
```

## Why this document exists

The eBPF hooks added for network capture (`security_socket_connect`,
`udp_sendmsg`) cannot be compiled, loaded, or verifier-checked in the build
environment this feature was developed in (no docker/clang toolchain, no
privileged kernel access). Everything below THE RUNTIME RISKS section is
covered by unit tests that exercise the decode/parse logic without a kernel;
but whether the hooks actually fire, actually read the right memory, and
actually produce the data those decoders expect has **never been observed on
real hardware**. This runbook is the only place that gets checked. Do not
skip it and do not report the feature "done" without running it.

## eBPF runtime risks to verify FIRST on the box

### 0. Kernel BTF header too new for cilium/ebpf (fixed, PR #11)

Every collector start failed on kernel 7.3 with `load vmlinux: parsing .BTF
header: header contains non-zero trailer`. The kernel's BTF header is 32
bytes (a layout section follows str_len); cilium/ebpf v0.21.0 accepts only
the 24-byte header. v0.22.0 parses it. `TestKernelBTFParses` (unprivileged)
guards this. If a future kernel extends the header again, that test fails
first, without sudo.

These are known, specific ways the capture can silently produce nothing (or
wrong data) despite the verifier accepting the program and the run completing
with no errors. Check them in this order — #1 is the one most likely to make
DNS capture look "done" in this codebase but produce zero :Domain nodes on
real traffic.

### 1. ITER_UBUF / ITER_IOVEC payload read (fixed in code; confirm first)

The `udp_sendmsg` hook originally read the query payload only via
`msg->msg_iter.__iov`, which assumes the classic `ITER_IOVEC` state. A
single-buffer `write()`/`send()`/`sendmsg()` (the glibc resolver's common path)
builds an **`ITER_UBUF`** iterator, whose union slot holds the user buffer
address itself. Reading it as an iovec pointer failed, so the hook returned 0
cleanly: no EVENT_DNS, no :Domain node, nothing in the error log.

The hook now branches on `iter_type` via `dns_payload()` in `trace.bpf.c`:
`ITER_UBUF` reads `iter->ubuf` + `iter->count`, `ITER_IOVEC` reads the first
iovec, and other kinds are skipped. The enum values are CO-RE relocated.

**Validated 2026-12-14 on kernel 7.3.8** (with cilium/ebpf v0.22.0):
the pre-fix code (9bc6045) FAILED the `ubuf` subtest (`saw []`) and passed
`iovec`, which proves both the bug and that the test detects it. The merged
PR #10 tree (d2b4dc1) passed both subtests and all other `TestEBPF_*` tests.

**Box step (run before the scenarios below):**
1. Re-run the discriminating integration test after any change to the hook
   or on a new kernel. It drives one DNS query down each iterator kind
   (commands at the top; use `-test.run TestEBPF_DNSCaptureBothIterKinds`).
2. Both subtests (`ubuf`, `iovec`) must pass. If `ubuf` fails and `iovec`
   passes, the UBUF branch is not taking effect on this kernel: check
   `enum iter_type` and the `iov_iter` layout in the running kernel's BTF.
3. Then run scenario 1 and confirm a `:Domain` node for `example.com`.
   NOT YET DONE as of 2026-12-14 (no graphdb staged).
4. Do **not** report N4 (DNS capture) validated end-to-end until the
   :Domain node is present in the graph. A clean run with no :Domain node is exactly what
   this failure mode looks like.

### 2. Unconnected sendto() is not captured

The hook keys the destination port off the connected socket
(`sk->__sk_common.skc_dport`). A `connect()`ed UDP socket followed by `send()`
carries this correctly. An **unconnected** `sendto(sock, ..., dest_addr)` —
common in some resolver implementations that don't `connect()` their UDP
socket before sending each query — does not populate `skc_dport` with the
per-call destination, so the port filter never matches `DNS_PORT` and the
query is invisible to this hook.

**Box step:** identify which DNS path the box's resolver stack actually uses
(glibc `res_send`/`__res_context_send` vs `systemd-resolved` vs `nss-dns` vs
a stub resolver in a container) and note explicitly whether it uses a
connected or unconnected UDP socket per query. If the box runs
`systemd-resolved` (common on Fedora, which this box's OS suggests), queries
from user processes typically go over a local stub-resolver socket to
`127.0.0.53:53`, and `systemd-resolved` itself makes the upstream query —
confirm which process (the target, or `systemd-resolved`) is the one
`tracked` by the collector, since the hook only fires for tracked tgids.

### 3. Short-buffer over-read (low priority)

The hook always reads a fixed `DNS_SAMPLE_LEN` (256 bytes) from the user
buffer regardless of the actual `iov_len`. If `iov_len < 256` and the buffer
sits near a page boundary, `bpf_probe_read_user` reading past the end of the
mapped page fails and the event is discarded (`bpf_ringbuf_discard`) rather
than partially decoded — this is a silent drop of one query, not a crash.
Low priority: note whether this occurs in practice (small DNS queries are the
common case, so this may fire often), but a single dropped query is much
lower severity than DNS capture no-op'ing entirely (#1).

### 4. DNS capture is IPv4-transport-only

The hook is attached to `udp_sendmsg` only; a resolver that queries an IPv6
nameserver goes through `udpv6_sendmsg` instead and is never hooked, yielding
no :Domain node — the same silent-no-op signature as #1 (ITER_UBUF), so check
`/etc/resolv.conf` for v6 nameservers before blaming ITER_UBUF. (`udpv6_sendmsg`
capture is phase 2.)

---

## Functional validation scenarios

Run these after confirming (or fixing) the risks above. Each targets one
piece of the spec (N1–N4, malware network axis, anomaly endpoints dimension).

### 1. Connect + DNS end-to-end
- Run: `sudo /tmp/jgws/jailgraph-bin learn --collector ebpf -- curl -s https://example.com`
- Then: `jailgraph anomaly --run <id>` / `jailgraph malware --run <id>`
- Expect in graphdb: an :Endpoint node (example.com's IP, port 443, proto tcp),
  a :Domain node (example.com), a RESOLVED edge and a CONNECTED edge from the
  curl process. `jailgraph profile --run <id>` lists the endpoint.
- This is also the check for runtime risk #1 above — if the :Domain node is
  missing, do not move on until that's resolved (or explicitly understood).

### 2. Beacon dedup
- Run a target that connects to the same host in a loop
  (`while true; do curl -s https://example.com >/dev/null; sleep 5; done`) for ~1 min under learn.
- Expect: ONE :Endpoint node; CONNECTED.count climbs with the loop count; the
  ringbuf is not flooded (no drop counter on the Run for connects — they fold
  in-kernel).

### 3. Raw-IP egress → malware no-DNS signal
- Run: `sudo /tmp/jgws/jailgraph-bin learn --collector ebpf -- curl -s http://93.184.216.34/`
  (a public IP literal; no DNS).
- Then: `jailgraph malware --run <id>`
- Expect: an :Endpoint node, NO :Domain node, and a `network` category finding
  ("public egress with no DNS resolution"). If the target was launched by a
  suspicious lineage (e.g. a curl-named binary spawning sh), the combination
  verdict escalates to High.
- Cross-check against risk #1: this scenario's absence of a :Domain node is
  *expected* (no DNS was performed at all), unlike scenario 1 where its
  absence would be suspicious.

### 4. seccomp backend → dimension absent
- Run the same target under `--collector seccomp`.
- Then: `jailgraph anomaly --run <id>` against the eBPF baseline.
- Expect: the endpoints dimension reports "cannot score endpoints — no
  comparable baseline" (NetCapture false → not comparable), NO false endpoint
  novelty, exit 0.
- Also confirm the Run node's `net_capture` property is `false` for this run
  (via the graphdb API or `jailgraph profile --run <id>`), and `true` for the
  eBPF runs in scenarios 1–3 — this is the flag this task (Task 7) adds, and
  it is what gates the "absent" behavior above.

## Honest caveats confirmed here

- ≥High escalation paths are unit-tested; these runs validate capture + graph
  shape + the no-DNS/absent-dimension behavior, not headline verdicts at N>=5.
- DoH/DoT/DNS-over-TCP are not captured (step 1 uses plaintext DNS via the
  system resolver). A DoH client would show an :Endpoint with no :Domain —
  indistinguishable in the graph from the raw-IP-no-DNS case in scenario 3.
  This is a known, accepted blind spot (documented in the network-capture
  plan), not a bug to chase on the box.
- DNS capture (N4) is not validated until `TestEBPF_DNSCaptureBothIterKinds`
  passes on the box and scenario 1 is re-run end-to-end. Do not report N4 "validated on hardware" on the strength of a
  clean run alone — the :Domain node must actually be present.
