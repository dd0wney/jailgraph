# Next-session prompt

> Singleton — overwritten by each session handoff. For network capture, the
> source of truth is PRs #10/#11 and the runbook PR #10 names; the latest
> `SESSION_HANDOFF_*.md` (2026-06-07) predates that work.

```
jailgraph `main` has ransomware `detect` (structural + entropy), `malware`
behaviours, `anomaly` (population LOTL detection, PR #8 merged), and macOS
(esf) + eBPF + seccomp capture, runtime-validated on real hardware (eBPF on
kernel 7.3+ needs PR #11).

TWO open PRs; merge #11 first:
- PR #11 (fix/cilium-ebpf-btf-layout): cilium/ebpf v0.21.0 -> v0.22.0. Kernel
  7.3 emits a 32-byte BTF header (layout section) that v0.21.0 rejects with
  "header contains non-zero trailer", so EVERY eBPF collector start failed on
  this box, `main` included. Validated on hardware 2026-12-14. Merge first.
- PR #10 (feat/network-capture): network capture phase 1. eBPF egress connects
  (fentry/security_socket_connect, folded in-kernel per (tgid, dest)) + DNS
  queries (fentry/udp_sendmsg, qname parsed in userspace) -> :Endpoint/CONNECTED
  and :Domain/RESOLVED in the graph. Consumers: `malware` network category
  (public egress with no DNS), `anomaly` endpoints dimension (gated on the
  per-run `net_capture` flag). PR #11 is merged into it (d2b4dc1); once #11
  lands on main, #10's diff shows only its own changes.

  ITER_UBUF bug fixed (a049b2c) and validated on kernel 7.3.8 (2026-12-14):
  pre-fix code fails the `ubuf` subtest of TestEBPF_DNSCaptureBothIterKinds,
  d2b4dc1 passes it and every other TestEBPF_* test.

  systemd-resolved false positive fixed (runbook risk #5): glibc
  getaddrinfo() asks systemd-resolved over /run/systemd/resolve/
  io.systemd.Resolve, so the traced process sends no DNS and `malware` fired
  "public egress with no DNS" on every normal client (plain curl = CRITICAL).
  The connect hook now records that socket as :Resolver/RESOLVED_VIA, which
  suppresses the category. Validated on the box: curl run no longer fires
  `network`; a pre-fix run still does.

  All four runbook scenarios PASS on the box (2026-12-14). Scenario 2 also
  found that Endpoint/Domain/Resolver were missing from ingest sharedLabels,
  so every run duplicated those shared nodes; fixed with a unit test and
  confirmed on the box.

NEXT STEP: merge PR #11, then PR #10. The sharedLabels fix is confirmed on
the box (two runs to 1.1.1.1:443 -> one Endpoint node). Nothing else in the
runbook is open.

NEXT TASK after PR #10: a uprobe on glibc getaddrinfo() to record the queried
host name in the traced process. It restores :Domain nodes on systemd-resolved
hosts, and name->IP correlation closes the known evasion (open the resolver
socket, then dial a hardcoded IP; see publicEgressNoDNS comment).

Box = this workstation (10.10.2.243, hostname `fedora`, kernel 7.3.8). Go is
/usr/local/go/bin/go. /tmp is cleared between boots, so /tmp/jgws must be
recreated each time. Only podman is installed (Makefile targets call docker).
Privileged runs need the YubiKey: compile test binaries unprivileged, run only
the binary under sudo (runbook header has the commands). sudo drops
JAILGRAPH_API_KEY, so pass --api-key "$(cat /tmp/jgws/smoke.key)".

graphdb for the box (built from ../graphdb, which another agent owns):
`go build -o /tmp/jgws/graphdb-server ./cmd/server` in ../graphdb, then run it
with JWT_SECRET and ADMIN_PASSWORD set (both required) and
`-host 127.0.0.1 -port 8080 -data /tmp/jgws/data`. Log in as `admin` at
POST /auth/login, then create the key at POST /api/v1/apikeys with
{"name","permissions":["read","write"],"expires_in":<seconds>}. graphdb's
docs/API.md gives /auth/api-keys and a string expires_in: both are wrong.

Found during validation, outside network scope (not in PR #10):
- seccomp runs quarantine some SPAWNED edges (unresolved parent process node).
- anomaly's file dimension compares runs across backends with no coverage
  gate: a seccomp run reported 46 "novel" files (for example libc) against an
  eBPF baseline.
- Runs as root under sudo fire `privesc` (CAP_SYS_ADMIN) and `credentials`
  (/root/.ssh/known_hosts) on a plain curl, which alone gives High.

Known phase-1 gaps (documented in PR #10, not blockers): unconnected sendto()
to :53 uncaptured; IPv4 transport only (no udpv6_sendmsg hook); the DNS sample
reads a fixed 256 bytes, so a short buffer at a page end drops the query.

Open directions after PR #10, user's to pick:
1. Network capture phase 2: byte-volume/exfil accounting, bind/listen/accept,
   DoH/DoT/DNS-over-TCP, macOS esf network parity.
2. Learned EmbeddingScorer (JEPA) behind the anomaly Scorer seam, once enough
   runs accumulate; reported alongside, not replacing, the statistical verdict.
3. Enforcement (observe -> PREVENT): the seccomp user-notify backend can block a
   syscall but always CONTINUEs today; turn a High verdict into a real block.
4. Fleet threat-hunting / continuous-monitoring daemon over the graph.

Separate repos (NOT jailgraph), carried from 2026-06-07 and not re-checked:
nasc Cutover B (wire approval plugin in front of sudo per CUTOVER_RUNBOOK.md;
brick-risk, keep a pkexec recovery shell). stór 70c6231 is runtime-confirmed.
```
