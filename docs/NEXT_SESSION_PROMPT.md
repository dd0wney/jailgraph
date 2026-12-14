# Next-session prompt

> Singleton — overwritten by each session handoff. For network capture, the
> source of truth is PR #10 and the runbook it names; the latest
> `SESSION_HANDOFF_*.md` (2026-06-07) predates that work.

```
jailgraph `main` has ransomware `detect` (structural + entropy), `malware`
behaviours, `anomaly` (population LOTL detection, PR #8 merged), and macOS
(esf) + eBPF + seccomp capture, all runtime-validated on real hardware.

ONE open code thread:
- PR #10 (feat/network-capture): network capture phase 1. eBPF egress connects
  (fentry/security_socket_connect, folded in-kernel per (tgid, dest)) + DNS
  queries (fentry/udp_sendmsg, qname parsed in userspace) -> :Endpoint/CONNECTED
  and :Domain/RESOLVED in the graph. Consumers: `malware` network category
  (public egress with no DNS), `anomaly` endpoints dimension (gated on the
  per-run `net_capture` flag). CI green on a4a11b4.

  The eBPF program has NEVER been loaded into a kernel. Do not merge until the
  box validation passes.

  The ITER_UBUF bug is fixed in code (a049b2c): the DNS hook read only
  msg_iter.__iov, so a single-buffer send (the glibc resolver's common path)
  silently captured nothing. dns_payload() now branches on iter_type.

NEXT STEP — validate on the box, following
docs/superpowers/plans/2026-07-03-network-capture-validation.md:
1. Pull feat/network-capture; rebuild /tmp/jgws/jailgraph-bin.
2. Run TestEBPF_DNSCaptureBothIterKinds FIRST (commands in runbook risk #1).
   Both subtests (ubuf, iovec) must pass. ubuf failing alone = the UBUF branch
   is not taking effect on this kernel.
3. Run the end-to-end scenarios; confirm the :Domain node for example.com.
   A clean run with no :Domain node is the silent-failure signature, not
   "no DNS happened". Check /etc/resolv.conf for v6 nameservers first (the
   hook is IPv4-transport only).

Box: 10.10.2.243, staged in /tmp/jgws (graphdb :8080, smoke.key,
jailgraph-bin), Go at /tmp/go/bin. Staged as of 2026-06-07 and /tmp may have
been cleared since: check before relying on it. Privileged runs need the
YubiKey.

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
