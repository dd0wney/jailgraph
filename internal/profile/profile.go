// Package profile turns an observed behavior graph (one Run) into sandbox
// profiles: a firejail profile and an OCI-style seccomp profile.
//
// Honesty about strength (this matters — an over-claimed profile breaks programs
// or gives false confidence):
//
//   - The firejail FILESYSTEM + EXEC whitelist is genuinely evidence-based: it
//     lists exactly the files the program opened and the binaries it exec'd.
//     This is jailgraph's real value-add over a generic profile.
//   - The seccomp syscall policy is NOT a least-privilege allowlist. The
//     collector observes only a curated set of rare, security-relevant syscalls
//     (never the hot path), so we cannot know the full syscall set. Instead we
//     take a permissive baseline and DENY the dangerous syscalls the program
//     demonstrably never used ("baseline minus unobserved-dangerous"). A tight
//     allowlist needs the eBPF backend's full coverage (a later increment).
//   - Capability policy is evidence-based on full-coverage (eBPF) runs: firejail
//     emits `caps.keep <observed>` from capabilities the program's actions
//     required (cap_capable), or `caps.drop all` labeled as evidence ("needs
//     none") vs conservative default (partial coverage) accordingly. Observed
//     namespace types (unshare) are surfaced informationally.
package profile

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// GateableSyscalls is the set of dangerous, security-relevant syscalls the
// collector watches. The seccomp policy denies whichever of these the run never
// invoked. Kept in sync with internal/seccomp's flagged set, but defined here as
// portable strings so this package builds on every platform.
var GateableSyscalls = []string{
	"execve", "execveat",
	"clone", "clone3", "fork", "vfork",
	"open", "openat", "openat2",
	"unshare", "setns",
	"capset",
}

// Behavior is the observed surface of one run, reduced to what the profiles
// need. Caps/Namespaces are populated only by full-coverage (eBPF) runs.
type Behavior struct {
	RunID      string
	Target     string
	Syscalls   map[string]bool // observed syscall names
	Files      []string        // observed opened paths
	Binaries   []string        // observed exec'd binary paths
	Caps       []string        // capabilities the program's actions required (eBPF only)
	Namespaces []string        // namespace types the program created (eBPF only)
	Endpoints  []string        // network destinations "ip:port" contacted (eBPF only)
	Domains    []string        // DNS names queried (eBPF only)
	Resolvers  []string        // local resolver services contacted, eBPF only
	Lossy      bool            // the trace dropped events; profile is unsafe
	// FullCoverage is true only when the collector observed the COMPLETE syscall
	// set (eBPF). It gates default-deny (least-privilege) seccomp generation: a
	// default-deny profile from partial coverage would deny syscalls the program
	// actually needs.
	FullCoverage bool
	// NetCapture is true only when the collector observed the network dimension
	// (connects + DNS) — currently the eBPF backend only. Distinct from
	// FullCoverage: it is the real per-run flag (Run node net_capture), not a
	// syscall-coverage proxy. Consumers (e.g. malware's network category) must
	// gate on this, not FullCoverage, to report the dimension absent correctly.
	NetCapture bool
}

// Union merges several runs' behaviors into one — the way to build an
// enforce-safe baseline, since a single run misses error/signal/rare-branch
// paths. Set-valued fields union; Lossy is OR (any lossy run taints the result);
// FullCoverage is AND (the union is full-coverage only if EVERY run was — an
// eBPF run unioned with a seccomp run is partial). NetCapture is NOT merged:
// the unioned Behavior is always treated as network-blind (conservative
// default-false), since a mixed union can't honestly claim the net_capture
// guarantee of every input run.
func Union(runID string, behaviors ...Behavior) Behavior {
	u := Behavior{RunID: runID, Syscalls: map[string]bool{}, FullCoverage: len(behaviors) > 0}
	files, bins, caps, ns := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	eps := map[string]struct{}{}
	doms := map[string]struct{}{}
	resolvers := map[string]struct{}{}
	for _, b := range behaviors {
		for sc := range b.Syscalls {
			u.Syscalls[sc] = true
		}
		addAll(files, b.Files)
		addAll(bins, b.Binaries)
		addAll(caps, b.Caps)
		addAll(ns, b.Namespaces)
		addAll(eps, b.Endpoints)
		addAll(doms, b.Domains)
		addAll(resolvers, b.Resolvers)
		u.Lossy = u.Lossy || b.Lossy
		u.FullCoverage = u.FullCoverage && b.FullCoverage
		if u.Target == "" {
			u.Target = b.Target
		}
	}
	u.Files = sortedKeys(files)
	u.Binaries = sortedKeys(bins)
	u.Caps = sortedKeys(caps)
	u.Namespaces = sortedKeys(ns)
	u.Endpoints = sortedKeys(eps)
	u.Domains = sortedKeys(doms)
	u.Resolvers = sortedKeys(resolvers)
	return u
}

func addAll(set map[string]struct{}, items []string) {
	for _, it := range items {
		set[it] = struct{}{}
	}
}

// DeniedSyscalls returns the gateable syscalls the run never invoked — the ones
// the seccomp policy denies. Sorted for deterministic output.
func (b Behavior) DeniedSyscalls() []string {
	var denied []string
	for _, sc := range GateableSyscalls {
		if !b.Syscalls[sc] {
			denied = append(denied, sc)
		}
	}
	sort.Strings(denied)
	return denied
}

// ociSeccomp is the subset of the OCI runtime-spec seccomp schema we emit.
type ociSeccomp struct {
	DefaultAction string            `json:"defaultAction"`
	Architectures []string          `json:"architectures,omitempty"`
	Syscalls      []ociSyscallRule  `json:"syscalls"`
	Comment       map[string]string `json:"_comment,omitempty"`
}

type ociSyscallRule struct {
	Names  []string `json:"names"`
	Action string   `json:"action"`
}

// SeccompOptions tunes seccomp rendering.
type SeccompOptions struct {
	// Enforce requests an enforcing (SCMP_ACT_ERRNO default) least-privilege
	// profile instead of the safe complain-mode (SCMP_ACT_LOG) default. Honored
	// only for full-coverage runs, and refused when the trace is lossy or any
	// observed syscall is unnamed (which would be wrongly denied).
	Enforce bool
}

// RenderSeccompOCI emits an OCI seccomp profile, choosing the construction by
// coverage:
//   - Partial coverage (seccomp backend): default-ALLOW minus the dangerous
//     syscalls the run never used. NOT a least-privilege allowlist.
//   - Full coverage (eBPF backend): a least-privilege allowlist (default-deny).
//     Defaults to complain mode (SCMP_ACT_LOG) — safe to deploy, breaks nothing,
//     logs would-be denials — with enforcing mode gated behind opts.Enforce.
func RenderSeccompOCI(b Behavior, opts SeccompOptions) ([]byte, error) {
	if !b.FullCoverage {
		return renderGatingSeccomp(b), nil
	}
	return renderAllowlistSeccomp(b, opts)
}

// renderGatingSeccomp is the partial-coverage profile (default-allow + gating).
func renderGatingSeccomp(b Behavior) []byte {
	denied := b.DeniedSyscalls()
	prof := ociSeccomp{
		DefaultAction: "SCMP_ACT_ALLOW",
		Syscalls:      []ociSyscallRule{},
		Comment: map[string]string{
			"generated_by": "jailgraph",
			"run":          b.RunID,
			"strength":     "baseline-allow minus dangerous-syscall gating; NOT a least-privilege allowlist (partial syscall coverage). Trace with the eBPF collector for a tight allowlist.",
		},
	}
	if len(denied) > 0 {
		prof.Syscalls = append(prof.Syscalls, ociSyscallRule{Names: denied, Action: "SCMP_ACT_ERRNO"})
	}
	data, _ := json.MarshalIndent(prof, "", "  ")
	return data
}

// renderAllowlistSeccomp is the full-coverage least-privilege profile. Allow =
// the observed syscalls UNION the safe runtime floor. Default action is LOG
// (complain) unless enforcing is explicitly requested and safe.
func renderAllowlistSeccomp(b Behavior, opts SeccompOptions) ([]byte, error) {
	var unnamed []string
	allow := map[string]struct{}{}
	for sc := range b.Syscalls {
		if isUnnamed(sc) {
			unnamed = append(unnamed, sc) // recorded by number only — can't allowlist by name
			continue
		}
		allow[sc] = struct{}{}
	}
	// The safe floor papers over v1.0 coverage holes (startup race, missed
	// children/error paths). It contains only universal runtime syscalls and
	// excludes every dangerous/gateable one, so it never re-permits what gating
	// would deny.
	for _, sc := range baselineFloor {
		allow[sc] = struct{}{}
	}

	defaultAction := "SCMP_ACT_LOG"
	mode := "complain (SCMP_ACT_LOG): enforces nothing, logs would-be denials. Validate coverage, then regenerate with --enforce."
	if opts.Enforce {
		if b.Lossy {
			return nil, fmt.Errorf("refusing to enforce: run %s was lossy (incomplete trace)", b.RunID)
		}
		if len(unnamed) > 0 {
			sort.Strings(unnamed)
			return nil, fmt.Errorf("refusing to enforce: %d observed syscalls are recorded by number only and would be wrongly denied (%s); complete the nr→name table or use complain mode", len(unnamed), strings.Join(unnamed, ","))
		}
		defaultAction = "SCMP_ACT_ERRNO"
		mode = "ENFORCING (SCMP_ACT_ERRNO). Built from observed runs; validate coverage (children, error/signal paths) before production. Prefer a union of representative runs."
	}

	prof := ociSeccomp{
		DefaultAction: defaultAction,
		Syscalls:      []ociSyscallRule{{Names: sortedKeys(allow), Action: "SCMP_ACT_ALLOW"}},
		Comment: map[string]string{
			"generated_by": "jailgraph",
			"run":          b.RunID,
			"strength":     "least-privilege allowlist from full (eBPF) syscall coverage + a safe runtime floor",
			"mode":         mode,
		},
	}
	return json.MarshalIndent(prof, "", "  ")
}

func isUnnamed(name string) bool { return strings.HasPrefix(name, "sys_") }

// baselineFloor is the set of universal runtime syscalls a default-deny profile
// must permit so it does not break on startup/coverage holes. It deliberately
// contains NO dangerous/gateable syscall (no execve, clone, setns, unshare,
// capset, ptrace, mount, bpf, ...), so it never undoes the point of an
// allowlist. It shrinks toward empty as coverage improves.
var baselineFloor = []string{
	"read", "write", "close", "lseek", "fstat", "newfstatat", "statx",
	"mmap", "munmap", "mremap", "mprotect", "madvise", "brk",
	"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
	"exit", "exit_group", "futex", "nanosleep", "clock_gettime", "clock_nanosleep",
	"getpid", "gettid", "getuid", "geteuid", "getgid", "getegid",
	"getrandom", "set_robust_list", "set_tid_address", "rseq",
	"sched_yield", "sched_getaffinity", "restart_syscall",
	"fcntl", "ioctl", "getdents64", "readlinkat", "faccessat", "faccessat2",
	"ppoll", "poll", "epoll_wait", "epoll_pwait", "epoll_create1", "epoll_ctl",
	"dup", "dup3", "pipe2", "uname", "sysinfo", "prlimit64", "arch_prctl",
}

// RenderFirejail emits a firejail .profile. Its filesystem/exec whitelist is
// evidence-based; the seccomp.drop line mirrors the OCI deny list; caps and net
// are conservative defaults, labeled as such.
func RenderFirejail(b Behavior) string {
	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format, a...); sb.WriteByte('\n') }

	w("# firejail profile generated by jailgraph for run %s (target: %s)", b.RunID, b.Target)
	if b.Lossy {
		w("# WARNING: trace was lossy — this profile is incomplete and may break the program.")
	}
	w("")

	w("# --- evidence-based filesystem whitelist (observed opens) ---")
	dirs := observedDirs(b.Files)
	if len(dirs) == 0 {
		w("# (no file opens observed)")
	}
	for _, d := range dirs {
		w("whitelist %s", d)
	}
	w("")

	w("# --- dangerous syscalls the program never used (denied) ---")
	denied := b.DeniedSyscalls()
	if len(denied) > 0 {
		w("seccomp.drop %s", strings.Join(denied, ","))
	} else {
		w("# (program used all watched syscalls; none denied)")
	}
	w("")

	w("# --- capabilities ---")
	switch {
	case len(b.Caps) > 0:
		// Evidence-based: keep exactly the caps the program's actions required.
		w("# evidence-based (observed via cap_capable): keep only what was used.")
		w("caps.keep %s", strings.Join(firejailCaps(b.Caps), ","))
	case b.FullCoverage:
		// Full coverage saw no capability check → the program needs none.
		w("# evidence-based: full coverage observed no capability use.")
		w("caps.drop all")
	default:
		// Partial coverage can't observe capability use (seccomp can't see
		// cap_capable) — drop all as a conservative default.
		w("# conservative default: partial coverage cannot observe capability use.")
		w("caps.drop all")
	}
	w("")

	if len(b.Namespaces) > 0 {
		w("")
		w("# --- namespaces the program created (observed; informational) ---")
		w("# %s — if 'net' appears the program manages its own networking;", strings.Join(b.Namespaces, ", "))
		w("# review the net/no-net defaults below accordingly.")
	}
	w("")

	// A resolver contact means the program resolves names, so it uses the network
	// even when no endpoint or domain was recorded.
	networkObserved := len(b.Endpoints) > 0 || len(b.Domains) > 0 || len(b.Resolvers) > 0
	if networkObserved {
		w("# --- network destinations observed (informational) ---")
		if len(b.Endpoints) > 0 {
			w("# endpoints: %s", strings.Join(b.Endpoints, ", "))
		}
		if len(b.Domains) > 0 {
			w("# domains:   %s", strings.Join(b.Domains, ", "))
		}
		if len(b.Resolvers) > 0 {
			w("# resolvers: %s", strings.Join(b.Resolvers, ", "))
		}
		w("")
	}

	w("# --- conservative DEFAULTS (not from observation) ---")
	if networkObserved {
		// The generic "not yet observed" claim would be false here — the run DID
		// contact the network (see the observed destinations above), so `net
		// none` as-is will break the program. Keep the conservative default but
		// say so honestly and point at the evidence.
		w("# network egress WAS observed for this run (see above) — net none below will break this program.")
		w("# review the observed endpoints/domains and remove net none if the program needs network access.")
	} else {
		w("# network syscalls are not yet observed; assume none. Remove if the program needs net.")
	}
	w("net none")
	w("nonewprivs")
	w("noroot")
	return sb.String()
}

// firejailCaps converts CAP_* names to firejail's caps.keep form (lowercase, no
// CAP_ prefix), e.g. CAP_SYS_ADMIN -> sys_admin.
func firejailCaps(caps []string) []string {
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		out = append(out, strings.ToLower(strings.TrimPrefix(c, "CAP_")))
	}
	return out
}

// observedDirs reduces opened file paths to their parent directories, sorted and
// de-duplicated, for a compact firejail whitelist.
func observedDirs(files []string) []string {
	seen := map[string]struct{}{}
	for _, f := range files {
		if f == "" {
			continue
		}
		d := filepath.Dir(f)
		seen[d] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
