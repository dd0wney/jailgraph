//go:build linux

package ebpf

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// TestKernelBTFParses guards the first step of every collector start: the
// fentry attach resolves its targets from the running kernel's BTF. If the
// library cannot parse that BTF, no program loads and the collector fails
// before tracing anything. Newer kernels extend the BTF header (a layout
// section after str_len); a library that predates it rejects every kernel
// that emits it. /sys/kernel/btf/vmlinux is world-readable, so this runs
// unprivileged and catches the break without a BPF-capable host.
func TestKernelBTFParses(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); errors.Is(err, os.ErrNotExist) {
		t.Skip("kernel exposes no BTF")
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatalf("parse kernel BTF: %v", err)
	}
	// cap_capable is a real fentry target of this collector; finding it proves
	// the spec is usable, not merely that the header parsed.
	var fn *btf.Func
	if err := spec.TypeByName("cap_capable", &fn); err != nil {
		t.Fatalf("find fentry target cap_capable in kernel BTF: %v", err)
	}
}
