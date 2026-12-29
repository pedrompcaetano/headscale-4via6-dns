package main

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestSeccompProfile(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("4via6-dns-seccomp.json")
	if err != nil {
		t.Fatalf("reading seccomp profile: %v", err)
	}

	var profile struct {
		DefaultAction   string `json:"defaultAction"`
		DefaultErrnoRet int    `json:"defaultErrnoRet"`
		ArchMap         []struct {
			Architecture     string   `json:"architecture"`
			SubArchitectures []string `json:"subArchitectures"`
		} `json:"archMap"`
		Syscalls []struct {
			Names  []string `json:"names"`
			Action string   `json:"action"`
		} `json:"syscalls"`
	}

	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatalf("decoding seccomp profile: %v", err)
	}

	if profile.DefaultAction != "SCMP_ACT_ERRNO" {
		t.Fatalf("defaultAction = %q, want SCMP_ACT_ERRNO", profile.DefaultAction)
	}

	if profile.DefaultErrnoRet != 38 {
		t.Fatalf("defaultErrnoRet = %d, want 38 (ENOSYS)", profile.DefaultErrnoRet)
	}

	archs := make([]string, 0, len(profile.ArchMap))
	for _, entry := range profile.ArchMap {
		archs = append(archs, entry.Architecture)
	}

	for _, want := range []string{"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"} {
		if !slices.Contains(archs, want) {
			t.Fatalf("archMap missing %s", want)
		}
	}

	allowed := make(map[string]struct{})
	for _, rule := range profile.Syscalls {
		if rule.Action != "SCMP_ACT_ALLOW" {
			t.Fatalf("unexpected syscall action %q", rule.Action)
		}

		for _, name := range rule.Names {
			allowed[name] = struct{}{}
		}
	}

	for _, want := range []string{
		"accept4", "bind", "clone", "connect", "execve", "futex", "getrandom",
		"listen", "mmap", "newfstatat", "openat", "read", "recvfrom", "rt_sigaction",
		"sched_getaffinity", "sendto", "setsockopt", "socket", "tgkill", "write",
	} {
		if _, ok := allowed[want]; !ok {
			t.Errorf("profile missing required syscall %q", want)
		}
	}

	for _, denied := range []string{
		"bpf", "chmod", "chown", "fchmod", "fchown", "ftruncate",
		"io_uring_setup", "keyctl", "link", "mkdir", "mount", "perf_event_open",
		"ptrace", "rename", "rmdir", "setns", "symlink", "truncate", "umount2",
		"unlink", "unshare",
	} {
		if _, ok := allowed[denied]; ok {
			t.Errorf("profile must not allow %q", denied)
		}
	}
}
