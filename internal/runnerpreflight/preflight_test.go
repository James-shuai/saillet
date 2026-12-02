package runnerpreflight

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type fileInfo struct{ mode os.FileMode }

func (i fileInfo) Name() string       { return "fixture" }
func (i fileInfo) Size() int64        { return 0 }
func (i fileInfo) Mode() os.FileMode  { return i.mode }
func (i fileInfo) ModTime() time.Time { return time.Time{} }
func (i fileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fileInfo) Sys() any           { return nil }
func fixture() system {
	data := map[string]string{
		"/proc/sys/user/max_user_namespaces":         "1024\n",
		"/proc/sys/kernel/unprivileged_userns_clone": "1\n",
		"/sys/fs/cgroup/cgroup.controllers":          "cpu io memory pids\n",
		"/proc/self/status":                          "Name:\trunner\nSeccomp:\t2\n",
		"/sys/module/apparmor/parameters/enabled":    "Y\n",
	}
	return system{goos: "linux", arch: "arm64", euid: 1000,
		read: func(path string) ([]byte, error) {
			if v, ok := data[path]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		},
		stat: func(path string) (os.FileInfo, error) {
			if path == "/dev/fuse" {
				return fileInfo{os.ModeDevice | os.ModeCharDevice | 0600}, nil
			}
			return fileInfo{os.ModeDir | 0700}, nil
		},
		free: func(string) (uint64, error) { return DefaultMinDiskBytes, nil },
	}
}
func find(t *testing.T, r Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("missing check %q", id)
	return Check{}
}
func TestLinuxObservationsNeverGrantExecution(t *testing.T) {
	report := inspect(context.Background(), Options{WorkDir: "/fixture/work", Architecture: "arm64"}, fixture())
	if report.ExecutionPermitted || report.IsolationVerified {
		t.Fatal("observations granted authority")
	}
	if report.AvailableDiskBytes == nil || *report.AvailableDiskBytes != DefaultMinDiskBytes || report.RequiredDiskBytes != DefaultMinDiskBytes {
		t.Fatal("incorrect disk figures")
	}
	for _, id := range []string{"platform", "architecture", "non_root", "disk_space", "cgroup_v2"} {
		if c := find(t, report, id); c.Status != "pass" {
			t.Fatalf("%s: %s", id, c.Status)
		}
	}
	for _, id := range []string{"user_namespace", "cgroup_delegation", "seccomp", "apparmor", "snapshotter", "buildkit", "workload_isolation"} {
		if c := find(t, report, id); c.Status != "unknown" {
			t.Fatalf("%s falsely asserted isolation: %s", id, c.Status)
		}
	}
}
func TestMacOSDoesNotProbeLinuxOrClaimBuildSupport(t *testing.T) {
	env := fixture()
	env.goos = "darwin"
	env.read = func(string) ([]byte, error) { t.Fatal("tried to read Linux runtime"); return nil, nil }
	env.stat = func(path string) (os.FileInfo, error) {
		if path == "/dev/fuse" {
			t.Fatal("tried to inspect Linux device")
		}
		return fileInfo{os.ModeDir | 0700}, nil
	}
	report := inspect(context.Background(), Options{WorkDir: "/work"}, env)
	if find(t, report, "platform").Status != "unsupported" || report.ExecutionPermitted || report.IsolationVerified {
		t.Fatal("macOS claimed build support")
	}
	for _, id := range []string{"user_namespace", "cgroup_v2", "seccomp", "apparmor", "snapshotter", "buildkit", "workload_isolation"} {
		if find(t, report, id).Status != "unsupported" {
			t.Fatalf("%s must be unsupported", id)
		}
	}
}
func TestDeniedPrerequisitesAndUnobservableRemainDistinct(t *testing.T) {
	env := fixture()
	env.euid = 0
	base := env.read
	env.read = func(path string) ([]byte, error) {
		switch path {
		case "/proc/sys/user/max_user_namespaces":
			return []byte("0"), nil
		case "/sys/fs/cgroup/cgroup.controllers":
			return nil, os.ErrPermission
		default:
			return base(path)
		}
	}
	report := inspect(context.Background(), Options{WorkDir: "/work", Architecture: "amd64", MinDiskBytes: DefaultMinDiskBytes + 1}, env)
	for _, id := range []string{"non_root", "user_namespace", "architecture", "disk_space"} {
		if find(t, report, id).Status != "fail" {
			t.Fatalf("%s should fail", id)
		}
	}
	if find(t, report, "cgroup_v2").Status != "unknown" {
		t.Fatal("unreadable cgroup treated as configured")
	}
	env = fixture()
	base = env.read
	env.read = func(path string) ([]byte, error) {
		if path == "/proc/sys/kernel/unprivileged_userns_clone" {
			return []byte("0"), nil
		}
		return base(path)
	}
	if find(t, inspect(context.Background(), Options{}, env), "user_namespace").Status != "fail" {
		t.Fatal("nonprivileged namespace prohibition ignored")
	}
}
func TestDiskFailureAndPrivacy(t *testing.T) {
	env := fixture()
	env.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	report := inspect(context.Background(), Options{WorkDir: "/sensitive/project/private-value"}, env)
	if report.AvailableDiskBytes != nil || find(t, report, "disk_space").Status != "fail" {
		t.Fatal("missing directory reported as usable")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "private-value") {
		t.Fatal("private local path leaked")
	}
	env = fixture()
	env.stat = func(string) (os.FileInfo, error) { return fileInfo{os.ModeSymlink | os.ModeDir}, nil }
	if find(t, inspect(context.Background(), Options{WorkDir: "/work"}, env), "disk_space").Status != "fail" {
		t.Fatal("symlink workspace accepted")
	}
	env = fixture()
	env.free = func(string) (uint64, error) { return 0, os.ErrPermission }
	if find(t, inspect(context.Background(), Options{WorkDir: "/work"}, env), "disk_space").Status != "unknown" {
		t.Fatal("unreadable disk claimed pass or fail")
	}
}
func TestCanceledProbeDoesNotTouchSystem(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env := fixture()
	env.read = func(string) ([]byte, error) { t.Fatal("canceled probe read file"); return nil, errors.New("unused") }
	env.stat = func(string) (os.FileInfo, error) { t.Fatal("canceled probe stat"); return nil, errors.New("unused") }
	env.free = func(string) (uint64, error) { t.Fatal("canceled probe statfs"); return 0, errors.New("unused") }
	report := inspect(ctx, Options{WorkDir: "/work"}, env)
	if find(t, report, "disk_space").Status != "unknown" || find(t, report, "user_namespace").Status != "unknown" {
		t.Fatal("canceled checks misrepresented")
	}
}
func TestSeccompStatusParsingIsConservative(t *testing.T) {
	for _, s := range []string{"", "Seccomp: 8\n", "Seccomp: abc\n", "Seccomp: 0\nSeccomp: 2\n"} {
		if _, ok := seccompMode(s); ok {
			t.Fatal("ambiguous mode accepted")
		}
	}
	for _, s := range []string{"Seccomp: 0\n", "Name: runner\nSeccomp:\t2\n"} {
		if _, ok := seccompMode(s); !ok {
			t.Fatal("valid mode rejected")
		}
	}
}
func TestReadSmallRejectsOversizedObservation(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/probe"
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 4097)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSmall(path); err == nil {
		t.Fatal("oversized read accepted")
	}
}

func TestProbeReadsNativeFilesystemWithoutExecutionAuthority(t *testing.T) {
	report := Probe(context.Background(), Options{WorkDir: t.TempDir(), MinDiskBytes: 1})
	if report.AvailableDiskBytes == nil || find(t, report, "disk_space").Status != "pass" {
		t.Fatal("existing native filesystem not measured")
	}
	if report.ExecutionPermitted || report.IsolationVerified {
		t.Fatal("filesystem observation granted execution authority")
	}
}
