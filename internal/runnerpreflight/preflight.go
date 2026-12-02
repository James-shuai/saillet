// Package runnerpreflight observes host prerequisites without starting a
// workload, changing configuration, or granting execution authority.
package runnerpreflight

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// DefaultMinDiskBytes is the initial per-build temporary-space requirement.
// It is separate from the Runner source workspace's 256 MiB logical quota.
const DefaultMinDiskBytes uint64 = 40 << 30

type Options struct {
	WorkDir      string
	Architecture string
	MinDiskBytes uint64
}

type Check struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // pass, fail, unknown, or unsupported
	Message string `json:"message"`
}

type Report struct {
	HostOS             string  `json:"host_os"`
	HostArchitecture   string  `json:"host_architecture"`
	RequiredDiskBytes  uint64  `json:"required_disk_bytes"`
	AvailableDiskBytes *uint64 `json:"available_disk_bytes"`
	Checks             []Check `json:"checks"`
	ExecutionPermitted bool    `json:"execution_permitted"`
	IsolationVerified  bool    `json:"isolation_verified"`
}

type system struct {
	goos, arch string
	euid       int
	read       func(string) ([]byte, error)
	stat       func(string) (os.FileInfo, error)
	free       func(string) (uint64, error)
}

// Probe performs bounded, read-only local observations. Passing a configuration
// check is not proof that the kernel permits creating a namespace, delegates a
// cgroup, or enforces isolation for a future workload. It never enables builds.
func Probe(ctx context.Context, opts Options) Report {
	return inspect(ctx, opts, system{goos: runtime.GOOS, arch: runtime.GOARCH, euid: os.Geteuid(), read: readSmall, stat: os.Lstat, free: freeDisk})
}
func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	if len(b) > 4096 {
		return nil, errors.New("observation too large")
	}
	return b, nil
}
func freeDisk(path string) (uint64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, err
	}
	if int64(fs.Bsize) <= 0 || int64(fs.Bavail) < 0 {
		return 0, errors.New("invalid filesystem capacity")
	}
	blocks, bytes := uint64(fs.Bavail), uint64(fs.Bsize)
	if blocks > math.MaxUint64/bytes {
		return math.MaxUint64, nil
	}
	return blocks * bytes, nil
}
func inspect(ctx context.Context, opts Options, env system) Report {
	required := opts.MinDiskBytes
	if required == 0 {
		required = DefaultMinDiskBytes
	}
	result := Report{HostOS: env.goos, HostArchitecture: env.arch, RequiredDiskBytes: required, Checks: make([]Check, 0, 12)}
	read := func(path string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return env.read(path)
	}
	stat := func(path string) (os.FileInfo, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return env.stat(path)
	}
	free := func(path string) (uint64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return env.free(path)
	}
	add := func(id, status, message string) {
		result.Checks = append(result.Checks, Check{ID: id, Status: status, Message: message})
	}
	if env.goos == "linux" {
		add("platform", "pass", "当前为 Linux；实际构建执行仍未开放。")
	} else {
		add("platform", "unsupported", "当前系统不支持此阶段的 Linux 构建执行环境。")
	}
	target := opts.Architecture
	if target == "" {
		target = env.arch
	}
	if (target != "amd64" && target != "arm64") || env.arch != target {
		add("architecture", "fail", "主机架构不支持或与声明架构不一致。")
	} else {
		add("architecture", "pass", "主机架构与声明一致；不代表已验证交叉构建。")
	}
	if env.euid < 0 {
		add("non_root", "unknown", "无法确定当前有效用户。")
	} else if env.euid == 0 {
		add("non_root", "fail", "当前进程以 root 运行，不符合 rootless 前置条件。")
	} else {
		add("non_root", "pass", "当前进程不是 root；隔离能力仍需单独验证。")
	}
	if ctx.Err() != nil {
		add("disk_space", "unknown", "检查已取消，无法确定磁盘空间。")
	} else if opts.WorkDir == "" {
		add("disk_space", "unknown", "未指定已有工作目录，无法确定磁盘空间。")
	} else if info, err := stat(opts.WorkDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			add("disk_space", "fail", "指定的工作目录不存在。")
		} else {
			add("disk_space", "unknown", "无法检查指定的工作目录。")
		}
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		add("disk_space", "fail", "指定路径不是可用的真实目录。")
	} else if available, err := free(opts.WorkDir); err != nil {
		add("disk_space", "unknown", "无法读取工作目录所在文件系统的可用空间。")
	} else {
		result.AvailableDiskBytes = &available
		if available < required {
			add("disk_space", "fail", "文件系统可用空间低于配置要求；项目工作目录配额另计。")
		} else {
			add("disk_space", "pass", "文件系统可用空间达到配置要求；不代表已验证配额或空间隔离。")
		}
	}
	if env.goos != "linux" {
		for _, id := range []string{"user_namespace", "cgroup_v2", "cgroup_delegation", "seccomp", "apparmor", "snapshotter", "buildkit", "workload_isolation"} {
			add(id, "unsupported", "仅能在 Linux 环境进行此项观察；实际隔离尚未验证。")
		}
		return result
	}
	if ctx.Err() != nil {
		for _, id := range []string{"user_namespace", "cgroup_v2", "cgroup_delegation", "seccomp", "apparmor", "snapshotter", "buildkit", "workload_isolation"} {
			add(id, "unknown", "检查已取消；实际隔离尚未验证。")
		}
		return result
	}
	max, err := read("/proc/sys/user/max_user_namespaces")
	if err != nil {
		add("user_namespace", "unknown", "无法读取 user namespace 内核配置；实际创建尚未验证。")
	} else if n, err := strconv.ParseUint(strings.TrimSpace(string(max)), 10, 64); err != nil {
		add("user_namespace", "unknown", "user namespace 内核配置无法识别；实际创建尚未验证。")
	} else if n == 0 {
		add("user_namespace", "fail", "内核未允许创建 user namespace。")
	} else if setting, err := read("/proc/sys/kernel/unprivileged_userns_clone"); err == nil && strings.TrimSpace(string(setting)) == "0" {
		add("user_namespace", "fail", "内核配置禁止非特权 user namespace。")
	} else {
		add("user_namespace", "unknown", "内核数量配置非零；非特权 namespace 的实际创建尚未验证。")
	}
	controllers, err := read("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		add("cgroup_v2", "unknown", "未能观察到 cgroup v2 控制器文件。")
	} else {
		fields := strings.Fields(string(controllers))
		foundCPU, foundMemory := false, false
		for _, field := range fields {
			if field == "cpu" {
				foundCPU = true
			}
			if field == "memory" {
				foundMemory = true
			}
		}
		if foundCPU && foundMemory {
			add("cgroup_v2", "pass", "已观察到 cgroup v2 的 CPU 和内存控制器；委派尚未验证。")
		} else {
			add("cgroup_v2", "unknown", "cgroup v2 控制器信息不完整；不能确认资源限制能力。")
		}
	}
	add("cgroup_delegation", "unknown", "当前用户对作业 cgroup 的委派及资源限制尚未验证。")
	status, err := read("/proc/self/status")
	if err != nil {
		add("seccomp", "unknown", "无法读取当前进程的 seccomp 状态；构建隔离尚未验证。")
	} else if mode, ok := seccompMode(string(status)); !ok {
		add("seccomp", "unknown", "当前进程 seccomp 状态无法识别；构建隔离尚未验证。")
	} else if mode == 0 {
		add("seccomp", "unknown", "当前进程未报告 seccomp 过滤；构建隔离尚未验证。")
	} else {
		add("seccomp", "unknown", "当前进程报告了 seccomp 模式；构建作业的过滤仍未验证。")
	}
	apparmor, err := read("/sys/module/apparmor/parameters/enabled")
	if err != nil {
		add("apparmor", "unknown", "无法确认 AppArmor 状态；构建作业的隔离尚未验证。")
	} else if strings.EqualFold(strings.TrimSpace(string(apparmor)), "y") {
		add("apparmor", "unknown", "已观察到 AppArmor 启用；构建作业策略仍未验证。")
	} else {
		add("apparmor", "unknown", "没有观察到已启用的 AppArmor；其他隔离方式尚未验证。")
	}
	fuse, err := stat("/dev/fuse")
	if err == nil && fuse.Mode()&os.ModeDevice != 0 && fuse.Mode()&os.ModeCharDevice != 0 {
		add("snapshotter", "unknown", "已观察到 FUSE 字符设备；访问权限及 rootless snapshotter 未验证。")
	} else {
		add("snapshotter", "unknown", "无法确认可用的 rootless snapshotter；FUSE 不是唯一实现。")
	}
	add("buildkit", "unknown", "BuildKit 版本、摘要与受限启动尚未配置或验证。")
	add("workload_isolation", "unknown", "作业的命名空间、网络、资源与文件系统隔离尚未验证。")
	return result
}
func seccompMode(status string) (int, bool) {
	found := false
	value := 0
	for _, line := range strings.Split(status, "\n") {
		key, raw, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "Seccomp" {
			continue
		}
		if found {
			return 0, false
		}
		found = true
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 0 || n > 2 {
			return 0, false
		}
		value = n
	}
	return value, found
}
