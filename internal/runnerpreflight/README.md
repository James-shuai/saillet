# Runner 执行环境只读观察

本包提供 `Probe(context.Context, Options) Report`。它只读取进程身份、操作系统/架构、现有工作目录的文件系统可用空间，以及 Linux 的内核和安全机制观察数据。不创建工作目录、命名空间、cgroup或文件，不运行外部进程，不下载或安装软件，也不访问网络。

默认磁盘门槛为 40 GiB，对应需求文档中的每次构建临时空间目标；它仅测量所选已存在目录所在文件系统的可用空间，无法证明未来每个作业的磁盘配额得到保证。该门槛独立于当前源码准备工作目录的 256 MiB 逻辑上限。目录不存在、是符号链接或不是目录时拒绝报告空间合格；无权限/不能读取时标记 unknown。报告不含传入路径或环境变量。

macOS 及其他非 Linux 系统的 Linux 构建相关观察显示 unsupported。Linux 上观察 user namespace 数量、cgroup v2 根可见控制器、当前进程 seccomp、AppArmor 内核开关和 FUSE 设备；可读不代表被委派、可使用或已配置。User namespace 有明确禁用配置时标记 fail，其他情况下实际创建仍是 unknown。cgroup 的 pass 只表示观察到了根控制器文件及 cpu/memory，不表示当前用户已获委派。seccomp/AppArmor/snapshotter 及作业隔离永远 unknown，BuildKit 尚无锁定版本或真实隔离执行证据，同样 unknown。

架构、非 root 和磁盘可给出条件性 pass/fail。即使所有可观察条件均为 pass，`execution_permitted` 与 `isolation_verified` 仍固定 false；不能把这个报告作为启动、成功或安全执行构建的授权。若要做出执行决定，还需要受控执行器、启动与停止事实、Linux 隔离、BuildKit 版本与内容校验，以及真实环境故障和资源限制验收。
