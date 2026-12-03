import { locale } from "./i18n";

// 统一的后端枚举中英文双语映射表（仅用于前端展示，API 传输值保持原样）
type BiLabel = [zh: string, en: string];

const STATUS_MAP: Record<string, BiLabel> = {
  // 节点 / 集群 / 通用运行状态
  active: ["在线", "Active"],
  online: ["在线", "Online"],
  ready: ["就绪", "Ready"],
  healthy: ["健康", "Healthy"],
  ok: ["正常", "OK"],
  succeeded: ["已成功", "Succeeded"],
  passed: ["已通过", "Passed"],
  verified: ["已校验", "Verified"],
  completed: ["已完成", "Completed"],
  merged: ["已合并", "Merged"],
  approved: ["已批准", "Approved"],
  resolved: ["已恢复", "Resolved"],
  enabled: ["已启用", "Enabled"],
  connected: ["已连接", "Connected"],

  // 计划 / 进行中 / 待处理状态
  planned: ["待初始化", "Planned"],
  imported: ["已导入", "Imported"],
  pending: ["待处理", "Pending"],
  preparing: ["准备中", "Preparing"],
  applying: ["下发中", "Applying"],
  rollback_pending: ["回滚排队中", "Rollback Pending"],
  reconciling: ["状态核对中", "Reconciling"],
  rolled_back: ["已回滚", "Rolled Back"],
  queued: ["排队中", "Queued"],
  running: ["运行中", "Running"],
  enrolling: ["注册中", "Enrolling"],
  provisioning: ["供给中", "Provisioning"],
  preflight: ["预检中", "Preflight"],
  downloading: ["下载中", "Downloading"],
  verifying: ["校验中", "Verifying"],
  installing: ["安装中", "Installing"],
  joining: ["加入集群中", "Joining"],
  validating: ["验收中", "Validating"],
  deploying: ["发布中", "Deploying"],
  waiting_approval: ["待审批", "Waiting Approval"],
  open: ["进行中", "Open"],
  firing: ["告警中", "Firing"],
  suspect: ["心跳异常", "Suspect"],
  unknown: ["状态未知", "Unknown"],
  unknown_frozen: ["状态不明（已冻结）", "Frozen (Unknown)"],
  draining: ["排空中", "Draining"],
  paused: ["已暂停", "Paused"],
  skipped: ["已跳过", "Skipped"],

  // 失败 / 离线 / 拦截状态
  offline: ["离线", "Offline"],
  revoked: ["已吊销", "Revoked"],
  failed: ["失败", "Failed"],
  error: ["异常", "Error"],
  blocked: ["已拦截", "Blocked"],
  rejected: ["已拒绝", "Rejected"],
  changes_requested: ["需修改", "Changes Requested"],
  canceled: ["已取消", "Canceled"],
  cancelled: ["已取消", "Canceled"],
  closed: ["已关闭", "Closed"],
  disabled: ["已禁用", "Disabled"],
  expired: ["已过期", "Expired"],
  unhealthy: ["不健康", "Unhealthy"],
  degraded: ["降级", "Degraded"],
  uncertain: ["结果待确认", "Uncertain"],
  draft: ["草稿", "Draft"],
  inactive: ["未激活", "Inactive"],
  invalidated: ["已失效", "Invalidated"],

  // 兼容性状态
  development_only: ["仅开发验证", "Dev Only"],
  development_only_verified: ["本地已验证", "Locally Verified"],
  lockfile_pinned: ["锁文件已固定", "Lockfile Pinned"],
  pending_integration: ["待联调验证", "Pending Integration"],
};

const ROLE_MAP: Record<string, BiLabel> = {
  control_plane: ["控制面节点", "Control Plane"],
  worker: ["工作节点", "Worker Node"],
  docker_host: ["Docker 宿主机", "Docker Host"],
  system_admin: ["系统管理员", "System Admin"],
  admin: ["管理员", "Admin"],
  project_owner: ["项目负责人", "Project Owner"],
  owner: ["项目负责人", "Owner"],
  maintainer: ["维护者", "Maintainer"],
  developer: ["开发者", "Developer"],
  reporter: ["只读成员", "Reporter"],
  viewer: ["只读成员", "Viewer"],
  member: ["成员", "Member"],
  auditor: ["审计员", "Auditor"],
  operator: ["运维人员", "Operator"],
  user: ["普通用户", "User"],
};

const TOPOLOGY_MAP: Record<string, BiLabel> = {
  single: ["单节点", "Single Node"],
  ha: ["高可用 (HA)", "High Availability (HA)"],
  multi: ["多节点", "Multi-Node"],
};

const DISTRO_MAP: Record<string, BiLabel> = {
  k3s: ["K3s 轻量集群", "K3s"],
  kubeadm: ["标准 K8s (kubeadm)", "Kubernetes (kubeadm)"],
  upstream: ["标准上游 Kubernetes", "Upstream Kubernetes"],
  other: ["Docker 引擎", "Docker Engine"],
  docker: ["Docker 引擎", "Docker Engine"],
  kubernetes: ["Kubernetes", "Kubernetes"],
};

const PROVISION_MODE_MAP: Record<string, BiLabel> = {
  managed: ["平台托管", "Managed"],
  imported: ["外部导入", "Imported"],
  self_hosted: ["自托管", "Self-Hosted"],
};

const RUNTIME_MAP: Record<string, BiLabel> = {
  docker: ["Docker 容器", "Docker"],
  kubernetes: ["Kubernetes 集群", "Kubernetes"],
  k8s: ["Kubernetes 集群", "Kubernetes"],
};

const STRATEGY_MAP: Record<string, BiLabel> = {
  rolling: ["滚动更新", "Rolling Update"],
  recreate: ["重建发布", "Recreate"],
  blue_green: ["蓝绿发布", "Blue/Green"],
  canary: ["灰度发布", "Canary"],
};

const VISIBILITY_MAP: Record<string, BiLabel> = {
  private: ["私有", "Private"],
  internal: ["内部可见", "Internal"],
  public: ["公开", "Public"],
};

const TRUST_MAP: Record<string, BiLabel> = {
  trusted: ["受信任", "Trusted"],
  untrusted: ["非信任（隔离）", "Untrusted (Isolated)"],
  restricted: ["受限", "Restricted"],
};

const SEVERITY_MAP: Record<string, BiLabel> = {
  critical: ["严重", "Critical"],
  high: ["高危", "High"],
  warning: ["警告", "Warning"],
  medium: ["中危", "Medium"],
  low: ["低危", "Low"],
  info: ["提示", "Info"],
};

const METRIC_MAP: Record<string, BiLabel> = {
  cpu_percent: ["CPU 使用率 (%)", "CPU Usage (%)"],
  memory_percent: ["内存使用率 (%)", "Memory Usage (%)"],
  disk_percent: ["磁盘使用率 (%)", "Disk Usage (%)"],
  node_offline: ["节点离线", "Node Offline"],
};

const STEP_TYPE_MAP: Record<string, BiLabel> = {
  checkout: ["拉取代码", "Checkout"],
  build: ["镜像构建", "Build Image"],
  push: ["推送镜像", "Push Image"],
  scan: ["安全扫描", "Security Scan"],
  approval: ["人工审批", "Manual Approval"],
  deploy: ["应用发布", "Deploy"],
  verify: ["健康验证", "Verify"],
  test: ["自动化测试", "Test"],
  script: ["自定义脚本", "Script"],
};

const BACKUP_KIND_MAP: Record<string, BiLabel> = {
  manual: ["手动备份", "Manual"],
  scheduled: ["定时备份", "Scheduled"],
};

const INSTALL_STAGE_MAP: Record<string, BiLabel> = {
  planned: ["待初始化", "Planned"],
  preflight: ["环境预检", "Preflight"],
  downloading: ["下载组件", "Downloading"],
  verifying: ["校验完整性", "Verifying"],
  installing: ["安装部署", "Installing"],
  joining: ["节点入群", "Joining"],
  validating: ["集群验收", "Validating"],
  succeeded: ["部署完成", "Succeeded"],
};

const BOOTSTRAP_METHOD_MAP: Record<string, BiLabel> = {
  k3s_native: ["方案 A：原生 K3s", "Plan A: Native K3s"],
  k3s_docker: ["方案 B：Docker K3s", "Plan B: Docker K3s"],
  kubeadm: ["方案 C：标准 Kubernetes (kubeadm)", "Plan C: Standard Kubernetes (kubeadm)"],
};

const BOOTSTRAP_ROLE_MAP: Record<string, BiLabel> = {
  control_plane: ["控制面节点 (Master / Control Plane)", "Master / Control Plane"],
  worker: ["工作节点 (Worker Node)", "Worker Node"],
};

const MIRROR_MAP: Record<string, BiLabel> = {
  cn: ["国内加速镜像", "China Mirrors"],
  official: ["官方上游源", "Official Upstream"],
};

const PIN_SOURCE_MAP: Record<string, BiLabel> = {
  manual: ["手动锁定", "Manual Pin"],
  release: ["发布自动锁定", "Release Auto-Pin"],
  system: ["系统保护", "System Protected"],
};

const CATEGORY_MAP: Record<string, BiLabel> = {
  toolchain: ["构建工具链", "Toolchain"],
  lockfile: ["依赖锁文件", "Lockfile"],
  external_component: ["外部运行组件", "External Component"],
};

const SCOPE_MAP: Record<string, BiLabel> = {
  "git:read": ["代码只读 (git:read)", "Git Read (git:read)"],
  "git:write": ["代码读写 (git:write)", "Git Write (git:write)"],
  "registry:read": ["镜像拉取", "Registry Pull"],
  "registry:write": ["镜像推送", "Registry Push"],
  "api:read": ["接口只读", "API Read"],
  "api:write": ["接口写入", "API Write"],
};

const AUDIT_ACTION_MAP: Record<string, BiLabel> = {
  "auth.login": ["用户登录", "User Login"],
  "auth.logout": ["退出登录", "User Logout"],
  "auth.oidc.login": ["SSO (OIDC) 登录", "OIDC SSO Login"],
  "auth.password": ["修改登录密码", "Change Password"],
  "user.create": ["创建用户账号", "Create User"],
  "user.update": ["更新用户信息", "Update User"],
  "user.active": ["启用用户账号", "Enable User"],
  "user.disabled": ["停用用户账号", "Disable User"],
  "user.permissions.update": ["更新用户权限与项目角色", "Update User Permissions"],
  "group.create": ["创建用户组", "Create Group"],
  "group.member.add": ["添加用户组成员", "Add Group Member"],
  "oidc.provider.create": ["配置 OIDC 认证源", "Create OIDC Provider"],
  "oidc.identity.bind": ["绑定外部身份", "Bind External Identity"],
  "ssh_key.create": ["添加 SSH 公钥", "Add SSH Key"],
  "ssh_key.revoke": ["吊销 SSH 公钥", "Revoke SSH Key"],
  "credential.pat.create": ["签发个人访问令牌", "Create Access Token"],
  "credential.pat.revoke": ["吊销个人访问令牌", "Revoke Access Token"],
  "credential.external.create": ["创建外部凭据", "Create External Credential"],
  "credential.external.rotate": ["轮换外部凭据", "Rotate External Credential"],
  "credential.external.revoke": ["吊销外部凭据", "Revoke External Credential"],
  "project.create": ["创建项目", "Create Project"],
  "project.update": ["更新项目配置", "Update Project"],
  "project.delete": ["删除项目", "Delete Project"],
  "member.add": ["添加项目成员", "Add Project Member"],
  "member.role.update": ["变更项目成员角色", "Update Member Role"],
  "member.remove": ["移除项目成员", "Remove Project Member"],
  "team.create": ["创建项目团队", "Create Team"],
  "team.member.add": ["添加团队成员", "Add Team Member"],
  "team.group.bind": ["绑定团队与用户组", "Bind Team to Group"],
  "policy.create": ["新增安全与准入策略", "Create Security Policy"],
  "policy.revoke": ["停用安全策略", "Revoke Security Policy"],
  "repository.create": ["创建代码仓库", "Create Repository"],
  "repository.create.succeeded": ["代码仓库初始化完成", "Repository Initialized"],
  "repository.delete": ["删除代码仓库", "Delete Repository"],
  "git.init": ["初始化 Git 裸仓库", "Init Git Repository"],
  "git.push": ["推送代码 (HTTP)", "Git Push (HTTP)"],
  "git.push.started": ["开始推送代码", "Git Push Started"],
  "git.push.denied": ["代码推送被分支保护拦截", "Git Push Denied"],
  "git.push.recovered_unknown": ["恢复异常推送状态", "Recover Unknown Push"],
  "git.ref_op.reconciled": ["核对 Git 分支引用", "Reconcile Git Ref"],
  "git.ssh.push": ["推送代码 (SSH)", "Git Push (SSH)"],
  "git.ssh.pull": ["拉取代码 (SSH)", "Git Pull (SSH)"],
  "repo.push": ["推送代码提交", "Push Commit"],
  "branch_rule.create": ["设置分支保护规则", "Create Branch Protection"],
  "mr.create": ["发起合并请求 (MR)", "Create Merge Request"],
  "mr.check": ["检查合并条件", "Check Merge Request"],
  "mr.check.report": ["上报合并检查结果", "Report MR Check"],
  "mr.review": ["提交代码评审意见", "Submit MR Review"],
  "mr.merge": ["合并代码到目标分支", "Merge Request Merged"],
  "mr.close": ["关闭合并请求", "Close Merge Request"],
  "webhook.create": ["创建 Webhook 订阅", "Create Webhook"],
  "webhook.revoke": ["停用 Webhook 订阅", "Revoke Webhook"],
  "webhook.event.replay": ["重放 Webhook 事件", "Replay Webhook Event"],
  "provider_endpoint.create": ["配置外部仓库地址", "Create Provider Endpoint"],
  "integration.create": ["接入外部平台", "Create Integration"],
  "integration.test": ["测试外部平台连通性", "Test Integration"],
  "integration.revoke": ["断开外部平台接入", "Revoke Integration"],
  "pipeline.create": ["创建流水线", "Create Pipeline"],
  "pipeline.delete": ["删除流水线", "Delete Pipeline"],
  "pipeline.version.publish": ["发布流水线版本", "Publish Pipeline Version"],
  "pipeline.v2.create": ["创建 DAG 流水线 (v2)", "Create DAG Pipeline (v2)"],
  "pipeline.v2.version.publish": ["发布 DAG 流水线版本 (v2)", "Publish DAG Pipeline Version (v2)"],
  "pipeline.v2.run.queue": ["触发 DAG 流水线运行 (v2)", "Queue DAG Pipeline Run (v2)"],
  "pipeline.v2.run.cancel": ["取消 DAG 流水线运行 (v2)", "Cancel DAG Pipeline Run (v2)"],
  "pipeline.v2.run.retry": ["重试 DAG 流水线运行 (v2)", "Retry DAG Pipeline Run (v2)"],
  "pipeline.run.queue": ["触发流水线运行", "Queue Pipeline Run"],
  "pipeline.run.queued": ["流水线已进入队列", "Pipeline Run Queued"],
  "pipeline.run.cancel": ["取消流水线运行", "Cancel Pipeline Run"],
  "pipeline.run.canceled": ["流水线已取消", "Pipeline Run Canceled"],
  "pipeline.run.retry": ["重试流水线运行", "Retry Pipeline Run"],
  "pipeline.scheduler.accepted": ["调度器接单执行", "Scheduler Accepted Run"],
  "approval.approve": ["审批通过放行", "Approval Approved"],
  "approval.reject": ["审批驳回", "Approval Rejected"],
  "runner_pool.create": ["创建 Runner 构建池", "Create Runner Pool"],
  "runner_pool.revoke": ["停用 Runner 构建池", "Revoke Runner Pool"],
  "runner.registration.create": ["签发 Runner 注册令牌", "Issue Runner Token"],
  "runner.enroll": ["Runner 注册接入", "Runner Enrolled"],
  "runner.recovery.create": ["签发 Runner 恢复令牌", "Issue Runner Recovery"],
  "runner.revoke": ["吊销 Runner 节点", "Revoke Runner"],
  "runner.certificate.renew": ["续签 Runner 证书", "Renew Runner Cert"],
  "runner.certificate.confirm": ["确认 Runner 证书生效", "Confirm Runner Cert"],
  "runner.lease.reserved": ["Runner 抢占构建租约", "Reserve Runner Lease"],
  "runner.lease.heartbeat": ["Runner 续期租约心跳", "Runner Lease Heartbeat"],
  "runner.source.ready": ["构建源码快照就绪", "Source Snapshot Ready"],
  "runner.checkout.completed": ["Runner 拉取代码完成", "Runner Checkout Done"],
  "runner.execution.start": ["Runner 开始执行步骤", "Runner Step Started"],
  "runner.execution.complete": ["Runner 完成步骤执行", "Runner Step Completed"],
  "runner.execution.stale_rejected": ["拒绝过期代次上报", "Stale Generation Rejected"],
  "runner.execution.unknown": ["步骤执行结果待确认", "Runner Execution Unknown"],
  "runner.artifact.store": ["上传构建制品归档", "Store Build Artifact"],
  "registry.repository.create": ["创建镜像仓库", "Create OCI Repository"],
  "registry.repository.update": ["更新镜像仓库", "Update OCI Repository"],
  "registry.repository.delete": ["删除镜像仓库", "Delete OCI Repository"],
  "registry.artifact.delete": ["删除镜像制品", "Delete OCI Artifact"],
  "registry.quota.update": ["调整镜像存储配额", "Update Registry Quota"],
  "registry.tag.delete": ["删除镜像标签", "Delete OCI Tag"],
  "registry.pin.create": ["锁定镜像防清理 (Pin)", "Pin OCI Artifact"],
  "registry.pin.release": ["解除镜像锁定保护", "Release Artifact Pin"],
  "registry.retention.upsert": ["保存镜像保留清理策略", "Save Retention Policy"],
  "registry.retention.execute": ["执行镜像保留清理", "Execute Retention Policy"],
  "registry.scan.record": ["记录镜像漏洞扫描结果", "Record Vulnerability Scan"],
  "registry.scan.run": ["执行镜像漏洞扫描", "Run Vulnerability Scan"],
  "registry.scan_exception.create": ["添加漏洞扫描豁免", "Create Scan Exception"],
  "registry.robot.create": ["创建镜像机器人账号", "Create Registry Robot"],
  "registry.robot.rotate": ["轮换机器人密钥", "Rotate Robot Secret"],
  "registry.robot.revoke": ["吊销机器人账号", "Revoke Registry Robot"],
  "application.create": ["创建应用服务", "Create Application"],
  "application.update": ["更新应用服务", "Update Application"],
  "application.delete": ["删除应用服务", "Delete Application"],
  "environment.create": ["创建部署环境", "Create Environment"],
  "environment.update": ["更新部署环境", "Update Environment"],
  "environment.delete": ["删除部署环境", "Delete Environment"],
  "environment.restart": ["重启环境实例", "Restart Environment"],
  "environment.scale": ["扩缩容环境实例", "Scale Environment"],
  "environment.reconcile": ["核对环境运行状态", "Reconcile Environment"],
  "config_version.create": ["创建配置版本", "Create Config Version"],
  "secret_version.create": ["创建加密密钥版本", "Create Secret Version"],
  "release.create": ["发起应用发布", "Create Release"],
  "release.deploy": ["执行应用部署", "Deploy Release"],
  "release.rollback": ["回滚到历史版本", "Rollback Release"],
  "cluster.create": ["新建集群 / 主机池", "Create Cluster / Pool"],
  "cluster.update": ["更新集群配置", "Update Cluster"],
  "cluster.delete": ["删除集群", "Delete Cluster"],
  "cluster.import": ["导入 Kubernetes 集群", "Import Kubernetes Cluster"],
  "cluster.bootstrap_command": ["生成集群引导命令", "Generate Cluster Bootstrap Command"],
  "cluster.join_config.save": ["保存集群入群配置", "Save Cluster Join Config"],
  "cluster.preflight": ["执行集群环境预检", "Run Cluster Preflight"],
  "cluster.install": ["执行集群安装", "Install Cluster"],
  "cluster.install_stage": ["推进集群安装阶段", "Advance Install Stage"],
  "node.enrollment.create": ["签发节点 Agent 注册令牌", "Issue Node Enroll Token"],
  "node.recovery.create": ["签发节点恢复令牌", "Issue Node Recovery Token"],
  "node.revoke": ["吊销节点证书", "Revoke Node Certificate"],
  "node.command.create": ["下发节点远程指令", "Dispatch Node Command"],
  "agent.enroll": ["节点 Agent 注册接入", "Node Agent Enrolled"],
  "agent.recover": ["节点 Agent 恢复重连", "Node Agent Recovered"],
  "agent.cluster.bootstrap_report": ["上报集群引导状态", "Report Cluster Bootstrap"],
  "agent.certificate.renew": ["续签节点 Agent 证书", "Renew Agent Cert"],
  "agent.certificate.confirm": ["确认节点证书生效", "Confirm Agent Cert"],
  "agent.command.result": ["节点回报指令执行结果", "Agent Command Result"],
  "docker.container.create": ["登记 Docker 托管容器", "Register Docker Container"],
  "docker.volume.create": ["登记 Docker 数据卷", "Register Docker Volume"],
  "docker.network.create": ["登记 Docker 网络", "Register Docker Network"],
  "docker.mount_grant.create": ["授权宿主机目录挂载", "Grant Host Mount"],
  "docker.port.allocate": ["预留宿主机端口", "Allocate Host Port"],
  "alert_rule.create": ["创建监控告警规则", "Create Alert Rule"],
  "alert_rule.update": ["更新监控告警规则", "Update Alert Rule"],
  "alert_rule.delete": ["删除监控告警规则", "Delete Alert Rule"],
  "alerts.evaluate": ["执行告警规则评估", "Evaluate Alert Rules"],
  "backup.create": ["创建平台数据备份", "Create Platform Backup"],
  "backup.verify": ["校验备份可恢复性", "Verify Backup Restore"],
  "offline_package.register": ["登记离线安装包", "Register Offline Package"],
  "offline_package.verify": ["验签离线安装包", "Verify Offline Package"],
};

const ALL_MAP: Record<string, BiLabel> = {
  ...ROLE_MAP,
  ...TOPOLOGY_MAP,
  ...BOOTSTRAP_METHOD_MAP,
  ...MIRROR_MAP,
  ...DISTRO_MAP,
  ...PROVISION_MODE_MAP,
  ...RUNTIME_MAP,
  ...STRATEGY_MAP,
  ...VISIBILITY_MAP,
  ...TRUST_MAP,
  ...SEVERITY_MAP,
  ...METRIC_MAP,
  ...STEP_TYPE_MAP,
  ...BACKUP_KIND_MAP,
  ...INSTALL_STAGE_MAP,
  ...STATUS_MAP,
  ...PIN_SOURCE_MAP,
  ...CATEGORY_MAP,
  ...AUDIT_ACTION_MAP,
};

function lookup(map: Record<string, BiLabel>, val?: string | null, fallback = "—"): string {
  if (!val) return fallback;
  const trimmed = String(val).trim();
  if (!trimmed) return fallback;
  const pair = map[trimmed] ?? map[trimmed.toLowerCase()];
  if (!pair) return trimmed;
  return locale.value === "zh-CN" ? pair[0] : pair[1];
}

export const tStatus = (v?: string | null) => lookup(STATUS_MAP, v);
export const tRole = (v?: string | null) => lookup(ROLE_MAP, v);
export const tTopology = (v?: string | null) => lookup(TOPOLOGY_MAP, v);
export const tDistro = (v?: string | null) => lookup(DISTRO_MAP, v);
export const tProvisionMode = (v?: string | null) => lookup(PROVISION_MODE_MAP, v);
export const tRuntime = (v?: string | null) => lookup(RUNTIME_MAP, v);
export const tStrategy = (v?: string | null) => lookup(STRATEGY_MAP, v);
export const tVisibility = (v?: string | null) => lookup(VISIBILITY_MAP, v);
export const tTrust = (v?: string | null) => lookup(TRUST_MAP, v);
export const tSeverity = (v?: string | null) => lookup(SEVERITY_MAP, v);
export const tMetric = (v?: string | null) => lookup(METRIC_MAP, v);
export const tStepType = (v?: string | null) => lookup(STEP_TYPE_MAP, v);
export const tBackupKind = (v?: string | null) => lookup(BACKUP_KIND_MAP, v);
export const tInstallStage = (v?: string | null) => lookup(INSTALL_STAGE_MAP, v);
export const tBootstrapMethod = (v?: string | null) => lookup(BOOTSTRAP_METHOD_MAP, v);
export const tBootstrapRole = (v?: string | null) => lookup(BOOTSTRAP_ROLE_MAP, v);
export const tMirror = (v?: string | null) => lookup(MIRROR_MAP, v);
export const tBootstrapMirror = tMirror;
export const tPinSource = (v?: string | null) => lookup(PIN_SOURCE_MAP, v);
export const tCategory = (v?: string | null) => lookup(CATEGORY_MAP, v);
export const tScope = (v?: string | null) => lookup(SCOPE_MAP, v);
export const tAuditAction = (v?: string | null) => lookup(AUDIT_ACTION_MAP, v);
export const tLabel = (v?: string | null) => lookup(ALL_MAP, v);
