export type Row = Record<string, any>;
export const providers = [
  {
    id: "internal",
    name: "内置 Git",
    short: "内置 Git",
    icon: "GitBranch",
    color: "var(--ink-soft)",
  },
  {
    id: "codeup",
    name: "阿里云效",
    short: "阿里云效",
    icon: "Link",
    color: "#f47422",
  },
  {
    id: "gitlab",
    name: "GitLab",
    short: "GitLab",
    icon: "Flame",
    color: "#ee6d32",
  },
  {
    id: "gitee",
    name: "Gitee",
    short: "Gitee",
    icon: "CircleGauge",
    color: "#c71d23",
  },
  {
    id: "github",
    name: "GitHub",
    short: "GitHub",
    icon: "Github",
    color: "var(--ink)",
  },
  {
    id: "generic",
    name: "通用 Git",
    short: "通用 Git",
    icon: "GitFork",
    color: "var(--ink-soft)",
  },
];
export const repositories: Row[] = [
  {
    id: "order",
    name: "order-api",
    provider: "codeup",
    branch: "main",
    commit: "a3f8c21",
    status: "已连接",
  },
  {
    id: "payment",
    name: "payment-service",
    provider: "internal",
    branch: "main",
    commit: "5d9b721",
    status: "正常",
  },
  {
    id: "web",
    name: "web-console",
    provider: "gitlab",
    branch: "release",
    commit: "4ab82d0",
    status: "已连接",
  },
  {
    id: "sdk",
    name: "shared-sdk",
    provider: "gitee",
    branch: "main",
    commit: "8ec620a",
    status: "已连接",
  },
  {
    id: "legacy",
    name: "legacy-patch",
    provider: "generic",
    branch: "stable",
    commit: "e23b691",
    status: "轮询中",
  },
];
export const runs: Row[] = [
  {
    id: 128,
    name: "order-api",
    provider: "codeup",
    branch: "main",
    commit: "a3f8c21",
    status: "待审批",
    duration: "3分42秒",
    time: "2026-11-12 10:24",
    actor: "张明",
  },
  {
    id: 94,
    name: "payment-service",
    provider: "internal",
    branch: "main",
    commit: "5d9b721",
    status: "成功",
    duration: "2分18秒",
    time: "2026-11-12 10:18",
    actor: "李然",
  },
  {
    id: 76,
    name: "web-console",
    provider: "gitlab",
    branch: "release",
    commit: "4ab82d0",
    status: "成功",
    duration: "1分36秒",
    time: "2026-11-12 10:12",
    actor: "张明",
  },
];
export const environments: Row[] = [
  {
    id: "docker-a",
    name: "docker-a",
    type: "Docker",
    project: "订单中心",
    status: "在线",
    cpu: 32,
    memory: 51,
  },
  {
    id: "docker-b",
    name: "docker-b",
    type: "Docker",
    project: "订单中心",
    status: "在线",
    cpu: 18,
    memory: 43,
  },
  {
    id: "docker-c",
    name: "docker-c",
    type: "Docker",
    project: "订单中心",
    status: "在线",
    cpu: 27,
    memory: 38,
  },
  {
    id: "k3s-test",
    name: "k3s-test",
    type: "K3s · 平台安装",
    project: "测试",
    status: "就绪",
    nodes: 3,
    workloads: 9,
  },
  {
    id: "k8s-prod",
    name: "k8s-prod",
    type: "Kubernetes · 已有集群",
    project: "生产",
    status: "就绪",
    nodes: 6,
    workloads: 24,
  },
];
export const images: Row[] = [
  {
    tag: "v1.8.2",
    digest: "7b6a…92d1",
    arch: "amd64 · arm64",
    size: "286 MiB",
    scan: "策略通过",
    reference: "发布待审批",
  },
  {
    tag: "v1.8.1",
    digest: "3ac8…f642",
    arch: "amd64 · arm64",
    size: "281 MiB",
    scan: "策略通过",
    reference: "生产使用中",
  },
  {
    tag: "v1.8.0",
    digest: "1d4e…a910",
    arch: "amd64",
    size: "278 MiB",
    scan: "策略通过",
    reference: "回滚保留",
  },
  {
    tag: "feature-login",
    digest: "b58e…3cd2",
    arch: "amd64",
    size: "292 MiB",
    scan: "扫描失败",
    reference: "未引用",
  },
  {
    tag: "test-20261110",
    digest: "63ae…7b09",
    arch: "amd64",
    size: "279 MiB",
    scan: "数据库过期",
    reference: "未引用",
  },
];
export const activities = [
  {
    title: "order-api 产物推送完成",
    detail: "流水线 order-api #128 已完成产物推送",
    time: "9 分钟前",
  },
  {
    title: "k8s-prod 健康检查通过",
    detail: "集群所有关键组件健康",
    time: "21 分钟前",
  },
  {
    title: "镜像保留策略执行完成",
    detail: "已清理 5 个过期镜像，释放 3.2 GiB 存储空间",
    time: "37 分钟前",
  },
];
export const nodes: Row[] = [
  {
    name: "prod-master-01",
    ip: "10.10.0.11",
    role: "Control plane",
    cpu: 18,
    memory: 42,
    status: "Ready",
  },
  {
    name: "prod-master-02",
    ip: "10.10.0.12",
    role: "Control plane",
    cpu: 14,
    memory: 38,
    status: "Ready",
  },
  {
    name: "prod-master-03",
    ip: "10.10.0.13",
    role: "Control plane",
    cpu: 21,
    memory: 46,
    status: "Ready",
  },
  {
    name: "prod-worker-01",
    ip: "10.10.0.21",
    role: "Worker",
    cpu: 36,
    memory: 61,
    status: "Ready",
  },
  {
    name: "prod-worker-02",
    ip: "10.10.0.22",
    role: "Worker",
    cpu: 29,
    memory: 54,
    status: "Ready",
  },
  {
    name: "prod-worker-03",
    ip: "10.10.0.23",
    role: "Worker",
    cpu: 32,
    memory: 57,
    status: "Ready",
  },
];
export const containers: Row[] = [
  {
    name: "order-api-v1.8.1",
    image: "order/order-api:v1.8.1",
    status: "运行中",
    ports: "8080 → 8080",
    cpu: 12,
    memory: "512 MiB",
  },
  {
    name: "payment-service-v2.3.0",
    image: "order/payment:v2.3.0",
    status: "运行中",
    ports: "8081 → 8080",
    cpu: 8,
    memory: "384 MiB",
  },
  {
    name: "traefik",
    image: "traefik",
    status: "运行中",
    ports: "80 / 443",
    cpu: 2,
    memory: "96 MiB",
  },
];
export function tone(s: string) {
  return /成功|通过|连接|正常|在线|就绪|Ready|运行中|healthy|ready|succeeded/.test(
    s,
  )
    ? "success"
    : /失败|拒绝|failed|停用/.test(s)
      ? "danger"
      : /生产使用|保留保护/.test(s)
        ? "primary"
        : /审批|待|轮询|过期|unknown|pending|running/.test(s)
          ? "warning"
          : "muted";
}
