# 当前权限矩阵

| 动作 | system_admin | project_owner | maintainer | developer | reporter |
| --- | --- | --- | --- | --- | --- |
| project:create / user:manage | 全局允许 | 拒绝 | 拒绝 | 拒绝 | 拒绝 |
| read | 全局允许 | 本项目 | 本项目 | 本项目 | 本项目 |
| repo:create | 全局允许 | 本项目 | 本项目 | 拒绝 | 拒绝 |
| repo:write | 全局允许 | 本项目 | 本项目 | 本项目（默认分支拒绝） | 拒绝 |
| PAT 创建 | 自有单项目凭证 | 当前项目权限内 | 当前项目权限内 | 当前项目权限内 | 只读 |
| PAT 列表/撤销 | 仅本人 | 仅本人 | 仅本人 | 仅本人 | 仅本人 |
| 外部 credential:manage（列表/创建/轮换/撤销） | 全局允许 | 本项目 | 本项目 | 拒绝 | 拒绝 |
| 外部 integration:manage（创建/测试/停用） | 全局允许 | 本项目 | 本项目 | 拒绝 | 拒绝 |
| 项目代码源服务地址列表 | 全项目或项目过滤 | 本项目 | 本项目 | 拒绝 | 拒绝 |
| 代码源服务地址创建 | 指定存在的项目 | 拒绝 | 拒绝 | 拒绝 | 拒绝 |
| 外部连接/能力/仓库/引用/提交读取 | 全局允许 | 本项目 | 本项目 | 本项目 | 本项目 |
| pipeline:manage（定义创建/版本发布） | 全局允许 | 本项目 | 本项目 | 拒绝 | 拒绝 |
| build:trigger（固定版本/SHA排队、重试） | 全局允许 | 本项目 | 本项目 | 本项目 | 拒绝 |
| build:cancel（保存排队取消意图） | 全局允许 | 本项目 | 本项目 | 仅本人触发的运行 | 拒绝 |
| 流水线定义/版本/运行、预留、源码确认历史读取 | 全局允许 | 本项目 | 本项目 | 本项目 | 本项目 |
| project:edit / member:manage | 全局允许 | 本项目 | 拒绝 | 拒绝 | 拒绝 |
| Runner 池/身份元信息读取与管理 | 全局允许，绑定指定项目 | 拒绝 | 拒绝 | 拒绝 | 拒绝 |
| Runner 注册/恢复 Token 签发、身份/池吊销 | 全局允许，CSRF+幂等+revision | 拒绝 | 拒绝 | 拒绝 | 拒绝 |
| 未实现的业务入口 | 无接口 | 无接口 | 无接口 | 无接口 | 无接口 |

Casbin 使用 allow 并集 / deny 优先模型，未命中则拒绝。项目身份必须来自数据库成员关系。全局管理员不通过项目角色创建接口授予。用户停用后，新请求检查账号状态和会话撤销状态。

build:trigger 与 build:cancel 当前仅覆盖持久排队、取消与创建新运行重试，不代表已经提供构建执行。规划的 deploy / approve / rollback / exec 等动作仍需独立策略和资源条件实现；本表不表示已支持。credential:manage 当前仅覆盖项目外部 HTTP Token，不代表 SSH 私钥、节点身份或全域秘密管理。

Git 同时检查 PAT 的项目、scope、到期/撤销、账号状态及当前项目成员权限；写 scope 包含读，但不扩大用户权限。默认分支对所有角色禁止删除/非快进更新，Developer 禁止直接推送。账号停用会事务性撤销全部会话与 PAT，重新启用不会复活旧凭证。完整资源策略与 MR 检查/异人审批仍待接入。

外部代码源服务地址是项目资源。`POST /provider-endpoints` 仅系统管理员可用且必须指定 `project_id`；非管理员 `GET /provider-endpoints` 必须按项目过滤，并拥有该项目 integration:manage。地址只能由相同项目的连接引用，凭证须与连接的项目和提供方一致。普通项目读者不能列出地址池或加密凭证元信息，可通过已有连接读取经过授权的远程仓库元信息。

每个远程只读请求均重新检查当前身份、项目 read 权限、连接未停用和凭证未到期/撤销，且返回响应前再次检查；凭证轮换使旧版本检查结果失效，前端要求重新测试。测试与停用需要 integration:manage，轮换需要 credential:manage 与 If-Match revision；写入同时使用 Idempotency-Key，成功写入与审计在事务内提交。原值没有查询接口，不返回给浏览器或写入审计/幂等响应。端点批准不能扩展远端 Token 自身权限。

当前提供方能力仅为 GitHub/GitLab 和已知通用 HTTPS Git 仓库的只读连接；Gitee / Codeup 待适配。clone、SSH、Webhook、状态回写及流水线执行没有授权入口或可用实现。本轮未使用真实外部提供方账号验收。

流水线定义仅关联同项目的 ready 内置 Git 仓库，发布版本使用 pipeline:manage 与 If-Match revision。定义版本不可变；触发先将分支/Tag解析为完整 commit SHA，再在事务内复核当前主体、项目权限、仓库状态和版本归属。build:trigger 不授予修改定义、生产发布或审批权限。

取消需 build:cancel，Developer 还须为该运行的触发人；可取消尚未执行的 pending 运行，包括已预留的运行；取消与撤销其预留在同一事务提交。重试需重新授权 build:trigger，且仅允许 failed/canceled 运行；创建新 Run 保留原定义版本、完整 SHA 与输入 hash，不修改或复活原终态。所有浏览器写操作遵守 CSRF、Origin、Idempotency-Key 和事务内审计。

流水线提供持久定义、固定输入排队、历史读取、取消、重试和可选的执行前作业预留。预留期间 Run 仍为 pending、Job 仍为 queued，没有执行用户代码、结果提交入口、BuildKit、日志流或构建成功证据。身份注册本身不改变排队原因，HTTP 202、证书签发或预留均不能当作构建成功。


## Runner 身份边界（2026-11-13）

`/runner-pools` 及其身份/注册/吊销/恢复管理接口仅系统管理员可用，包括GET元信息。池必须绑定存在的单一项目，声明Linux、原生amd64/arm64、trusted代码等级与容量；声明不能视作实际宿主机限额或预检结果。写入在事务内重新检查当前管理员、会话、对象revision及幂等键，CSRF/Origin策略与浏览器接口一致。项目负责人和其他项目角色均不能创建Runner权限。

注册Token是15分钟高熵、只存哈希的一次性凭证，预先绑定RunnerID与Pool/Project，可选预登记公钥指纹。首次浏览器响应展示原值，幂等重放仅返回安全元信息、`secret_available:false`及空Token；原值没有查询接口，不进入审计/幂等响应。恢复仅接受已到期且未吊销的原身份，绑定原ID和原公钥指纹，不能借恢复替换私钥或复活吊销身份。

独立的 `/runner/v1/enroll` 仅在显式配置的可信服务端TLS监听器上提供，不能通过浏览器主监听器访问。注册需匹配Token、CSR签名及池OS/架构，证书用途固定为clientAuth、唯一Runner URI，24小时有效。首次响应丢失时，仅在Token未到期且CSR完全相同时可重取同一张证书；换CSR或到期后拒绝。Runner CA私钥与服务端TLS私钥分开，启动不自动生成CA。

`/runner/v1/identity`、`renew`和`confirm`仅使用原生mTLS已验证证书链，拒绝透传客户端证书头、Cookie/PAT和任意浏览器Origin。每次检查专用CA、Runner用途/SAN、数据库当前序列号、证书有效期、身份及池吊销状态；已有TLS连接也不能保留吊销前权限。节点/管理员证书不等于Runner身份。

正常续期需当前有效证书、同一公钥且签发满12小时，以operationID幂等签发pending新证书。pending证书仅能确认交付，不能访问普通身份入口。使用新证书及其operationID确认后立即废止旧序列号（比允许的15分钟最大重叠更严格）；旧证书到期、身份或池吊销后不能续期、确认或自动恢复。

这组身份及执行前预留入口是过渡 HTTPS JSON 契约，**Runner gRPC 仍为草案**。源码凭证、BuildKit、结果/制品接收、Publisher 及真实资源限额均未开放；身份注册不授予主控管理员权限，也不授予生产凭证。


## 执行前预留边界（2026-11-13）

`POST /runner/v1/claim`、`heartbeat`、`release` 与 `GET /runner/v1/leases/{id}` 只在显式启用预留协调器、专用 Runner CA、独立可信 TLS 监听器及稳定服务端签名密钥后可用；未启用返回 503。它们使用原生 mTLS 与数据库当前身份，不接受浏览器会话/PAT、透传证书或浏览器 Origin；不属于上表任何人类角色权限，也不授予管理员权限。仅同一 Runner 可读取其预留，同项目其他 Runner 仍返回 404。正常续期确认后的当前证书可继续同一 Runner 的预留，旧序列号、身份/池吊销立即失效。

Claim 只预留尚未执行、依赖已满足且不可变输入完整的 queued Job，复核原触发人的当前 build:trigger、项目、池架构及槽容量。项目最多两项同时预留，池不得超过登记 max_concurrent；资源声明不是实际 CPU/内存限制。协调器使用唯一 outbox receipt 去重，只清理或撤销未执行预留，不能将这套过期回收逻辑用于可能正在运行的构建。

协议返回 `execution_permitted:false`；Run 保持 pending、预留中的 Job 保持 queued。经另行启用的源码校验确认可将 checkout 数据步骤标记为 succeeded，build 仍 queued。排队原因可为 `runner_waiting_reservation`、`runner_reserved`、`runner_waiting_build_executor` 或 `authorization_changed`。60 秒预留按建议 15 秒心跳更新，且不超过最初固定步骤 deadline。心跳/释放同时核对当前身份、租约归属、attempt、generation、input_hash 和当前 HMAC 任务票据；重新预留递增 generation，旧票据不能延长或释放新预留。

操作使用请求体 UUID `operation_id` 幂等。空 Claim 原操作重放永远为空，继续轮询必须新建操作 ID；活跃 Claim 重放返回同一预留及当前票据，终态 Claim 重放冲突。心跳同操作只续期一次；释放重放仅返回终态元信息。数据库仅存带域分隔的 HMAC 请求指纹及决策，不存原始任务票据；原始票据也不进入审计、日志、浏览器或普通 GET 响应。签名密钥仅服务端持有。

`GET /runs/{id}/leases` 与 `/projects/{id}/leases` 在事务内重查当前账号、会话及项目 read，供全部项目读角色读取普通预留元信息；移除成员后立即拒绝，跨项目资源返回 404。分页最多 100 条，不含票据及内部 nonce。取消 pending Run 会在同一事务撤销预留；重试创建新 Run，不复活旧预留。实际构建执行、源码通用凭证与通用作业结果入口仍未提供。


## 固定源码快照交接（2026-11-13）

`POST /runner/v1/source-snapshots` 仅为当前 checkout 预留准备内置 ready 仓库的固定完整 SHA 源码归档。它还需显式开启 `SAILLET_RUNNER_SOURCES_ENABLED=1`，并同时开启预留协调器及专用可信 TLS/mTLS；默认关闭返回 503 `RUNNER_SOURCES_DISABLED`。`ready` 只表示归档准备就绪，不表示 checkout 完成、代码已执行或构建成功；Run 保持 pending、Job 保持 queued，响应始终 `execution_permitted:false`。

`POST /runner/v1/source-snapshots/{id}/content` 使用严格扁平 JSON 当前租约证明及必填 `offset`、`length`，禁止 URL 查询参数和 Range 请求头；没有独立下载地址或可长期复用的下载凭证。offset 非负，length 为 1–1048576 字节，每次最多交接 1MiB，末块截短，偏移达到或超过归档大小返回 416。成功为 206 octet-stream，包含 Content-Range、X-Saillet-Source-SHA256、X-Saillet-Source-Size、X-Saillet-Execution-Permitted:false 和 Cache-Control:no-store。

每次准备（含幂等重放）及分块读取都验证当前证书、票据、attempt/generation、全部不可变输入和当前触发权限；心跳票据轮换后须使用新票据。读取先短事务授权，再在无数据库事务的情况下核验完整归档 digest/size/格式/文件数并缓冲分块，最后短事务再次授权并比对元信息才发送。最多四个源码操作同时执行，含等待在内限时 30 秒。取消、身份/池吊销、失权或票据轮换可拒绝待发送分块；已经发出的字节无法召回，不承诺瞬间撤回已交付内容。

源码归档使用固定 tar 格式及严格文件/路径、大小与存储限额，不传递 `.git`、仓库凭证或服务端文件系统路径，也不执行 hooks、子模块、LFS、过滤器、构建脚本或用户代码。原始任务票据不写日志、URL、审计、数据库或命令回执；准备幂等回执只保存语义决策的 HMAC 指纹。

`GET /runs/{id}/source-snapshots` 仅返回普通元信息列表和分页游标，所有项目 read 角色可见；当前账号、会话和成员关系在事务内重查，跨项目/移除成员后返回 404。关闭实时交接不隐藏仍有权限的历史。浏览器不能通过此接口下载归档。独立启用的源码确认见下节；BuildKit、日志和构建结果/制品接收仍未提供。


## 受限 checkout 源码确认

`POST /runner/v1/checkout/complete` 只在明确设置 `SAILLET_RUNNER_CHECKOUT_ENABLED=1`，并同时开启源码交接、预留、专用TLS及当前有效Runner mTLS身份时可用，默认关闭为503 `RUNNER_CHECKOUT_DISABLED`。请求只接受平面JSON：当前proof及 `source_snapshot_id`、`source_sha256`、`source_size_bytes`；禁止URL查询、Origin、未知或重复字段。Runner须先完成已固定源码归档下载、摘要验证与安全落盘；这是受信Runner的报告，服务端不声称独立观测到远端文件。

服务端在同一事务重查身份、原触发人授权、完整不可变运行输入、租约/attempt/generation/有效票据及归档元信息；原子保存输出引用与幂等收据、标记对应checkout成功、结束预留并更新运行revision。每个job/lease至多一个输出，原始票据不入库、日志或审计。相同operation及语义可用原票据和仍有效的Runner身份重放历史结果；冲突、错误凭证/输入或过期的未完成预留拒绝。终态查询/重放不复活预留。

`GET /api/v1/runs/{id}/checkout-outputs` 对项目read角色开放，重查当前会话/成员，最多100条/页；跨项目及已移除成员不可见，关闭确认后历史仍可读。输出仅含归档和校验元信息，不含票据、源码内容或本地路径。取消待构建运行保留已确认的checkout历史并只取消queued步骤。仅checkout数据步骤可以完成；原checkout领取入口不会领取build；独立的构建输入交接仅可预留数据，不启动用户代码、BuildKit或提交构建结果，`execution_permitted`、`runner_execution`与`pipeline_execution`仍为false。

## 构建输入交接边界

`POST /runner/v1/build-inputs/claim`、`/source`、`/content` 仅在专用可信 TLS/mTLS 入口及 lease、source、checkout、build-input 四项开关显式启用后开放。原 `/runner/v1/claim` 仍只领取 checkout；新入口只由服务端选择依赖已完成、拥有同 Run 可信 checkout 输出的 build 预留，调用方不能提交任意 job/snapshot ID。旧、新 claim 的 operation 语义不同，不能共用同一 ID。预留期间 Run 仍 pending、build Job 仍 queued，`execution_permitted:false`。

每次 source 元信息或 1MiB 以内的 content 读取，都验证当前消费 Runner 身份、当前任务票据、项目和触发人授权、租约与完整输入、依赖和原 checkout 输出；分块在事务外读盘、发送前再次验证完整绑定和归档摘要。真实 producer 的 checkout output / source snapshot 嵌套保留原 Runner 和预留标识，不能把旧票据转授给新的 build Runner。取消、到期、吊销或票据轮换后后续分块拒绝，已发送字节无法召回；不返回本地路径，不把票据放入 URL、浏览器结果、日志或数据库。这是源码输入交接，未授权启动 BuildKit、提交结果或执行任何用户代码。

## Wave 1–3 全功能授权与安全边界（2026-11-26）

- **合并请求与 Git SSH（F02）**：`GET/POST/PATCH` 合并请求、`reviews` 与 `merge` 校验项目权限、分支保护规则及非作者异人审批（拒绝自批）；`/git/...` Smart HTTP 与原生 Git SSH 公钥认证均校验项目角色、PAT/SSH 密钥归属及默认分支保护，Developer 不可直推保护/默认分支。
- **OIDC、Teams 与 5 维资源策略（F01/F10）**：OIDC 登录与 JWKS 验证仅对启用配置开放；Team 与 `repo/pipeline/environment/cluster` 资源策略在项目中以 Casbin/策略引擎执行 Allow 并集与显式 Deny 优先求值，策略与准入校验管理接口要求 `project:edit` 或 `system_admin`。
- **Webhook 收件箱（F03）**：`POST /api/v1/webhooks/:provider/:token` 无需会话，强制验签（GitHub HMAC-SHA256 / GitLab Token / Generic HMAC）与唯一 `delivery_key` 去重，拒绝重放并严格限制载荷；接收器配置与事件重放要求项目 `integration:manage`。
- **构建模板、v2 DAG 与执行事实（F04）**：5 种官方构建模板只读开放给项目成员，`pipeline_v2_versions` 不可变、`build:trigger` 固定 SHA 排队、`pipeline_approvals` 强制非作者审批；`/runner/v1/executions/*` 仅向持有有效 mTLS 证书与任务票据的当前租约 Runner 开放，状态推进采用 generation CAS 防旧代次覆盖。
- **OCI Gateway、配额账本与制品治理（F05）**：`/v2/*` 实现 Bearer EdDSA JWT 与 OCI 分块上传预占账本；内部 `_platform_release_*` Pin 与配额回滚优先保证数据一致性；仓库列表/Pin/保留策略/扫描门禁接口按项目 `read` / `pipeline:manage` / `repo:write` 分级授权，Robot 账号签发与轮换密钥仅在创建/轮换响应展示一次。
- **应用、环境与不可变发布（F06）**：`applications`、`environments`、`configs`、`secrets`、`releases`、`rollback` 与 `reconcile` 按项目与环境级权限矩阵鉴权，明文 Secret 只写不回显；`require_approval` 环境要求异人审批，异常中断环境进入冻结态并阻断新发布，直至手动对账恢复。
- **集群、Node Agent mTLS、监控与告警（F07–F11）**：`/clusters`、Kubeconfig 加密导入、`install-stage`、Node 注册/恢复/吊销及 Docker 资源/挂载/端口控制按项目管理与管理员规则鉴权；`/agent/v1/*` 使用独立专用 Agent CA 与 TLS 1.3 mTLS（拒绝浏览器 Origin 及 Cookie/PAT）；缺失或离线节点指标显式标记为 `unknown`，不参与告警假恢复。
- **备份、离线校验与系统兼容性（F12）**：`/api/v1/backups*`、`/api/v1/offline-packages*` 及 `/api/v1/system/compatibility` 严格限定 `system_admin`；快照明确排除 `<dataDir>/keys` 下私钥及主密钥；离线包校验执行 Ed25519 验签及零穿越/无符号链接清单核验。
