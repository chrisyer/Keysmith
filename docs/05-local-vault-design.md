# 05 — 本地加密库技术设计（`keysmith.local.v1` / `KSL1`）

- **状态**：设计定稿第 3 版（Swarm 并行开发就绪，尚未编码）
- **格式标识**：`keysmith.local.v1`（文件族 `KSL1`，格式版本 `1.0`）
- **文件扩展名**：`.keysmith`
- **日期**：2026-11-29（Asia/Shanghai）
- **适用范围**：桌面端（Tauri v2）、CLI / SSH Agent / 浏览器扩展（经桌面端 IPC）、iOS / iPadOS
- **一句话定位**：类似 KeePass 的单文件离线密码库；与 Vaultwarden / Bitwarden 云模式完全隔离；多设备之间只靠网盘同步这一个文件。

### 修订记录

| 版本 | 日期 | 主要变化 |
| --- | --- | --- |
| v1 | 2026-11-29 | 初稿：`KSL1` 容器、HKDF 分流、墓碑合并、网盘同步原则 |
| v2 | 2026-11-29 | 评审后修订：① 新增 `AppCore` 存储抽象（第 2.2 节）；② 改为「本机工作副本 + 同步目标」双文件模型，基线落盘（第 3 节）；③ 合并改为以基线为准的三路合并，时钟只用于冲突时选主版本（第 7 节）；④ 新增冲突副本检测与写入竞态处理；⑤ iOS 自动填充扩展只读 + 增量日志（`KSJ1`）；⑥ KDF / 头部 / 解压 / 附件资源上限；⑦ 主密码 NFC 规范化；⑧ 统一版本兼容规则；⑨ `LocalVaultRecord`、旅行模式改为视图过滤；⑩ 本地模式默认关闭网站图标等外联；⑪ 删除外层 `Revision` 字段；⑫ 补齐 Emergency Kit、文件关联、模糊测试与待验证事项 |
| v3 | 2026-11-29 | 细节补全与 Swarm 并行开发适配：① 补齐 `HeaderSHA256` 校验与测试闭环（第 5.6 节）；② 固定 iOS 主 App 启动先消化 `KSJ1` 再同步远端的顺序（第 3.7 节）；③ 明确非末块固定 `1 MiB` 对齐流式解密，以及只读截断模式仅限本机工作副本（第 4.4、6.1 节）；④ 增加外/内层 `VaultId` 一致性强制校验；⑤ 补充「软删除 vs 实质编辑」保留编辑并提示冲突的规则与远程改密写回顺序（第 7.2、7.6 节）；⑥ 冻结跨端 DTO / 错误码契约（第 9.3 节），拆分 `session/` 文件所有权，新增 Wave 0–3 Swarm 并行开发编排（第 12.2 节） |

---

## 1. 目标与非目标

### 1.1 目标

1. **单文件、可携带**：一个 `.keysmith` 文件就是一个完整密码库，可放在本地磁盘、U 盘、NAS，或 iCloud Drive / OneDrive / Google Drive / Dropbox / Syncthing 的同步目录。
2. **无服务器、无账户**：创建和解锁只需要「主密码 + 可选密钥文件」，或已登记的设备生物识别。
3. **与云模式完全隔离**：文件和本地会话里不出现服务器地址、令牌、组织密钥、`CipherDto` 信封或 Send；不与 Vaultwarden 账户做任何自动合并。
4. **网盘同步不丢数据**：多设备各自编辑后，以三路合并自动汇总；真正的同条目并发修改，两个版本都保留，并明确提示用户。
5. **未解锁时不暴露内容**：条目数、标题、网址、附件名都在密文内；文件头与每个密文块都有 HMAC，错误口令、截断、篡改都能在解密前发现。
6. **最大化复用**：内层直接使用 `keysmith-core` 的 `ItemDetail`（`keysmith.item.v1`）；密码学复用现有 `argon2` / `aes` / `cbc` / `hmac` / `hkdf` / `sha2` / `subtle` / `zeroize`。

### 1.2 非目标

- **不兼容 KDBX**：不使用 KDBX 魔数，KeePassXC / KeePassium 不能打开 `.keysmith`。与 KeePass 的互通只走显式 `.kdbx` 导入 / 导出（第 10 节）。
- **不以 SQLite / SQLCipher 作为对外格式**：避免暴露表结构，避免 `-wal` / `-shm` 旁路文件在网盘里被拆散同步。
- **v1 不在 Core 里接入网盘 API**（Google Drive / OneDrive Graph / CloudKit / WebDAV）：同步完全交给操作系统或网盘客户端的文件同步。WebDAV 等放到后续阶段。
- **v1 不做**：硬件密钥挑战响应、超大附件独立存储、同一进程同时打开多个本地库。

### 1.3 预期说明

- **本方案解决不了「免费账号使用 iOS 系统自动填充」的问题**：iOS 自动填充扩展本身仍需要付费开发者账号（App Group + AutoFill Credential Provider 权限）。免费 Apple ID 可以在主 App 里正常使用本地库，但用不了系统级自动填充。
- **忘记主密码或丢失密钥文件，数据不可恢复**：没有服务器，也没有找回机制。产品上必须引导用户导出 Emergency Kit 并备份密钥文件（第 10.3 节）。

---

## 2. 总体架构

### 2.1 双模式，单活跃会话

`AppCore` 同一时刻只有一个活跃会话：要么是云账户，要么是一个本地库。这与现有「单活跃账户」模型一致。浏览器扩展、CLI、SSH Agent、Quick Access 都服务当前活跃会话。

```mermaid
flowchart TB
    UI["桌面端 UI / iOS App"] --> Core["AppCore"]
    IPC["CLI / 浏览器扩展 / SSH Agent（经桌面端 IPC）"] --> Core
    Core --> WS["WorkingSet：items / vaults / 派生索引（共用）"]
    Core --> BE{"VaultBackend"}
    BE -->|"Cloud"| CB["CloudBackend：CipherDto + SQLite + Vaultwarden"]
    BE -->|"Local"| LB["LocalBackend：LocalVaultDocument + 双文件同步"]
    LB --> WC["本机工作副本 working.keysmith（应用私有目录）"]
    LB --> TG["同步目标 *.keysmith（用户选择，可在网盘目录）"]
```

### 2.2 `AppCore` 存储抽象（Phase 0 前置重构）

现状：[session/mod.rs](file:///Users/cherry/Code/Keysmith/crates/keysmith-core/src/session/mod.rs) 中 `AppCore` 有 93 个公开方法，`self.storage` 出现 119 次、`self.client` 出现 41 次。`UnlockedMemory` 同时持有 `usk`、`access_token` / `refresh_token`、`org_keys`、`ciphers: HashMap<String, CipherDto>`、`items`、`vaults`、`sends` 等。条目增删改的链路是「`ItemDraft` → `draft_to_cipher` → `storage.upsert_cipher` → 远端 API」。**「接口签名不变、内部透明分发」需要先做一次结构性重构，这是整个项目最大的工作量和风险来源。**

#### 2.2.1 目标结构

```rust
/// 两种模式共用的已解锁明文工作集（锁定时整体 zeroize）
struct WorkingSet {
    items: HashMap<String, ItemDetail>,
    vaults: Vec<Vault>,                    // 运行时视图，item_count 等为派生值
    hibp_breached: Option<HashSet<String>>,
    hibp_checked_at: Option<String>,
}

enum BackendState {
    Cloud(CloudState),   // usk / tokens / org_keys / ciphers / sends / send_dtos / send_seeds
    Local(LocalState),   // 文档元数据、Km 与派生密钥、基线信息、待推送状态
}

struct UnlockedMemory {
    working: WorkingSet,
    backend: BackendState,
}

/// 写入路径抽象：所有「改数据」的方法最终都落到这里
#[async_trait]
trait VaultBackend {
    async fn put_item(&self, item: &ItemDetail, op: ItemOp) -> Result<ItemDetail, CoreError>;
    async fn remove_item(&self, id: &str, hard: bool) -> Result<(), CoreError>;
    async fn put_vault(&self, vault: &Vault) -> Result<Vault, CoreError>;
    async fn remove_vault(&self, id: &str) -> Result<(), CoreError>;
    async fn put_attachment(&self, item_id: &str, name: &str, data: &[u8]) -> Result<ItemAttachment, CoreError>;
    async fn read_attachment(&self, item_id: &str, attachment_id: &str) -> Result<Zeroizing<Vec<u8>>, CoreError>;
    async fn flush(&self) -> Result<(), CoreError>;   // 云：同步；本地：写工作副本 + 推送
}
```

#### 2.2.2 方法分类（实现时需产出完整清单）

| 类别 | 处理方式 | 示例 |
| --- | --- | --- |
| A. 只读工作集 | 只访问 `WorkingSet`，两种模式共用，基本不改 | `item_list`、`item_get`、搜索、标签 / 统计、Watchtower 审计、TOTP、生成器、`ssh_*` 列表与签名 |
| B. 修改数据 | 业务逻辑共用，持久化改为调用 `VaultBackend` | 条目增删改 / 收藏 / 移动 / 复制 / 回收站、Vault 增删改、附件、导入、Passkey 创建 |
| C. 仅云模式 | 统一用 `require_cloud()?` 守卫，本地模式返回 `CoreError::InvalidState("本地库不支持该操作")` | `auth_*`、`sync_now`、`send_*`、组织 / 集合、账户 Passkey / PRF、两步验证、服务器设置 |
| D. 需分别实现 | 两种模式各自实现 | 解锁 / 锁定、改主密码、生物识别、导出、快照、旅行模式 |

#### 2.2.3 重构步骤（含 `session/` 模块化拆文件）

为避免后续 Swarm 并行阶段多个 Worker 同时修改庞大的单文件 `crates/keysmith-core/src/session/mod.rs`，在 Phase 0（Wave 0）同步完成目录拆分：

1. 将 `session/mod.rs` 拆分为：
   - `session/mod.rs`（薄路由器 `AppCore` 与对外公开方法签名，后续稳定不变）
   - `session/working_set.rs`（`WorkingSet` 与共享 A 类只读查询逻辑）
   - `session/backend.rs`（`VaultBackend` trait 与 `BackendState` 定义）
   - `session/cloud_backend.rs`（原 Vaultwarden + SQLite + Send 逻辑迁入此处）
   - 预留 `session/local_backend.rs`（Phase 1 / Wave 2 由本地库集成 Worker 独占实现）
2. 抽出 `WorkingSet` 与 `CloudBackend`，**不改变任何行为**，现有 `crates/keysmith-core/tests` 全部通过后再进入下一步。
3. 给 C 类方法加 `require_cloud()` 守卫。
4. 新增 `LocalBackend`（依赖第 3–7 节的 `local_vault` 模块）。
5. 桌面端 Tauri 命令与 `keysmith-ffi` 的签名保持不变，只新增第 9.2 节列出的本地库专用命令，并严格对齐第 9.3 节冻结的跨端 DTO 契约。

#### 2.2.4 旅行模式（重要）

云模式的旅行模式会把非 `travelSafe` 条目从内存里移除（`unlocked.items.retain(...)`），并暂存到本机存储。**本地模式绝不能照搬**：保存时若以过滤后的工作集重写文件，被隐藏的条目会从文件里永久消失。本地模式规定：

- 旅行模式只是**视图过滤**：`LocalVaultDocument` 始终保留全部条目，A 类只读方法按 `travelSafe` 过滤后返回。
- 文件内容不因旅行模式发生任何变化。

### 2.3 会话模型与 UI 适配

- 新增 `AccountMode { Cloud, Local }`（JSON 为 `"cloud"` / `"local"`，缺省 `"cloud"`，保证向后兼容）。
- `SessionState` 新增：
  - `mode: AccountMode`
  - `local: Option<LocalSessionInfo>`，包含 `vault_id`、`display_name`、`target_path`、`sync_state`（`synced` / `pending` / `conflict_copies_found` / `target_unavailable` / `needs_password`）、`last_pushed_at`、`conflict_copy_count`
- 本地模式下 `email`、`server_url` 保留为空字符串，仅用于兼容旧字段；**前端必须以 `mode` 分支，不得用空字符串判断模式**。
- 必须适配的 UI 位置（桌面端与 iOS）：

| 位置 | 本地模式下的行为 |
| --- | --- |
| 登录 / 欢迎页 | 「新建本地库」「打开 `.keysmith` 文件」与「连接 Vaultwarden」并列 |
| 账户切换器 | 列出最近打开的本地库（来自 `local_vault_profiles`），显示文件名与位置 |
| 锁屏 | 显示库名与文件路径；按需显示密钥文件选择器；生物识别按钮 |
| 同步状态指示 | 显示「已写入文件 / 待同步 / 目标文件不可用 / 发现冲突副本」，不显示 SignalR 状态 |
| 设置页 | 隐藏服务器、两步验证、账户 Passkey、组织；新增「同步目标文件」「修改主密码 / 密钥文件」「KDF 参数」 |
| 侧边栏 / 菜单 | 隐藏 Send、组织集合入口 |
| 条目详情 | 「历史版本」中标记 `sync_conflict` 来源，可一键恢复 |

### 2.4 本机配置注册表 `local_vault_profiles`

保存在本机 `keysmith.db`，只存机器相关、非敏感的信息：

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `vault_id` | `TEXT PRIMARY KEY` | 与文件头 `VaultId` 一致（十六进制） |
| `display_name` | `TEXT` | 库名（创建 / 上次解锁时从内层同步过来，仅用于列表展示） |
| `target_path` | `TEXT` | 同步目标路径；iOS 改存 Security-Scoped Bookmark |
| `target_bookmark` | `BLOB NULL` | iOS / macOS 沙盒书签 |
| `last_opened_at` | `TEXT` | 最近打开时间 |
| `last_target_sha256` | `TEXT NULL` | 上次成功推送或拉取后同步目标的 SHA-256 |
| `pending_push` | `INTEGER` | 工作副本是否有尚未推送的修改 |
| `biometric_enabled` | `INTEGER` | 本机是否启用生物识别 |
| `auto_lock_minutes` / `clipboard_clear_seconds` | `INTEGER` | 本机覆盖值（缺省使用库内 `settings`） |

> 注册表丢失不影响数据：工作副本与同步目标都是完整加密库。

### 2.5 功能矩阵与外联策略

| 功能 | 本地模式 |
| --- | --- |
| 19 种条目模板、搜索、拼音 A–Z 索引、收藏 / 归档 / 回收站 | 支持 |
| Watchtower 本地审计（弱密码 / 重复 / 缺 2FA / 非 HTTPS / 到期） | 支持 |
| HIBP 泄露查询 | 支持，**默认不自动触发**，由用户手动发起 |
| TOTP、Passkey、生成器、条目历史 | 支持 |
| Quick Access、浏览器扩展、CLI、SSH Agent | 支持（经桌面端 IPC 访问内存会话） |
| 生物识别解锁 | 支持（第 5.7 节） |
| 网站图标 | **默认关闭**。没有服务器代理时，现有 `favicon_fetch` 会直接请求 `https://{host}/favicon.ico`，相当于把用户在哪些网站有账号以及本机 IP 暴露给这些网站；开启前需明确告知 |
| Send、组织 / 集合、SignalR、服务器设置、账户 Passkey | 不支持，UI 隐藏 |

---

## 3. 双文件模型：本机工作副本 + 同步目标

### 3.1 文件角色

| 文件 | 位置 | 格式 | 作用 |
| --- | --- | --- | --- |
| 同步目标 | 用户选择的路径，可在网盘目录 | `KSL1` | 多设备共享的那一份；本设计中「网盘同步」只针对它 |
| 工作副本 `working.keysmith` | `app_data/local-vaults/{vaultId}/` | `KSL1` | 每次修改先原子写入这里；网盘不可用、进程被杀都不丢修改 |
| 基线 `base.keysmith` | 同上 | `KSL1` | 上次与同步目标一致时的内容，作为三路合并的共同祖先 |
| 增量日志 `journal/*.ksj` | iOS App Group 内 `local-vaults/{vaultId}/journal/` | `KSJ1` | 仅 iOS 自动填充扩展写入的待合并新增条目（第 3.7 节） |
| 恢复快照 | `app_data/snapshots/local-{vaultId}/` | `KSL1` | 合并或改密前自动保留最近 3 份，**不写入网盘目录** |

- `app_data`：桌面端为现有应用数据目录（macOS 为 `~/Library/Application Support/dev.keysmith.desktop/`）；iOS 为 App Group 共享容器（个人构建无 App Group 时用应用自身容器）。
- 三份 `KSL1` 文件都是完整加密库，磁盘上不存在明文副本。
- 同步目标若本身就在本机非同步目录，流程完全相同（推送永远成功而已）。

### 3.2 打开流程

1. `local_vault_inspect_header(path)`：只读文件头，识别 KDBX（提示走导入）、读取 `VaultId`、`Flags`、KDF 参数，校验 KDF 参数在允许范围内（第 5.4 节）。
2. 用户输入主密码（和密钥文件）→ 派生密钥 → 校验 `HeaderHMAC` → 校验全部块 → 解密解析。
3. 若本机已有该 `VaultId` 的工作副本：
   - 工作副本无待推送修改：用同步目标覆盖工作副本与基线。
   - 工作副本有待推送修改（上次推送失败）：以「基线 / 工作副本 / 同步目标」做三路合并，再推送。
4. 若本机没有：复制同步目标为工作副本与基线。
5. 读取完成后**立即关闭文件句柄**，不持有任何长期文件锁。

### 3.3 修改与推送流程

```mermaid
sequenceDiagram
    participant UI as UI 或 IPC 调用
    participant L as LocalBackend
    participant W as 工作副本
    participant B as 基线
    participant T as 同步目标

    UI->>L: 修改条目
    L->>L: 更新 WorkingSet 与 LocalVaultDocument
    L->>W: 原子写入（成功后才向调用方返回成功）
    L->>L: 标记 pending_push，合并 1.5 秒内的多次修改
    L->>T: 读取并计算 SHA-256
    alt 目标哈希等于 last_target_sha256
        L->>T: 原子写入工作副本内容
    else 目标已被其他设备更新
        L->>T: 解密目标（必要时请求新主密码）
        L->>L: 三路合并：基线 B、工作副本 L、目标 R
        L->>W: 写入合并结果
        L->>T: 原子写入合并结果
    end
    L->>B: 基线更新为刚写入目标的内容
    L->>L: 更新 last_target_sha256，清除 pending_push
    L-->>UI: 刷新状态，有冲突则提示
```

- **无需合并时的密文直传优化**：当检测到目标哈希等于 `last_target_sha256` 时，直接把已原子落盘的 `working.keysmith` 密文字节同步写入目标与 `base.keysmith`，避免重复压缩和 AES 加密，并保证三份文件 `SHA-256` 完全一致。
- 目标不可写（网盘离线、iOS 文件提供方暂不可用、OneDrive 短暂占用）：保留 `pending_push`，在窗口重新获得焦点、定时（60 秒）、文件变更事件或用户手动「立即同步」时重试。
- 每次重新加密写入都生成新的 `MasterSeed` 与 `EncryptionIV`；写入不涉及 Argon2（会话内持有 `Km`），对数百条目的库耗时在毫秒级。

### 3.4 写入原子性与竞态

**通用规则**：同目录写临时文件 → 刷盘 → 原子替换。临时文件名为 `.{原名}.{随机8位}.tmp`，权限 `0600`；启动时清理遗留的同名前缀临时文件。

| 平台 | 实现 |
| --- | --- |
| macOS / Linux | 写入后 `File::sync_all()` → `rename()` → 对父目录 `fsync` |
| macOS / iOS 的 iCloud Drive 或文件提供方目录 | 读写均包在 `NSFileCoordinator` 中（读用 `.withoutChanges`，写用 `.forReplacing`），避免与系统同步进程冲突 |
| Windows | `FlushFileBuffers` → `MoveFileExW(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)`；遇到共享冲突按 50 / 150 / 400 ms 退避重试 3 次 |

**推送竞态**：「读取目标哈希」与「rename 覆盖」之间，网盘客户端仍可能落地新版本。缓解措施：

1. rename 前**再计算一次目标哈希**，与合并时读到的值不一致就放弃本次写入，回到合并步骤（最多重试 3 次）。
2. 写入后回读目标并核对哈希。
3. 剩余的极小时间窗无法在文件系统层面消除，由第 3.5 节的冲突副本检测兜底。

### 3.5 冲突副本检测

网盘客户端在双方同时修改时，会把其中一份另存为冲突副本，例如 OneDrive 的 `vault-电脑名.keysmith`、iCloud 的 `vault 2.keysmith`、Dropbox 的 `vault (… conflicted copy …).keysmith`。命名规则因客户端而异，**检测不依赖文件名**：

1. 每次打开和推送后，扫描同步目标所在目录中扩展名为 `.keysmith` 的其他文件。
2. 只读文件头（不需要密码），找出 `VaultId` 与当前库相同的文件。
3. 发现后在同步状态处提示「发现 N 个冲突副本」，用户确认后：
   - 解密冲突副本（KDF 参数与盐相同则直接复用 `Km`，否则请求该副本的密码）；
   - 以两路合并（第 7.5 节）并入工作副本，再推送；
   - 将冲突副本移入系统回收站（不直接删除）。

### 3.6 外部变更检测

- 桌面端：监听同步目标**父目录**（网盘客户端通常以替换方式更新文件，直接监听文件会丢事件），800 ms 防抖后比对目标哈希；窗口重新获得焦点时也检查一次。
- iOS：主 App 回到前台时检查；配合 `NSFilePresenter` 接收文件变更通知。
- 发现目标已变化且本机无待推送修改：直接拉取（目标覆盖工作副本与基线）并刷新工作集。有待推送修改：走三路合并。

### 3.7 进程模型

**桌面端**：只有 Tauri 主进程读写本地库文件。CLI、浏览器扩展（NMH）、SSH Agent 通过现有 IPC socket 访问主进程中的会话，不直接打开文件。

**iOS**：主 App 与自动填充扩展是两个进程，规定如下：

| 进程 | 读 | 写 |
| --- | --- | --- |
| 主 App | 工作副本、同步目标 | 工作副本、基线、同步目标（唯一写入方） |
| 自动填充扩展 | 只读工作副本（经 `NSFileCoordinator`） | **不写任何 `KSL1` 文件**；新建登录项 / 注册 Passkey 时写一条 `KSJ1` 增量日志 |

- **强制执行顺序（防远端改密孤儿日志）**：主 App 每次启动、回到前台、解锁时，必须严格按两步走——**第一步**先用当前本机已持有的旧 `Km` 解密 `working.keysmith` 并消化应用 `journal/*.ksj` 中全部日志，应用成功并落盘后删除日志；**第二步**再去检查/比对同步目标并执行三路合并（此时即使触发远端已改主密码的 `needs_password` 状态，扩展刚写入的数据也已安全落入本机工作副本，绝不会因 `Km` 被替换而解不开旧日志）。
- Passkey 签名计数：现有实现中同步型 Passkey 的 `sign_count` 恒为 0，只有导入的计数大于 0 的凭据才递增。扩展中的断言**不回写**（包括 `lastUsedAt`），避免每次登录都改写文件。
- 限制（v1 接受）：在 iPhone 扩展里新建的条目，要等主 App 下次打开后才会推送到网盘、出现在其他设备上。
- 扩展内存上限较低（Apple 未公开具体数值，需真机验证，见第 13 节）：扩展只走生物识别缓存 `Km` 解锁（不跑 Argon2），且只读取正文 JSON、不加载附件（第 6.1 节）。

---

## 4. 容器格式

所有多字节整数均为**小端序**。

### 4.1 布局

```text
+--------------------------------------------------+
| 签名与版本（12 字节）                              |
|   Magic "KSVL" | Family "KSL1" | Major | Minor    |
+--------------------------------------------------+
| 外层 TLV 文件头 …                                  |
|   End：00 00 00 00 00                              |
+--------------------------------------------------+
| HeaderSHA256（32）| HeaderHMAC（32）               |
+--------------------------------------------------+
| 密文块 0..N-1：BlockHMAC（32）| Size（4）| Data    |
| 终止块：BlockHMAC（32）| Size = 0                  |
+--------------------------------------------------+   ← 必须恰好是 EOF
```

### 4.2 签名与版本（12 字节）

| 偏移 | 长度 | 字段 | 值 |
| --- | --- | --- | --- |
| 0 | 4 | Magic | ASCII `KSVL`（`4B 53 56 4C`） |
| 4 | 4 | Family | `KSL1`（`4B 53 4C 31`）为库文件；`KSJ1`（`4B 53 4A 31`）为增量日志 |
| 8 | 2 | Major | `uint16le`，v1 为 `1` |
| 10 | 2 | Minor | `uint16le`，1.0 为 `0` |

- 前 8 字节为 KDBX 签名（`03 D9 A2 9A 67 FB 4B B5`，或 KDBX 1.x / 2.x 旧签名）时，返回专门的错误码 `KdbxDetected`，UI 引导走导入。
- Magic 或 Family 不符：拒绝。`Major > 1`：拒绝并提示升级。`Major == 1` 且 `Minor > 0`：按第 8 节规则读写。

### 4.3 外层 TLV 文件头

```text
uint8      type      // 0x00 = End；bit 7（0x80）= 关键字段
uint32le   length
bytes      value
```

- **大小上限**：单字段 `length ≤ 16 KiB`；整个外层头（从偏移 0 到 End）`≤ 64 KiB`，超出直接拒绝（在 KDF 之前检查）。
- **关键位**：`type & 0x80 != 0` 的字段若不认识必须拒绝打开；不带关键位的未知字段可忽略，且**重写文件时丢弃**（外层头不得承载需要保留的状态）。
- v1 定义的字段都不带关键位，因为 v1 读取方全部认识；关键位供以后扩展使用。
- `HeaderBytes` = 文件偏移 0 到 End 字段最后一个字节（含 End 的 5 字节）。

| type | 名称 | 值 | 说明 |
| --- | --- | --- | --- |
| `0x00` | End | 空 | |
| `0x01` | Cipher | 16 字节 UUID | v1 仅允许 AES-256-CBC：`6a2b0e8e-8c5a-4f0b-9c3d-2e714a9f10c1` |
| `0x02` | Compression | `uint32le` | `0` 不压缩，`1` gzip（默认） |
| `0x03` | MasterSeed | 32 字节 | 每次写入重新随机生成 |
| `0x04` | EncryptionIV | 16 字节 | 每次写入重新随机生成 |
| `0x05` | KdfParams | KDF 字典 | 第 5.4 节 |
| `0x06` | Flags | `uint32le` | bit 0：必须提供密钥文件；其余位必须为 0 |
| `0x07` | VaultId | 16 字节 UUID | 创建时生成，终身不变；用于工作副本目录、冲突副本识别、生物识别键名；不是密钥材料 |

> v1 草案中的外层 `0x08 Revision` 已删除：它会在明文中暴露保存次数，且内层 JSON 已有 `revision`。

### 4.4 头部校验与分块密文

- `HeaderSHA256 = SHA-256(HeaderBytes)`：仅用于不解密时的快速一致性对比，**不单独作为认证依据**（解锁时须同时校验通过，详见第 5.6 节）。
- `HeaderHMAC = HMAC-SHA256(Kheader, HeaderBytes)`。
- 密文按 `1 MiB`（`1,048,576` 字节，恰好为 AES 16 字节块大小的整数倍）切块，每块 `BlockHMAC(32) || Size(uint32le) || Ciphertext`：
  - **除最后一块非空密文外，前面所有非空密文块的 `Size` 必须严格等于 `1,048,576` 字节**；
  - 仅最后一块非空密文可短于 `1 MiB`（且大于 `0`），所有非空块总密文字节数必须为 `16` 的倍数；
  - 该约束保证流式读取可以跨块连续做 AES-CBC 解密，无需半块边界缓存。
  - 块数上限由第 6.6 节的总大小上限决定。
- 必须写一个 `Size = 0` 的终止块（仍带 `BlockHMAC`）。终止块之后**不允许任何字节**（包括 0 填充）；缺少终止块或其后还有数据，一律视为损坏或篡改。

### 4.5 明文可见的元数据

未解锁时，外部能看到且只能看到：文件大小、修改时间、`VaultId`（可用于判断两个文件是否同一个库）、是否需要密钥文件、KDF 参数、加密与压缩算法标识。条目数、标题、网址、附件名、Vault 名称都不可见。

---

## 5. 密码学

### 5.1 依赖

复用 [Cargo.toml](file:///Users/cherry/Code/Keysmith/crates/keysmith-core/Cargo.toml) 中已有的 `argon2`、`aes`、`cbc`、`hmac`、`hkdf`、`sha2`、`subtle`、`rand`、`zeroize`；新增 `flate2`（gzip）与 `unicode-normalization`（主密码 NFC）。

> 曾考虑每块改用 AEAD（XChaCha20-Poly1305）。由于每次写入都会用新的 `MasterSeed` 派生新密钥，AEAD 更简洁；但 CBC + HMAC 已在依赖中且足够安全，v1 维持 CBC + HMAC。未来如更换，分配新的 Cipher UUID 并升 major。

### 5.2 组合密钥

```text
P  = UTF-8( NFC(master_password) )      // 不 trim，不改大小写
Kp = SHA-256(P)
C  = SHA-256(Kp)                         // 仅密码
C  = SHA-256(Kp || F)                    // 密码 + 密钥文件（F 为 32 字节）
```

- **必须做 NFC 规范化**：macOS / iOS / Windows 输入法对带声调字母、部分 CJK 兼容字符可能产生不同的 Unicode 序列，不规范化会出现「同一个密码在另一台设备上打不开」。现有云模式代码没有做规范化（与 Bitwarden 保持一致），本地库是新格式，必须在生成第一个文件前定下来，之后不能再改。
- 不混入邮箱，与云模式 `derive_master_key(..., email)` 路径完全分开。
- `Flags.bit0 = 1` 而未提供密钥文件：在派生前直接报错，不得降级为仅密码尝试。

### 5.3 密钥文件解析

按顺序匹配，命中即停（流式读取，不整文件载入内存）：

1. 恰好 32 字节：原样作为 `F`。
2. KeePass XML 密钥文件：
   - v1.0：`<Key><Data>` 为 Base64，解码后须为 32 字节。
   - v2.0：`<Data Hash="…">` 为十六进制（去掉空白后 64 个字符），解码为 `F`；校验 `SHA-256(F)` 前 4 字节等于 `Hash`，不符则拒绝。
3. 去掉空白后恰好 64 个十六进制字符：解码为 `F`。
4. 其他任意文件：`F = SHA-256(文件全部字节)`。

创建库时提供「生成密钥文件」选项，生成 KeePass XML v2.0 格式（便于用户在 KeePass 生态中复用）。

### 5.4 KDF 参数与上限

字典编码：

```text
uint16le  dictVersion = 1
重复：uint8 valueType（0x04 uint32 / 0x08 uint64 / 0x42 bytes）
      uint32le nameLen | utf8 name | uint32le valueLen | bytes value
uint8     0x00
```

| 键 | 类型 | 默认 | 允许范围（打开时校验，超出拒绝） |
| --- | --- | --- | --- |
| `$UUID` | bytes(16) | Argon2id：`ef858c72-7a2f-4d6d-9e3b-1a470c5b8290` | 仅此值 |
| `S` | bytes(32) | 随机 | 长度 16–64 |
| `I` | uint32 | `3` | 1–32 |
| `M` | uint32（MiB） | `64` | 16–1024 |
| `P` | uint32 | `4` | 1–16 |
| `V` | uint32 | `19` | 仅 `19` |

- **必须设上限的原因**：KDF 在 `HeaderHMAC` 校验**之前**运行，攻击者或损坏文件可以把参数改大，让设备在认证前就卡死或内存耗尽。
- iOS 主 App 打开 `M > 256` 的库时先提示确认；自动填充扩展不运行 Argon2（第 3.7 节）。
- `Km = Argon2id(password = C, salt = S, t = I, m = M × 1024 KiB, p = P, len = 32)`，入口为新函数 `derive_local_transformed_key`。
- 修改主密码或密钥文件时**必须重新生成盐 `S`**；用户调高 KDF 参数时也重新生成。

### 5.5 工作密钥分流

```text
PRK     = HKDF-Extract<SHA-512>(salt = MasterSeed, ikm = Km)
Kenc    = HKDF-Expand(PRK, "keysmith.local.v1.enc",        32)
Kheader = HKDF-Expand(PRK, "keysmith.local.v1.header-mac", 32)
Kblock  = HKDF-Expand(PRK, "keysmith.local.v1.block-mac",  32)
```

### 5.6 认证与解密顺序

1. 检查外层头大小与 KDF 参数范围 → 派生 `Km` → 派生三把工作密钥。
2. 校验头部完整性：先校 `HeaderSHA256 == SHA-256(HeaderBytes)`，再用 `subtle::ConstantTimeEq` 校验 `HeaderHMAC`；任一项失败立即停止，绝不进入块校验与解密（统一提示「密码 / 密钥文件错误或文件损坏」，避免区分两项泄露预言信息）。
3. 逐块校验：
   `BlockHMAC_i = HMAC-SHA256(Kblock, "KSB1" || uint64le(i) || uint32le(Size) || Ciphertext_i)`
   同时校验非末块长度等于 `1 MiB`、块序号连续、遇到 `Size = 0` 时恰到达 `EOF`。块序号参与计算，可防止块重排、替换与截断。
4. **只把已通过校验的块送入 AES-256-CBC 解密**，再送入 gzip 解压（流式）。
5. 解压总量上限 `256 MiB`，超出立即中止。
6. **内/外层 `VaultId` 一致性校验**：解析出 `BodyJSON`（或 `KSJ1` 日志）后，必须校验文档内的 `vaultId` 与外层头 `0x07 VaultId`（日志则为当前工作库 `VaultId`）完全一致；不匹配立即拒绝（错误码 `VaultIdMismatch`），防止同密码不同库之间误混文件内容。

写入时：内层字节流 → gzip → AES-256-CBC（PKCS#7）整段加密 → 按 1 MiB 切块并计算块 MAC → 写终止块。

### 5.7 生物识别

- 复用 [BiometricKeyStore](file:///Users/cherry/Code/Keysmith/crates/keysmith-core/src/traits.rs#L12-L43)，键名为 `local:{vaultIdHex}`，存 32 字节 `Km`。
- 由于每次写入只换 `MasterSeed` 不换 `Km`，缓存的 `Km` 在其他设备写入后依然可用；只有主密码、密钥文件或盐变化后才会失效。
- 失效时（`HeaderHMAC` 校验失败）：提示「主密码可能已在其他设备上修改，请输入主密码」，成功后自动刷新缓存。
- 本机改主密码 / 密钥文件 / KDF 参数：刷新缓存；关闭生物识别：删除缓存；超过 `biometric_max_days` 未用主密码解锁：要求主密码。
- **实现注意**：`BiometricKeyStore` 的注释写的是存 64 字节 `UserSymmetricKey`，而 `UserSymmetricKey::from_bytes` 强制要求 64 字节。本地库路径不得经过 `UserSymmetricKey::from_bytes`，应使用独立的 32 字节类型。macOS / Windows 实现中未见长度检查；iOS `AppleBiometricKeyStore` 与 Linux 实现需在实现时逐一确认不假设 64 字节。

---

## 6. 内层数据

### 6.1 内层布局

解密、解压后的字节流：

```text
InnerHeader（TLV，仅元数据） || BodyJSON（UTF-8，长度由 BodyLength 给出） || AttachmentSection（记录序列）
```

把附件放在正文**之后**，读取方只需要条目时（例如 iOS 自动填充扩展、本地只读预览）可以在读完 `BodyJSON` 后停止：此时已读取的块都已通过块 MAC 校验，内容可信，后续块不再解密、不进内存。完整打开（主 App、桌面端）仍校验到终止块。

> **安全边界限制**：这种「读完正文即截断停止」的模式**仅允许用于已经本机校验落盘的 `working.keysmith`（或只读预览）**；首次打开未知文件、校验/合并外部同步目标文件及任何写入前读取，**必须全量校验至 `Size = 0` 终止块且确认到达 EOF**，严禁跳过尾部完整性验证。

### 6.2 InnerHeader

TLV 编码同外层（关键位规则相同）：

| type | 名称 | 值 |
| --- | --- | --- |
| `0x00` | End | 空 |
| `0x01` | InnerSchema | `"keysmith.local.inner.v1"`（日志文件为 `"keysmith.local.journal.v1"`） |
| `0x02` | BodyLength | `uint64le`，`BodyJSON` 字节数 |

### 6.3 AttachmentSection

由若干条记录组成，每条：

```text
uint8      recordType      // 0x01 = Attachment；关键位规则同 TLV
uint32le   recordLength    // 后续字段总长度
--- recordType 0x01 ---
uint32le   attachmentIdLen | utf8 attachmentId
uint32le   itemIdLen       | utf8 itemId
uint32le   fileNameLen     | utf8 fileName
uint64le   createdAtUnixMs
uint64le   dataLen         | bytes data
```

- ID 使用变长 UTF-8 字符串，兼容从 1PUX / Bitwarden 导入的非 UUID 形式 ID。
- 同一 `attachmentId` 不得重复。
- 正文中 `attachments` 只保存元数据（`id`、`fileName`、`size`、`sizeName`、`hasLocalData: true`），不得把附件 Base64 写进 JSON。
- 保存时按引用回收：只保留 `items` 与 `itemHistory` 仍引用的附件。
- 未知 `recordType`（不带关键位）原样保留并写回。

### 6.4 BodyJSON（`LocalVaultDocument`）

```json
{
  "schema": "keysmith.local.inner.v1",
  "vaultId": "7f3c2d8a-4e11-4b90-8c5f-22a1b4c8d9e0",
  "name": "我的密码库",
  "nameUpdatedAt": "2026-11-29T02:00:00.000Z",
  "createdAt": "2026-11-29T02:00:00.000Z",
  "updatedAt": "2026-11-29T11:50:00.000Z",
  "revision": 12,
  "vaults": [
    {
      "id": "personal",
      "name": "个人",
      "icon": "user",
      "color": "#0572EC",
      "isDefault": true,
      "travelSafe": true,
      "createdAt": "2026-11-29T02:00:00.000Z",
      "updatedAt": "2026-11-29T02:00:00.000Z"
    }
  ],
  "items": [],
  "deletedItems": [{ "id": "item-x", "deletedAt": "2026-11-28T01:15:00.000Z" }],
  "deletedVaults": [{ "id": "vault-y", "deletedAt": "2026-11-28T00:30:00.000Z" }],
  "itemHistory": [
    {
      "itemId": "item-1",
      "savedAt": "2026-11-29T10:20:00.000Z",
      "reason": "edit",
      "deviceLabel": "Cherry 的 MacBook",
      "item": {}
    }
  ],
  "generatorHistory": [],
  "settings": {
    "autoLockMinutes": 15,
    "clipboardClearSeconds": 30,
    "trashAutoPurgeDays": 30,
    "historyKeepPerItem": 10,
    "settingsUpdatedAt": "2026-11-29T02:00:00.000Z"
  }
}
```

字段说明：

- **时间格式**：写入一律用 UTC、毫秒精度、`Z` 结尾（如 `2026-11-29T11:50:00.000Z`）。读取时必须用 `chrono` 解析后再比较，**禁止按字符串比较**；无法解析的时间视为 Unix 纪元 0。
- **`vaults`**：持久化使用新结构 `LocalVaultRecord { id, name, icon, color, isDefault, travelSafe, createdAt, updatedAt }`。运行时再转换成现有 `Vault`：`item_count` 为派生值，`is_organization` 恒为 `false`，均不写入文件。`personal` 为默认库，不可删除、不可重命名。
- **`items`**：`ItemDetail` 原样序列化（含 `keysmith.item.v1` 的全部字段）。软删除（回收站）的条目保留在 `items` 中并带 `deletedAt`，由 `trashAutoPurgeDays` 到期清理为硬删除。
- **`deletedItems` / `deletedVaults`**：硬删除墓碑，只存 `id` 与 `deletedAt`。仅用于没有共同基线的两路合并（第 7.5 节），保留 180 天后清理。
- **`itemHistory`**：`reason` 为 `"edit"` 或 `"sync_conflict"`；`deviceLabel` 记录产生该版本的设备名，便于用户在冲突时辨认。每个条目最多保留 `historyKeepPerItem` 份 `edit` 与 `historyKeepPerItem` 份 `sync_conflict`（分别计数，冲突版本不会被普通编辑挤掉）。
- **`generatorHistory`**：沿用现有 `GeneratorHistoryEntry` 与条数上限；锁定时从内存清除。
- **`settings`**：只放跟着库走的安全偏好。快捷键、窗口、毛玻璃、网站图标开关等机器相关设置不得写入。
- **禁止出现**：`serverUrl`、`accessToken`、`refreshToken`、组织密钥、`CipherDto`、Send。
- **未知字段保留**：
  - 顶层、`LocalVaultRecord`、`settings`：使用 `#[serde(flatten)] extra: BTreeMap<String, Value>`，读入后原样写回。
  - 条目层：现有 `ItemPayload` 没有扩展字段容器。建议为 `ItemPayload` 增加 `#[serde(flatten, default, skip_serializing_if = "Map::is_empty")] extra`。该结构与云模式共用，改动需同时验证云端 `keysmith.item.v1` 的编解码测试；在此之前，条目层未知字段会在旧版本写入时丢失。

### 6.5 增量日志（`KSJ1`）

- 容器与 `KSL1` 完全相同，仅 Family 为 `KSJ1`；外层头的 `KdfParams` 与 `VaultId` 复制自当前工作副本，因此持有 `Km` 即可加解密（每份日志有自己的 `MasterSeed`，密钥互不相同）。
- 正文：

```json
{
  "schema": "keysmith.local.journal.v1",
  "vaultId": "7f3c2d8a-4e11-4b90-8c5f-22a1b4c8d9e0",
  "createdAt": "2026-11-29T12:00:00.000Z",
  "deviceLabel": "Cherry 的 iPhone",
  "ops": [{ "op": "upsert_item", "item": {} }]
}
```

- v1 只支持 `upsert_item`（扩展里新建登录项、注册 Passkey 后写入条目）。
- 文件名 `{createdAtUnixMs}-{随机}.ksj`，按时间顺序应用；应用失败的日志保留并提示，不静默丢弃。

### 6.6 容量上限

| 项目 | 上限 | 超出时 |
| --- | --- | --- |
| 外层头总大小 / 单字段 | 64 KiB / 16 KiB | 拒绝打开 |
| 解压后内层总大小 | 256 MiB | 拒绝打开 |
| `BodyJSON` | 64 MiB | 拒绝打开 |
| 单个附件 | 32 MiB | 拒绝添加 |
| 附件总量 | 超过 50 MiB 提示（每次保存都会整文件重新上传）；200 MiB 拒绝继续添加 | 提示 / 拒绝 |

---

## 7. 合并算法

### 7.1 输入与原则

- 三路合并输入：基线 `B`（`base.keysmith`）、本机 `L`（工作副本）、远端 `R`（同步目标）。
- 判断「谁改了」只看语义内容是否与 `B` 相同，**不看时间**。比较前应忽略仅 `updatedAt` 自身变化，并对无序集合（如 `tags` / 映射键）做规范化比较，避免良性序列化差异触发假冲突。时间戳只在双方都改了同一对象时用来决定哪个版本作为当前版本，被替换的版本完整进入历史。因此设备时钟不准最多影响「谁显示在前面」，不会造成数据丢失或误删。
- 合并结果确定：同样的 `B` / `L` / `R` 在任何设备上得到同样的结果（时间相同时按 `deviceLabel`，再按内容的 SHA-256 排序决定）。

### 7.2 条目三路合并

记 `inB` / `inL` / `inR` 为条目是否存在（含软删除的条目，软删除只是 `deletedAt` 字段的变化），`chL = (L ≠ B)`，`chR = (R ≠ B)`：

| 情况 | 结果 |
| --- | --- |
| 三方都有，`chL` 与 `chR` 均为假 | 保留 |
| 三方都有，仅 `chL` | 用 `L` |
| 三方都有，仅 `chR` | 用 `R` |
| 三方都有，`chL` 与 `chR` 均为真，且 `L == R` | 用 `L` |
| 三方都有，一方仅变更 `deletedAt`（移入回收站），另一方实质修改了内容字段 | **编辑优先于软删除**：以修改内容的一方为当前版本且 `deletedAt = None`（保留有效态），记录冲突通知 |
| 三方都有，`chL` 与 `chR` 均为真，且 `L ≠ R`（不属于上一条情形） | **冲突**：`updatedAt` 较新者为当前版本；另一个版本以 `reason = "sync_conflict"` 写入 `itemHistory`；冲突计数加一 |
| `B` 有，`L` 无（本机硬删除），`R` 未改 | 删除 |
| `B` 有，`L` 无，`R` 已改 | 保留 `R`（修改优先于删除），提示用户 |
| `B` 有，`R` 无（远端硬删除），`L` 未改 | 删除 |
| `B` 有，`R` 无，`L` 已改 | 保留 `L`，提示用户 |
| `B` 有，`L` 与 `R` 都无 | 删除 |
| `B` 无，仅 `L` 或仅 `R` 有 | 新增 |
| `B` 无，`L` 与 `R` 都有（同 ID 分别新建，极少见） | 按「双方都改」处理 |

- 合并后条目所在的 Vault 已被删除时，改归 `personal`。
- 硬删除时同时写入 `deletedItems` 墓碑（供以后可能的两路合并使用）。

### 7.3 Vault、库名与设置

- **Vault**：与条目相同的三路规则；双方都改时按 `updatedAt` 选当前版本（Vault 只有元数据，不保留历史）。`personal` 永不删除。
- **库名 `name`**：三路比较，双方都改时取 `nameUpdatedAt` 较新者。
- **`settings`**：逐字段三路比较，双方都改同一字段时取 `settingsUpdatedAt` 较新的一方。

### 7.4 历史、生成器记录与附件

- **`itemHistory`**：`L` 与 `R` 的历史取并集，按 `(itemId, savedAt, 条目内容 SHA-256)` 去重，再按第 6.4 节的保留数量裁剪。
- **`generatorHistory`**：按 `id` 取并集，按 `createdAt` 排序后按现有上限裁剪。
- **附件**：按 `attachmentId` 取并集，合并完成后按引用回收。
- **墓碑**：按 `id` 取并集，同一 `id` 取较晚的 `deletedAt`。

### 7.5 两路合并（无共同基线）

用于合并冲突副本、本机基线丢失或损坏、或用户显式把另一个同 `VaultId` 的文件并入：

- 只在一侧存在的条目：若另一侧墓碑的 `deletedAt` 不早于该条目 `updatedAt`，视为已删除；否则保留。
- 两侧都有且内容不同：按冲突处理（`updatedAt` 较新者为当前版本，另一份写入 `sync_conflict` 历史）。
- 两路合并依赖时间戳与墓碑，存在时钟误差风险；超过 180 天被清理的墓碑无法阻止旧条目「复活」。这是两路合并的固有限制，UI 应在合并后列出变动条目供用户确认。

### 7.6 远端改过主密码

- 用当前 `Km` 校验远端 `HeaderHMAC` 失败时，状态变为 `needs_password`，**不覆盖远端**，工作副本继续保存本机修改。
- **崩溃安全的合并与换密顺序**：
  1. 先用本机当前旧 `Km` 在内存中解开本地 `working.keysmith`（`L`）与 `base.keysmith`（`B`）（此时如仍有未应用的 iOS 增量日志应已按第 3.7 节提前合入 `L`）。
  2. 用用户输入的新主密码（和密钥文件）解开同步目标（`R`），得到远端文档与新 `Km'` / 新 KDF 参数 / 新盐。
  3. 在内存中执行三路合并。
  4. 使用新 `Km'` 与新 KDF 参数重加密合并结果，**按 `同步目标 → 工作副本 → 基线` 的顺序依次原子替换落盘**（写目标前同样核对目标哈希未被他人再次修改），最后再更新设备生物识别 Keychain 中的 `Km'`。这样中途任一步崩溃，磁盘上仍保有可解密的完整状态，绝不会损坏数据。

### 7.7 冲突提示

- 合并产生冲突时，同步状态显示「已合并，N 个条目有冲突版本」，点击列出这些条目。
- 条目详情的历史版本中，冲突版本带「同步冲突 · 来自 {deviceLabel}」标记，可查看差异、一键恢复为当前版本。

---

## 8. 版本兼容

| 变化类型 | 版本处理 | 旧版本行为 |
| --- | --- | --- |
| 新增可选外层头字段（不带关键位） | Minor + 1 | 忽略；重写时丢弃（外层头不承载状态） |
| 新增可选 JSON 字段 | Minor + 1 | 通过 `extra` 原样保留并写回（条目层见第 6.4 节说明） |
| 新增可选附件区记录类型 | Minor + 1 | 原样保留并写回 |
| 新增关键字段 / 关键记录 | Minor + 1，且带关键位 | 拒绝打开 |
| 更换加密算法、内层 schema、块布局、KDF 算法 | Major + 1 | 拒绝打开并提示升级 |
| 新增压缩算法 | 新的 Compression 值 | 不认识则拒绝打开 |

- 高 Minor 文件在旧版本上**可以正常读写**，只要不含关键字段。
- 写入方只写入自己认识的外层头字段，并保持文件原有的 Minor 不降低。

---

## 9. Rust 模块与接口

### 9.1 模块

```text
crates/keysmith-core/src/
├── session/            // Phase 0：拆出 WorkingSet / VaultBackend / CloudBackend
└── local_vault/
    ├── mod.rs          // LocalBackend、会话粘合、对外接口
    ├── format.rs       // 签名、TLV、块 MAC 流（KSL1 / KSJ1 共用）
    ├── crypto.rs       // NFC、组合密钥、密钥文件、Argon2id 上限校验、HKDF、AES-CBC、gzip
    ├── schema.rs       // LocalVaultDocument、LocalVaultRecord、墓碑、历史、日志
    ├── merge.rs        // 三路 / 两路合并（纯函数，不做 IO）
    ├── sync.rs         // 工作副本 / 基线 / 目标的推送、拉取、竞态重试、冲突副本扫描
    └── io.rs           // 平台原子写、哈希、快照（平台协调钩子由宿主注入）
```

- `merge.rs` 保持纯函数（输入三份文档，输出合并结果与冲突列表），便于穷举测试。
- iOS 的 `NSFileCoordinator`、书签解析由 Swift 侧实现，通过 `keysmith-ffi` 回调注入 `io.rs`。

### 9.2 新增接口（Tauri 命令与 `keysmith-ffi` 同名）

| 接口 | 说明 |
| --- | --- |
| `local_vault_inspect_header(path)` | 无需密码：识别 KDBX、读取 `VaultId` / 是否需要密钥文件 / KDF 参数 / 是否在允许范围 |
| `local_vault_create(input)` | `path`、`name`、主密码、可选密钥文件或「生成密钥文件」、可选 KDF 参数 |
| `local_vault_open(input)` | `path` 或书签、主密码、可选密钥文件 |
| `local_vault_unlock_biometric(vault_id)` | 使用缓存 `Km` 解锁 |
| `local_vault_change_credentials(input)` | 改主密码 / 密钥文件 / KDF 参数（强制换盐） |
| `local_vault_sync_now()` | 立即推送或拉取，返回 `{ merged, conflict_count, conflict_copies, state }` |
| `local_vault_merge_conflict_copies(paths)` | 合并检测到的冲突副本 |
| `local_vault_set_target(path)` | 更换同步目标（另存为 / 移动到网盘目录） |
| `local_vault_apply_journal()` | iOS 主 App 应用扩展写入的增量日志 |
| `local_vault_list_profiles()` / `local_vault_remove_profile(vault_id)` | 本机最近列表；移除只删本机记录、工作副本与生物识别缓存，不删同步目标 |

现有条目、Vault、搜索、Watchtower、TOTP、Passkey、SSH、生成器接口签名不变。

### 9.3 冻结的跨端 DTO 与错误码契约（Swarm 并行开发基准）

为使 Rust Core、桌面端 TypeScript 与 iOS Swift 能在后续 Swarm 波次中**零阻塞并行开发**，所有跨越 IPC / FFI 边界的类型在 Wave 0 即完成锁定（Rust `serde(rename_all = "camelCase")`，枚举默认 `snake_case`，与 [domain.ts](file:///Users/cherry/Code/Keysmith/apps/desktop/src/types/domain.ts) / `CoreModels.swift` 严格一致）：

```typescript
// 1. 会话与同步状态枚举
export type AccountMode = 'cloud' | 'local';

export type LocalSyncState =
  | 'synced'
  | 'pending'
  | 'conflict_copies_found'
  | 'target_unavailable'
  | 'needs_password';

export interface LocalSessionInfo {
  vaultId: string;            // 32 位小写 hex（无连字符）
  displayName: string;
  targetPath: string;
  requiresKeyFile: boolean;
  revision: number;
  syncState: LocalSyncState;
  lastPushedAt?: string;      // UTC RFC 3339
  conflictCopyCount: number;
  readOnlyHigherMinor: boolean;
}

// 2. 无密码探测头部结果与错误码
export interface LocalVaultKdfInfo {
  algorithm: 'argon2id';
  iterations: number;         // I
  memoryMib: number;          // M
  parallelism: number;        // P
  withinLimits: boolean;
}

export interface LocalVaultHeaderInfo {
  vaultId: string;
  formatMajor: number;
  formatMinor: number;
  compression: 'none' | 'gzip';
  requiresKeyFile: boolean;
  kdfParams: LocalVaultKdfInfo;
}

// 统一错误码前缀 / FFI 变体（供前端引导对应交互）
export type LocalVaultErrorCode =
  | 'KdbxDetected'                  // 识别到 KeePass 文件 -> 引导走导入
  | 'UnsupportedMajorVersion'       // Major > 1 -> 提示升级 Keysmith
  | 'KdfLimitsExceeded'             // KDF 参数超安全上限 -> 拒绝或 iOS 显式确认
  | 'KeyFileRequired'               // Flags bit 0 置位但未选密钥文件
  | 'InvalidCredentialsOrCorrupted' // HeaderSHA256 / HeaderHMAC / BlockHMAC 失败
  | 'VaultIdMismatch';              // 内外层 VaultId 或 KSJ1 与当前库不一致

// 3. 本地库操作输入/输出 DTO
export interface LocalVaultCreateInput {
  targetPath: string;
  name: string;
  masterPassword: string;
  keyFilePath?: string;
  generateKeyFilePath?: string;
  kdfIterations?: number;
  kdfMemoryMib?: number;
  kdfParallelism?: number;
}

export interface LocalVaultOpenInput {
  targetPath: string;
  masterPassword: string;
  keyFilePath?: string;
  keyFileBytesBase64?: string;      // 兼容 iOS Security-Scoped 选文件后直接传字节
  targetBookmarkBase64?: string;    // iOS/macOS 沙盒书签
}

export interface LocalVaultChangeCredentialsInput {
  oldMasterPassword: string;
  oldKeyFilePath?: string;
  newMasterPassword: string;
  newKeyFilePath?: string;
  kdfIterations?: number;
  kdfMemoryMib?: number;
  kdfParallelism?: number;
}

export interface LocalSyncResult {
  merged: boolean;
  conflictCount: number;
  conflictCopies: string[];
  revision: number;
  syncState: LocalSyncState;
}
```

---

## 10. 互操作、迁移与配套

### 10.1 迁移矩阵

| 方向 | 方式 |
| --- | --- |
| `.kdbx` → 本地库 | 打开时识别 KDBX 魔数后引导导入；映射 Title / UserName / Password / URL / Notes / Tags / TOTP / 附件 / 历史，以及 KeePassXC 的 `KPEX_PASSKEY_*` 字段 |
| 本地库 → `.kdbx` | 显式导出；无法用 KeePass 结构表达的字段（多分组、字段类型、匹配规则等）在导出报告中列出 |
| `.1pux` / Bitwarden JSON / CSV → 本地库 | 复用现有 `parse_import_payload_with_auth` |
| 云账户 ↔ 本地库 | 显式「导出到新本地库」或「导入到云账户」，禁止后台自动合并 |
| 本地库 → 备份 | 继续支持 `keysmith.export.v1` 加密 JSON |

### 10.2 文件关联

| 平台 | 注册内容 |
| --- | --- |
| macOS / iOS | 导出 UTType `dev.keysmith.vault`（遵循 `public.data`），扩展名 `keysmith`；双击或「用 Keysmith 打开」进入解锁流程 |
| Windows | 安装包注册 `.keysmith` 文件类型 |
| Linux | `.desktop` 中声明 MIME `application/vnd.keysmith.vault` |

### 10.3 Emergency Kit

现有 `EmergencyKitInput` 字段为 `email` / `display_name` / `server_url` / `kdf_label` / `account_id`，面向云账户。新增本地库版本，内容包括：库名、`VaultId`、创建时间、同步目标位置、是否需要密钥文件、密钥文件备份提醒、主密码书写栏。创建本地库后引导用户导出。

---

## 11. 安全与测试

### 11.1 威胁与对策

| 威胁 | 对策 |
| --- | --- |
| 离线暴力破解 | Argon2id（默认 64 MiB / 3 次 / 并行 4）+ 可选密钥文件；KDF 参数受 `HeaderHMAC` 保护，无法偷偷降低 |
| 构造恶意文件消耗资源 | 外层头大小、KDF 参数、解压总量、`BodyJSON` 大小均有上限，且在相应昂贵操作前检查 |
| 篡改、截断、块重排 | `HeaderHMAC`；块 MAC 含序号；强制终止块且其后不得有数据；校验通过前不解密、不解压 |
| 内存残留 | `Kp`、`F`、`C`、`Km`、三把工作密钥使用 `Zeroizing`；锁定时清除工作集；日志与错误信息中不输出任何密钥或明文 |
| 多设备覆盖丢数据 | 双文件模型 + 三路合并 + 冲突版本入历史 + 冲突副本检测 + 推送前后哈希复核 |
| 进程崩溃 | 修改先原子写入工作副本；任何文件在任何时刻都是完整旧版本或完整新版本 |
| 隐私外联 | 本地模式默认关闭网站图标；HIBP 只能手动触发 |

### 11.2 测试清单

**格式与密码学**
- 空库、500 条目 + 附件：往返读写内容完全一致。
- 错误主密码、缺少必需密钥文件、错误密钥文件：都在 `HeaderHMAC` 处拒绝。
- 篡改 Magic / 版本 / KDF 参数 / `HeaderSHA256` / `HeaderHMAC` / 任一密文字节；交换两块顺序；截断到半块；删除终止块；终止块后追加 1 个 `0x00`：全部拒绝。
- KDF 参数超范围（`M = 4096`、`I = 1000`）：在运行 Argon2 前拒绝。
- 解压后超过 256 MiB 的载荷：安全拒绝，无内存暴涨。
- 密钥文件：32 字节原始、64 位十六进制（含换行空白）、KeePass XML v1.0、XML v2.0（含 `Hash` 不符拦截）、任意大文件。
- NFC：用 NFD 与 NFC 两种形式输入同一个带声调字母的密码，均能解锁。
- 改主密码 / 密钥文件后：盐、`MasterSeed`、`EncryptionIV` 均已更新；旧凭据无法解开新文件。
- 内外层 `VaultId` 不一致（含 `KSJ1` 与工作库 `VaultId` 不匹配）：拒绝并返回 `VaultIdMismatch`。
- 只读正文模式：在读完 `BodyJSON` 后停止，不读取附件区；且验证仅在已校验的本机工作副本允许该模式。

**合并（`merge.rs` 纯函数穷举）**
- 第 7.2 节表格每一行一个用例。
- A 改条目 X、B 新增条目 Y：结果同时含 X 修改与 Y。
- A、B 同时修改 X：当前版本为较新者，另一份在 `itemHistory` 中且 `reason == "sync_conflict"`。
- A 仅软删除 X、B 修改了 X 的实质字段：保留未删除态并按 B 的修改更新，记录冲突通知。
- A 硬删除 Z、B 未动 Z：Z 被删除；A 硬删除 Z、B 修改了 Z：Z 保留并提示。
- A 删除 Vault V、B 在 V 中新增条目：条目改归 `personal`。
- 两台设备时钟相差 1 小时：三路合并结果不受影响。
- 同一组输入在不同顺序下多次合并：结果完全一致。

**同步与 IO**
- 推送前目标被替换：检测到哈希变化并重新合并，不覆盖对方修改。
- 目标不可写：修改保存在工作副本，`pending_push` 为真；恢复后自动推送。
- 写入中途杀进程：目标与工作副本都可正常打开。
- 同目录存在同 `VaultId` 的冲突副本：被检测并可合并。
- 远端改过主密码：进入 `needs_password`，不覆盖远端；输入新密码后合并成功。
- 旅行模式下保存：被隐藏的条目仍完整保留在文件中。
- KDBX 文件调用 `inspect_header` / `open`：返回 `KdbxDetected`。

**模糊测试与测试向量**
- 使用 `cargo-fuzz` 对外层头解析、KDF 字典、InnerHeader、附件记录、日志文件做模糊测试。
- 在 `crates/keysmith-core/tests/fixtures/local_vault/` 提交已知密码的测试向量文件，确保以后的版本都能读取 v1 文件。

---

## 12. 路线图与 Swarm 并行开发编排

### 12.1 分阶段交付里程碑

| 阶段 | 内容 | 完成标准 |
| --- | --- | --- |
| **Phase 0：Core 重构** | 拆出 `WorkingSet` / `VaultBackend` / `CloudBackend`；`session/` 多文件拆分；方法分类清单；C 类方法加守卫 | 云模式行为不变，现有测试全部通过 |
| **Phase 1：本地库核心** | `local_vault` 全部模块；`LocalBackend`；生物识别适配 | 第 11.2 节全部测试通过；模糊测试无崩溃 |
| **Phase 2：桌面端** | 新建 / 打开 / 解锁 / 改凭据；同步状态与冲突提示；冲突副本合并；文件关联；Emergency Kit；CLI、浏览器扩展、SSH Agent 验证 | 两台电脑通过同一网盘目录交替编辑无数据丢失 |
| **Phase 3：iOS / iPadOS** | 文件选择器 + 书签；App Group 工作副本；`NSFileCoordinator`；自动填充扩展只读 + `KSJ1` 日志 | iPhone 与 Mac 通过 iCloud Drive / OneDrive 交替编辑无数据丢失 |
| **Phase 4：KeePass 互通** | `.kdbx` 导入 / 导出与字段映射报告 | 从 KeePassXC 导入、导出后可被 KeePassXC 打开 |

### 12.2 Swarm 波次编排与文件所有权隔离

如使用多 Agent Swarm 并行开发，**必须按「波次 + 严格文件所有权边界」拆分**（同一波次内任意两个 Worker 绝不编辑同一文件，避免合并冲突与重复工作；上一波次通过全部测试门禁后再启动下一波次）：

| 波次 | 目标分支 | 并行度 & 工作区 | Worker 角色 | 独占文件范围（Ownership） | 门禁验收（Gate） |
| --- | --- | --- | --- | --- | --- |
| **Wave 0**（串行奠基） | `main` | 1 名（`inherit`） | `core-refactor` | `crates/keysmith-core/Cargo.toml`（加 `flate2`、`unicode-normalization`）、`src/session/{mod,working_set,backend,cloud_backend}.rs`、`src/domain/mod.rs`（冻结第 9.3 节 DTO）、`apps/desktop/src/types/domain.ts` | `cargo test --workspace` 全绿；`apps/desktop` 测试与构建全绿 |
| **Wave 1**（Core 并行引擎） | `main` | 3 名（`share`） | ① `lv-crypto-format`<br>② `lv-schema-merge`<br>③ `lv-io-sync` | ① `local_vault/{format,crypto}.rs` + 格式/加解密/向量测试<br>② `local_vault/{schema,merge}.rs` + 全量合并穷举测试<br>③ `local_vault/{io,sync}.rs` + 原子写/竞态/冲突副本测试 | 逐个合回并运行 `cargo test -p keysmith-core local_vault` 全绿 |
| **Wave 2**（集成 + 桌面端 + 互操作） | `main` | 4 名（`share` / 验证用 `inherit`） | ① `lv-backend-tauri`<br>② `lv-desktop-ui`<br>③ `lv-kdbx-interop`<br>④ `lv-qa-fuzz` | ① `local_vault/mod.rs`、`session/local_backend.rs`、`storage/mod.rs`、`importers/emergency_kit.rs`、`apps/desktop/src-tauri/`<br>② `apps/desktop/src/`（`tauriClient.ts`、`stores/`、`AuthScreen`、`LockScreen`、`SettingsModal`、`ItemDetailPane`、`i18n/*`）— 严格对照 Wave 0 冻结契约开发<br>③ `crates/keysmith-core/src/importers/kdbx.rs` + 导出模块<br>④ 端到端多目录同步模拟测试、`cargo-fuzz`、CLI / NMH / SSH Agent 回归 | `cargo test --workspace && cd apps/desktop && npx vitest run && npm run build` 全部通过 |
| **Wave 3**（iOS 对齐与并行） | `ios` | 先由协调者将已验收的 `main` 合入 `ios` 并重编 `KeysmithCore.xcframework`，再派 3 名（`share`） | ① `lv-ios-ffi`<br>② `lv-ios-app`<br>③ `lv-ios-autofill` | ① `crates/keysmith-ffi/`、`apps/ios/Shared/{CoreModels,KeysmithCoreAdapter,KeysmithStore}.swift`<br>② `apps/ios/KeysmithApp/`（文件选择器/书签、`NSFileCoordinator`、本地库 Auth/Lock/Settings/冲突 UI）<br>③ `apps/ios/KeysmithAutoFill/`（工作副本只读正文 + `KSJ1` 日志写入） | `xcodegen generate`、模拟器编译测试 + 真机归档通过，并逐项消掉第 13 节实测验证项 |

**Swarm 协调要点**：
- **第 0 条铁律**：Wave 0 完成之前不要启动桌面 UI 或 FFI Worker，确保所有 Worker 都基于同一个已编译通过的 `WorkingSet` / 冻结 DTO 契约开工。
- **跨仓库分支纪律**：桌面端与 Rust Core 开发集中在 `main`；**只有** Wave 2 全部通过门禁后，再切入 `ios` 分支合并 `main` 并启动 Wave 3，确保 `main` 始终不掺入未完善的苹果原生实验代码。
- **独立 Verifier 兜底**：每个波次收尾阶段安排只读 `inherit` 验证者实跑 Rust 测试、`vitest`、`tsc -b` 与端到端冲突合并用例，确认无遗漏再宣布波次完成。

---

## 13. 待验证事项

| 事项 | 验证方式 | 影响 |
| --- | --- | --- |
| iOS 自动填充扩展的实际内存上限 | 真机测试 500 / 2000 条目库的只读正文解析峰值内存 | 决定扩展可支持的最大库体积 |
| iOS / Linux 的 `BiometricKeyStore` 实现是否假设 64 字节 | 阅读实现并补测试 | 生物识别存 32 字节 `Km` 是否需要适配 |
| OneDrive、Google Drive（流式模式）、iCloud Drive（文件被移出本地时）对原子替换与占位文件的行为 | 三家客户端实测：替换写入、离线、文件未下载时打开 | 第 3.4 节重试策略与「目标不可用」状态 |
| 主流网盘冲突副本的实际命名与出现条件 | 实测双端同时写入 | 第 3.5 节扫描覆盖面（检测本身不依赖文件名） |
| `ItemPayload` 增加 `extra` 对云模式编解码的影响 | 运行现有 codec 与 core 测试 | 条目层未知字段能否前向保留 |
