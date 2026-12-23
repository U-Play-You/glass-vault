# GlassVault 安全修复记录

## 2026-12-23 · 修复 `MagpieRedactor.scrubURLOrText` 死循环与多 URL 参数漏脱敏

- **根因与修复**：[Core/MagpieRedactor.swift](Core/MagpieRedactor.swift) 中 `scrubURLOrText(_:)` 内层循环在遇到空格、换行、引号或 `<>` 时停止，而外层仅跳过 `&` / `#` / `?`，导致同一命令行参数同时包含 `"://"` 与 `?` / `#` 且其后紧跟上述分隔符时陷入死循环（进而堵死 `CLIVaultServer` 的 `ssh-ensure` 工作线程并占满 CPU）。现统一内外层停止/跳过集合 `isParamBoundary`（覆盖 `&`、`#`、`?`、空白、引号与 `<>`）并在末尾保底 `i = (paramEnd > i) ? paramEnd : (i + 1)`，同时顺带修复同一参数包含多段 URL 时第二个 `?api_key=...` 因未在 `?` 截断而漏脱敏的缺陷。
- **回归验证**：在 [Tests/GlassVaultTests.swift](Tests/GlassVaultTests.swift) `testAuditLogAndSanitizer` 中新增多行 Python SSH 命令防死循环用例与多 URL 查询参数脱敏用例（同步覆盖 `--file-tests` 与全量测试）。

## 2026-12-23 · 托管隔离 CLI 仓库（`/opt/vbrew`）与废除外部路径抓取/重绑

- **架构升级**：新增 [Agent/ManagedBrewStore.swift](Agent/ManagedBrewStore.swift) 与 [UI/ManagedBrewStoreView.swift](UI/ManagedBrewStoreView.swift)，将受管沙盒 CLI 统一收敛至独立只读前缀 `/opt/vbrew`（10 字节，满足 Apple Silicon Homebrew 7.x Tier-1 Bottle 重定位 13 字节上限），归隐藏非管理员专用账户 `brewvault:staff` 所有（`go-w`、清除 ACL、内部 `~/.homebrew/brew.env` 配置 `HOMEBREW_NO_SUDO=1`；所有写操作严格走单次 `sudo -H -u brewvault`，杜绝 `sudo brew` 与双重 `sudo`）。
- **内核级只读验证与 `#!` 解释器防回指**：`verifyIsolatedReadOnlyPrefix` / `verifyIsolatedReadOnlyExecutable` 逐级核查 `/`、`/opt`、`/opt/vbrew` 与真实/软链路径树（含 `access(W_OK) != 0` 与 `go-w`），并经 `verifyShebangInterpreterIsolation` 拦截指向用户可写路径的 `#!` 脚本解释器；`SeatbeltSandboxProfile` 对托管前缀仅追加 `(allow file-read-data (subpath ...))`，且 `buildIsolatedEnvironment` 针对隔离 CLI 收紧 `PATH` 剔除用户可写 `/opt/homebrew/bin`。
- **内嵌 PTY 实时日志与自动代理继承**：`ManagedBrewStoreRunner.runEmbedded` 在应用内通过 `openpty` + `POSIX_SPAWN_SETSID`（挂载控制终端 `/dev/tty`）流式运行并渲染经 ANSI/`\r` 净化的实时日志与停止控制，无需弹出 `Terminal.app`（支持 `pam_tid.so` Touch ID 及仅写 stdin 并即刻覆零的 `SecureKeyboardGuard` 密码弹窗兜底）；同时通过 `#!/bin/zsh -l` 加载用户 `~/.zprofile` 代理变量，依次回退 `launchctl getenv` 与 `scutil --proxy`（HTTP/HTTPS/SOCKS5），经白名单正则校验后通过位置参数安全写入属主私有 `~/.homebrew/brew.env`（小写 `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy`，兼容 Homebrew `bin/brew` 过滤规则），并在初始化时同步透传给 `curl` 与首次 `brew update`。
- **废除外部抓取与外部重绑攻击面**：彻底移除 `VLTPolicy.autoDetectExecutablePath`、`--binary` 参数、新建凭据表单自由文本/文件选择器、`REBIND_CHANGED` XPC 命令、`glassvault rebind` CLI 子命令、运行时 `pendingIdentityUpdate` 内联重绑与 `~/.zshrc` 的 `brew()` 钩子。程序签名同步收口为仅限进程内 UI 调用的 `syncManagedBrewIdentitiesFromUI`，生产环境仅允许同步 `/opt/vbrew/` 下的凭据（杜绝外部可写路径“搭便车”）。
- **回归验证**：更新 `Tests/GlassVaultTests.swift`（`resolveManagedExecutablePath` 与第 23 节 `23.1`–`23.7`），覆盖 `REBIND_CHANGED` 下线拒绝、包名 token 注入拦截、脚本生成不变量、只读前缀/父目录/ACL 拒绝、`Seatbelt` 只读放行与 `PATH` 收紧、`managedPrefix` 过滤及单次硬件确认批量同步。

## 2026-12-22 · 硬件确认批量 CLI 程序重绑（已于 2026-12-23 升级替换为托管隔离 CLI 仓库）

- **严格限定已验签常规终端与主窗口发起**：新增 `VLTExecutableDriftStatus`、`VLTVaultResolver.enumerateAll` 与守护进程 `REBIND_CHANGED` / `rebindExecutablesFromUI`（[Agent/ZeroPlaintextBroker.swift](Agent/ZeroPlaintextBroker.swift)、[Agent/CLIVaultServer.swift](Agent/CLIVaultServer.swift)、[App/GlassVaultApp.swift](App/GlassVaultApp.swift)）。任何非终端调用方（包括 AI Agent、未验签脚本）调用 `glassvault rebind` 或 `--check` 均在枚举前直接拒绝并记录 `.policyBlocked` 审计日志，杜绝恶意进程借重绑探测或诱导替换受管程序身份。
- **禁绝全局免验证、按保护等级单次人工确认**：批量重绑强制设置 `forcePrompt: true`、`allowGlobalBypass: false`、`allowLeaseCaching: false`、`allowExistingLeaseReuse: false`、`requestedTTL: 0`。`biometryCurrentSet` 独立成批（禁用 Companion 旁路），其余 `.userPresence` 与 `.unlockedDevice` 合并为标准批并在生产环境统一按 `.userPresence` 要求一次明确触控 ID 确认；每批结束后立即 `abortPrepared` 销毁临时 `LAContext`。
- **零降级、完整保留安全策略与缓存逐出**：自动跳过封条损坏（`.tampered`）、旧版设备解锁封条（`.legacy`）、目标可执行文件缺失/违禁（`.invalidExecutable`）以及当前终端位于黑名单内的凭据；逐项重封前二次复核文件 `(st_dev, st_ino)` 与磁盘可执行身份，全程保留原 `GVLTACL1` 黑白名单、内层权威 `proxyPolicy` / `proxyRecipe` 与各自原有保护等级，原子落盘后同步逐出关联热沙盒并吊销旧租约。
- **主窗口实时漂移提示与无感 `brew` 升级钩子**：在 [UI/MainWindowView.swift](UI/MainWindowView.swift) 侧栏、顶部横幅与凭据详情页展示程序更新状态及一键重绑按钮（窗口重新聚焦时自动复扫）；配套 `~/.zshrc` 的 `brew` 钩子仅在 `install` / `upgrade` / `reinstall` 成功后执行 `glassvault rebind --changed --quiet`，无变更时零弹窗静默退出。
- **回归验证**：`Tests/GlassVaultTests.swift` 新增第 23 节（`23.1`–`23.6`），覆盖 `inspectExecutableDrift` 四态与路径缓存去重、Agent 调用 `REBIND_CHANGED` 拒绝与审计、终端 `--dry-run` 无写入检测、多凭据批量重绑（保留 `GVLTACL1` 与 `proxyPolicy`、逐出热沙盒）、跳过篡改/缺失文件与幂等二次检查，以及 `identityRequiresAuth: true` 批处理使用独立临时 `LeaseResource` 确保单次确认即可完整重绑全部凭据而不触发 `lockBaseResource` 自杀中断。

## 2026-12-22 · 解耦式 5 协议代理注入引擎、内核 `childPID` 端口归属绑定与零常驻内存盘

- **5 协议出口重写引擎与结构化提取器解耦**：新增 [Agent/ProxyProtocolEngines.swift](Agent/ProxyProtocolEngines.swift) 并升级 [Agent/ProxyCredentialInjector.swift](Agent/ProxyCredentialInjector.swift)，将通用结构化凭据提取（JSON / INI / YAML / TOML / `.netrc` / PEM、脱敏键树扫描与 `.vlt` 内加密配方 `proxyRecipe`）与五大出口协议引擎分离：`HTTP Header / Basic / Query 替换`、`AWS SigV4 代理端重签`（含 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` 解码降为 `UNSIGNED-PAYLOAD`）、`阿里云签名重签`（`ACS3-HMAC-SHA256` V3、RPC V1 query/form、ROA V2 `acs` 与 OSS V1 `OSS`）、`OAuth2 刷新托管`（假 JWT 保留 `exp`/`tid`/`aud` 等声明、拦截刷新响应轮换并重封存 `refresh_token`）、以及 `上游 mTLS 客户端证书`（纯内存 DER/PEM → `SecIdentityCreate`，零钥匙串写入）。
- **内层密文权威代理策略与防静默降级（fail-closed）**：在 `VLTSnapshotPayload` 新增加密权威字段 `proxyPolicy`（`VLTAuthoritativeProxyPolicy`，固化 `protocolKind`、`requireProxyInjection` 与 `isExplicitOverride`），所有 GUI/CLI 保存封签路径通过 `stampAuthoritativePolicy` 写入内层权威策略并同步外层 `VLTPolicy.detectedProxyProtocol` 只读预览镜像；运行期 `ProxyInjectionPlan.resolve` 强制交叉比对外层镜像（`proxyInjectionMode` / `proxyProtocolHint` / `detectedProxyProtocol`）与内层权威策略，任何不一致或凭据格式漂移均返回 `.rejected` 并记 `.tamperedBlocked` 审计日志，彻底禁止静默回落至 Tier 2 内存盘沙盒；存量旧 `.vlt` 首次非免验证解锁时零额外触控 ID 原位迁移固化并经 `VLTACLChangeNotifier` 实时刷新预览页，OAuth 刷新重封全程保留 `proxyPolicy` 与 `proxyRecipe`。
- **XNU 内核 `childPID` 代理端口归属绑定（fail-closed 全链路加固）**：在 [Agent/ZeroPlaintextBroker.swift](Agent/ZeroPlaintextBroker.swift) 新增 `ProcessSocketOwnershipVerifier`（基于 `proc_listchildpids` 动态扩容 + `proc_pidinfo(PROC_PIDLISTFDS)` 4096 槽位 + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`），同时兼容 `AF_INET` 与双栈 `AF_INET6` IPv4-mapped 回环套接字（`::ffff:127.0.0.1`），子进程树上限扩至 `256`。`SNIDomainGatewaySession` 新增 `requireChildPIDBinding: true` 默认拒绝开关（启动前 `allowedChildTreeRootPID == nil` 时一律返回 `403`，封死 `posix_spawn` 前空窗期），已在 [Agent/CLIVaultServer.swift](Agent/CLIVaultServer.swift) 热/冷双路径及 `SandboxRecorder.record` / `recordViaTerminalWindow` 全部启用，并配合 `POSIX_SPAWN_START_SUSPENDED` 挂起登记回调后 `SIGCONT` 恢复；同时为 `pumpWithProxyCredentialInjection` 增加 `pumpLoop` 标签确保 `413`/`403` 与写失败立即退出循环而不再空等上游响应。
- **零常驻内存盘与轻量 Seatbelt 围栏**：移除守护进程启动时的 16 MB 内存盘常驻挂载，仅保留启动残留清扫（`cleanupStaleOnStartup`）。命中 5 协议的 Tier 1 会话仅携带占位符或假证书，使用普通 `0700` 临时目录并开放 `approvedProjectCwd` 原生读写，同时由 Seatbelt 锁死出站仅走 `127.0.0.1:<proxyPort>` 并无条件屏蔽宿主机敏感目录（`.ssh`/`.aws`/`.aliyun`/`.azure`/`.cloudflare`/浏览器配置与 `Keychains`）及项目 `.env`/`.git/hooks` 等危险文件；未命中协议或关闭代理的 Tier 2 会话改为按需懒挂载，并在退出释放最后一个引用时自动卸载回收（闲置 0 挂载点）。
- **SSH 统一收口至零落盘 `vault-ssh`**：同步移除 `github.com` / `ssh.github.com` 硬编码直连豁免及旧版 `600s` 直连 `LAContext` 租约缓存，非隧道直连签名（如 `git commit -S`）收敛为严格 `0s` 单次硬件鉴权。
- **回归验证**：`Tests/GlassVaultTests.swift` 新增第 `21.10` 与 `22.1`–`22.10` 节（覆盖 5 协议签名/轮换/mTLS 端到端握手、`22.6` 预启动默认拒绝 `403`、独立 `/bin/sleep` 伪进程 `403`、自身 `200` 与 `python3` 子进程树 `200` 校验、`22.8` `detectedProxyProtocol` 往返持久化与 4 种展示态、`22.9` 内层权威策略防降级/漂移拒绝/反向失配拒绝/封签失配抛错、`22.10` `gh` 2.108 `refreshable_oauth_token` YAML 元数据守卫与 OpenSSL 3.x `VERIFY_X509_STRICT` SKI/AKI 严格校验、无内存盘项目读写与 `.env`/`.git/hooks` 拦截，以及 Phase 4 懒挂载内存盘退出/锁定时自动卸载）；全量测试通过。
- **实机 CLI 兼容性修复（6/6 全部通过 Tier 1 零明文代理）**：（1）在 `EphemeralMITMCertAuthority` 为临时 CA 与叶子证书补齐 RFC 5280 `Subject Key Identifier`、`Authority Key Identifier` 与叶子 `KeyUsage`，修复 Python/OpenSSL 3.5+（`cli4`、`az`）`Missing Authority Key Identifier` 拦截；（2）收紧 `isSecretFieldKey` 并新增非敏感元数据键/值守卫（`looksLikeNonSecretMetadataValue`），防止 `gh` 2.108 `hosts.yml` 中 `refresh_token_expires_at` 等时间戳与路径被替换成占位符；（3）针对未调用 `x509.SystemCertPool()` 的 Go `aliyun` CLI，在 `Seatbelt` 锁死仅出站 `127.0.0.1:<proxyPort>` 且后台完成真实上游证书校验的前提下，由守护进程自动补加 `--skip-secure-verify`；（4）在 `DummyJWTSynthesizer` 增补 `preferred_username`/`upn`/`name`/`email` 声明保留，并限定 `OAuth2RefreshEgressEngine` 仅缓冲 `POST` 刷新请求及修正非 JSON 回退时的 `Content-Length` 帧头。

## 2026-12-22 · 审计全量加固：零落盘 `vault-ssh`、代理占位符注入分层、全局免验证防膨胀、CLI 代码身份绑定与内存密文快照

- **全局免验证防膨胀与自动白名单签名收紧**：在 [Auth/AuthLeaseManager.swift](Auth/AuthLeaseManager.swift)、[Agent/WarmCLISandboxManager.swift](Agent/WarmCLISandboxManager.swift)、[Agent/SSHTunnelManager.swift](Agent/SSHTunnelManager.swift)、[Agent/CLIVaultServer.swift](Agent/CLIVaultServer.swift) 与 [Agent/UnifiedSSHAgent.swift](Agent/UnifiedSSHAgent.swift) 中新增 `commitAndExtractSessionLease` 与 `onBypassEnded` 回调：凡通过限时全局免验证（5 / 10 / 15 分钟）放行的请求**一律禁止写入永久白名单**，派生热沙盒/隧道强制绑定 `originBypassID` 并将有效期截断为 `min(选定TTL, 免验证剩余时长)`，在自然到期、手动锁屏或切换新免验证时联动销毁全部派生会话。正常人工审批后的被动自动入白名单收紧至 `VerifiedHarnessIdentity.isEligibleForAutoWhitelist`（仅限 Apple 平台签名与开发者 `Team ID` 签名；本地 ad-hoc `CDHash` 与未验签调用方均禁止自动入白名单）。
- **SSH 隧道零落盘匿名控制信道、首包策略阻断与生命周期一致性**：在 [scripts/vault_ssh_fd_mux.patch](scripts/vault_ssh_fd_mux.patch) 中为私有 `openssh-10.6p2`（`vault-ssh`）打入匿名 `socketpair` FD 投喂补丁（`GLASSVAULT_MUX_FEED_FD`），`SSHTunnelManager` 启动时移除旧 `~/.local/run/glassvault/t/` 目录，不再在磁盘上生成任何 master socket 文件；`ProxyJump` 改为经跳板机匿名 `MUX_C_NEW_STDIO_FWD` 与 `-o ProxyCommand=-` 透传；网关首包与 `vault-ssh` 服务端双层拦截 `MUX_C_OPEN_FWD` / `MUX_C_CLOSE_FWD` / `MUX_C_TERMINATE` / `MUX_C_STOP_LISTENING` / `MUX_C_PROXY`（回复 `MUX_S_PERMISSION_DENIED` 并记 `.policyBlocked` 审计日志）；修复并发 `establishLock` 命中 `raceWinner` 时跳过鉴权（先解锁再走 `authorizeExistingTunnelJoin`）、建隧后误伤全局免验证共享 `LAContext`、发布前缺 generation/暴露状态复核以及删除密钥/取消暴露/拉黑时未断开关联活跃隧道等 4 处缺陷。
- **热沙盒 OAuth 刷新快照内存加密与 `mlock` 失败降级**：`WarmCLISandboxManager` 将 `cachedRefreshedSnapshot` 改为由 `mlock` 32B `fileKey` 经 `HKDF<SHA256>` 派生的子密钥与 `AES-256-GCM`（绑定 `baseKey | ciphertextSHA256 | identitySHA256` AAD）密文存储，解密校验失败立即逐出会话并清零；`MlockedSecretBuffer` 暴露 `isPageLocked`，`mlock` 失败时拒绝注册长保活热沙盒（或于轮换时逐出）并自动降级为单次执行。
- **受管 CLI 二进制代码身份绑定（防同用户调包与 TOCTOU）**：在 `VLTPolicy` 中新增可选 `executableIdentity`（Apple / Developer ID 绑定 `Team ID + Signing Identifier`，ad-hoc Mach-O 绑定 `CDHash`，无签名脚本绑定基于已打开 FD 的文件与 `#!` 解释器 SHA-256），`SeatbeltSandboxRunner` 在 `posix_spawn` 前复核 `(st_dev, st_ino, st_size, st_mtimespec)`。遇到程序变更时对 Agent / 未验签 / 旧封条 / 黑名单直接硬拦截，仅允许已验签终端人工触控 ID 确认后原子重封更新。
- **免管理员路线 1（Tier 1 代理占位符注入）与诚实分级边界**：新增 [Agent/ProxyCredentialInjector.swift](Agent/ProxyCredentialInjector.swift)，对 HTTP Bearer / API Token 型 `凭证覆写` 凭据及 `gh` `.config/gh/hosts.yml` 快照自动启用全内存临时 CA（`SecIdentityCreate`，零系统钥匙串写入）与端口钉扎一次性 loopback `NWListener` TLS 1.3 `http/1.1` 代理；子进程与内存盘仅持有保留厂商前缀的随机占位符，真实令牌仅在 `Host:` 校验通过（阻断域前置）后的请求头内存替换，并对未压缩响应体回显执行等长 `*` 掩码；支持在编辑界面切换自动/关闭。AWS SigV4、阿里云、Azure 本地签名或复杂 OAuth 文件会话诚实标注为 **Tier 2 · 内存盘沙盒隔离**（防落盘与越权外联，不承诺抵御同 UID 非沙盒恶意进程实时读取）。
- **回归测试补齐**：`Tests/GlassVaultTests.swift` 更新第 19.4c 节并新增第 21 节（`21.1`–`21.9`），覆盖全局免验证 TTL 截断与级联销毁、密钥删改同步断隧、自动白名单签名门槛、OAuth 内存密文快照与篡改拒绝、`mlock` 失败降级、`VLTExecutableIdentity` 调包拦截、端到端 TLS 1.3 MITM `curl` 代理注入与响应打码、`vault-ssh` 零落盘补丁核验及未授权加入活跃隧道拒绝。

## 2026-12-20 · 后台守护进程全闭环沙盒（零通行证外发）、16 MB 共存共销隐藏纯内存盘、macOS 26 原生系统 API 迁移与日志边角封堵

- **彻底消除跨进程凭据通行证（零密钥字节离开守护进程）**：移除原 `SandboxRunGrant` 跨进程序列化结构，前台 `~/.local/bin/<cli>` 薄壳进程仅通过 `NSXPCConnection`（启用 `setCodeSigningRequirement` 基于内核 Mach `audit_token_t` 强制核验 `identifier` 与运行时 `CDHash`，并绑定进程 `startMicros` 消除 PID 复用竞态）递交公开命令参数、三根标准输入输出 `FileHandle`、生命线 `FileHandle` 及终端窗口尺寸，仅接收单一整数 `exitCode`；`.vlt` 硬件解封、环境变量缓冲区瞬时注入与 `memset_s` 覆零、`Seatbelt` 子进程组隔离拉起、`StreamingSecretRedactor` + `MagpieRedactor` 实时流式脱敏、OAuth 刷新重封存及写 `0` 销毁全部收敛在后台 `Glass Vault.app` 单一进程内完成。对人类交互终端调用采用 `Darwin.openpty()` 一次性伪终端（`SIGWINCH` 同步窗口尺寸），对宿主机真实 `/dev/ttys*` 实现 100% 无例外封禁，且交互终端输出同样经 `masterFD -> StreamingSecretRedactor` 强制实时脱敏；前台 `Ctrl+C` 或异常强杀导致生命线句柄 `EOF` 时，后台 `DispatchSourceRead` 毫秒级终止沙盒子进程组、关停 SNI 网关并覆零删除会话目录。正式构建默认启用 `PT_DENY_ATTACH` 反调试，本地开发可通过 `./build.sh --debug`（`-DDEBUG`）豁免以便挂载调试器。
- **与主程序共存共销的 16 MB 隐藏纯内存盘底座与 1:1 双路分流（物理 SSD 永远 0 写入）**：新增 `HiddenRAMDiskManager`（`diskutil image attach --noMount ram://32768` + `newfs_hfs -M 0700` + `mount_hfs -o nobrowse,nosuid,nodev`），在后台主程序启动时自动清扫并销毁上次异常强杀遗留的旧内存盘、挂载全新的 16 MB 私有隐藏内存卷，并在挂载首毫秒锁死 `0700` 权限及写入 `.metadata_never_index` 与 `.fseventsd/no_log` 封禁 Spotlight / FSEvents 扫描。运行期无需任何厂商配置模板猜测，严格按 `.vlt` 现有两种类型 **1:1 分流**：**凭证覆写**（`files.isEmpty`）走纯内存 `posix_spawn` `envp` 注入（返回即 `memset_s` 擦除，0 凭据文件）；**沙盒快照**（`!files.isEmpty`）在 16 MB 内存盘内分配独立 `0700` 随机子目录 `s-<UUID>`（`Seatbelt` 禁绝列举内存盘根目录及跨会话访问，退出前先写 `0` 删除并关闭全部目录句柄再释放引用计数）。手动上锁、红锁或休眠锁屏时立即终止在途沙盒并清空全部 `s-<UUID>` 子目录、保持空置内存盘热待命；主程序退出（`stop()` / `SIGTERM` / `SIGINT`）时自动执行 `unmount` + `diskutil eject` 整盘销毁并归还物理内存页。
- **原生系统 API 统一收敛（最低部署目标 `arm64-apple-macos26.0`）**：常数时间比对切换为 `Darwin.timingsafe_bcmp`；SNI 网关上游拨号切换为 `Network.framework` `NWConnection`（原生遵循系统 HTTP/HTTPS/SOCKS5/PAC 代理与 Happy Eyeballs，移除约 175 行手写代理状态机与阻塞 `getaddrinfo`）；经典 RFC 9180 P-256 封装/硬件解封切换为 `CryptoKit.HPKE`（`HPKE.Sender` / `HPKE.Recipient`）；CLI ↔ 守护进程 IPC 切换为 `NSXPCListener` / `NSXPCConnection` + `FileHandle` 内核句柄传递与 `DispatchSourceRead` 事件驱动生命周期（消除 `poll` 轮询循环）；开机自启接入 `ServiceManagement`（`SMAppService.mainApp` + 内嵌 `LaunchAgents` 声明）；全仓并发锁统一为 `os.OSAllocatedUnfairLock`；主界面分栏切换为纯 AppKit `NSSplitViewController` + `NSToolbar` 固定侧栏架构、撤销菜单改用强类型 `#selector(UndoManager.undo)`、安装流程改用二进制内置 `Darwin.renamex_np(..., RENAME_SWAP)` 消除 Python3 依赖；跨桌面、全屏空间与后台 `.accessory` 态 Touch ID 弹窗采用临时 `.accessory` 策略、`.popUpMenu` 层级、首帧强制前置夺焦与 `yieldActivation(to:)` 原生焦点归还。
- **诊断日志 `SafeLog`（`OSLog`）与两处极端脱敏边角加固**：所有守护进程诊断日志统一经 `SafeLog` 封装写入 `os.Logger`（主标题强制编译期 `StaticString`，动态详情在传入 `OSLog` 前先经 `MagpieRedactor.scrub` 单向抹除并标记 `privacy: .private`）；所有 CLI `stderr` 输出统一先经 `MagpieRedactor.scrub` 清洗；在 [Agent/CLIVaultServer.swift](Agent/CLIVaultServer.swift) 解密 `.vlt` 后将 `redactSecrets` 联动回扫 `ProcessInvocationSnapshot`，杜绝无前缀裸位置参数落入 `audit.jsonl`。

## 2026-12-20 · 对齐 `yetone/magpie` 不可逆密钥脱敏规则

- **脱敏引擎统一收口**。新增 [Core/MagpieRedactor.swift](Core/MagpieRedactor.swift)，完整移植 [yetone/magpie](https://github.com/yetone/magpie) `internal/redact`（`Scrub` / `Options{Secrets: true}`）规则库，移除无上下文高熵随机串猜测。`.vlt` 快照已知凭据提取、`StreamingSecretRedactor` 双阶段零延迟 `stdout`/`stderr` 流式打码（已知凭据多编码精确匹配 + 现场新签发短期 Token/JWT/PEM/数学校验私钥与上下文凭据字段实时拦截）及 `AuditSanitizer` 调用历史参数脱敏共用同一套识别规则与 `noIDs` / `fieldAt` / `noDocLinks` 豁免守卫。

## 2026-12-19 · 沙盒边界、会话撤销和缓存校验复核

- **宿主隔离**。受管 CLI 继承普通宿主环境变量。启动器过滤常见凭据、代理、动态加载和配置覆盖变量，重新指定 PATH、HOME、XDG、TMPDIR 和本次网关。指定项目目录允许读取普通输入，限制常见配置文件和外部链接，禁止直接创建或覆盖项目文件。需要向项目写入输出的命令会收到权限错误。Agent 的终端标准输入替换为 /dev/null，交互终端只放行校验过的单一设备，并禁止 TIOCSTI。
- **网关和输出**。核对 CONNECT 目标、Host、端口及首个 ClientHello 的 SNI，限制记录长度和握手总量，检查后续明文握手边界。拦截日志使用固定描述。输出按字节匹配敏感值、常见 JSON 转义、百分号编码、表单空格及标准与 URL 安全 Base64，保留跨块候选前缀。审计命令在进入历史记录前遮盖敏感参数和内联脚本。
- **快照和回写**。以目录描述符为锚点，逐级禁止跟随链接，读取前后核对文件身份，拒绝硬链接和特殊文件进入快照。录制限制为 64 个文件、60 KiB 内容及 4096 个扫描项。OAuth 自动回写只接受原有路径集合，复核授权、原密文和文件身份后原子替换。刷新中新建的伴随文件需要重新录制才能保存。
- **身份和授权**。对端静态签名元数据按内核审计令牌和启动时间匹配，最多 128 项，寿命 750 毫秒，每次重新检查活动代码。常规终端需要可追溯的受支持终端和相符的签名标识，无法确认时归入 Agent。撤销或到期时通知活动会话，关闭网关和控制连接，启动器中止直属子进程。普通租约按调用类别隔离，全局免验证仍由已验签的两类调用方共享。
- **密文缓存**。最多保留 256 个已验签策略头。每次读取重新核对文件路径、设备、inode、纳秒修改时间、长度、密文 SHA-256 及硬件公钥标识。缓存不含文件密钥或解密快照。自动选择账号时遇到无法验证的候选文件会停止，显式指定文件时独立验证所选账号。

**适用边界**。同 UID 的沙盒外进程仍可能读取会话目录或环境，也可能替换用户可写的绑定程序。目录权限用于隔离其他用户。域名校验无法判断加密请求在获准网站上的操作，输出过滤只能覆盖已识别值和编码。自定义环境变量、CLI 专用配置和自由文本仍需按实际工具核查。清零针对程序持有的可写缓冲区，Swift 字符串、系统副本和文件系统历史副本可能留存数据。

## 2026-12-19 · 原生 `Seatbelt` 内核沙盒、`.vlt` 加密快照、免证书 TLS SNI 网关与二元租约隔离

为消除逐个 CLI 手写 HTTP Header / HMAC 签名适配器的维护成本，并从内核层阻断提示词注入导致的凭据外传、宿主机私密文件夹带上传与标准输出回显套取，将 CLI 凭据执行架构重构为四层通用沙盒闭环：

- **四要素极简 `.vlt` 头部策略（`-> vlt-policy 2`）与加密差量快照（`VLTSnapshotPayload`）**：在 [Crypto/AgePQEngine.swift](Crypto/AgePQEngine.swift) 与 [Agent/ZeroPlaintextBroker.swift](Agent/ZeroPlaintextBroker.swift) 中，每个 `.vlt` 仅在头部固化账号标识、绑定可执行程序路径及允许发往的域名白名单，同时受内层 256-bit `fileKey` `HMAC-SHA384` Header MAC 与外层硬件 Secure Enclave `ML-DSA-87 + P-384` 封条（`GVLTSIG1`）双重锁定。密文区统一封装 `VLTSnapshotPayload`（支持多组环境变量直填，以及屏蔽系统钥匙串后的交互式沙盒登录录制 `S1 - S0` 差量配置文件提取）。
- **`0700` 临时快照挂载、终端设备精确隔离与 macOS `Seatbelt`（`sandbox-exec`）内核强锁**：每次调用经授权后在私有 `0700` 临时目录还原快照（`0600`）并重定向 `HOME` / `XDG_*` / `TMPDIR`（守护进程启动时自动覆零清扫异常断电或 `SIGKILL` 遗留的孤儿沙盒目录与临时录制脚本）。内核沙盒规则默认 `(deny network-outbound)` 禁绝直连任何公网 IP 或旁路端口，仅放行当次随机开启的 `127.0.0.1:<port>` 网关；默认全局禁读、禁写、禁 `ioctl` `/dev/tty`、`/dev/ptmx` 与全部 `/dev/tty*`、`/dev/pty*` 终端设备（Agent 后台调用时彻底屏蔽一切终端设备节点，仅在人类真实交互终端或沙盒录制下按字面路径精确放行当前单个 `ttyname(STDIN_FILENO)`，防止跨终端标签页伪造提示或窃听输入）；采用直接 `posix_spawn`（`POSIX_SPAWN_CLOEXEC_DEFAULT` 关闭内部句柄，不拆离前台进程组避免交互 Raw 模式触发 `SIGTTOU`）并在启动后立即覆零 C 环境变量缓冲区；录制与密钥录入期间自动成对启用 macOS `EnableSecureEventInput()` 安全键盘输入；同时拒绝执行 `/usr/bin/security`、屏蔽 `com.apple.SecurityServer` / `securityd.xpc` / `secd` 钥匙串服务，封锁宿主机 `$HOME`（无条件禁读禁写 `~/.ssh`、`~/.gnupg`、`~/.aws`、`~/.aliyun`、`~/.config`、`~/.local/share/glassvault` 与 `~/Library/Keychains`），仅按需放行非敏感的当前项目目录。
- **免根证书 `HTTP CONNECT` + TLS `ClientHello` `SNI` 双重域名白名单网关**：`SNIDomainGatewaySession` 不终止 TLS、不向系统钥匙串安装自签 CA（天然兼容 Go / Rust / Python / Node / curl 原生根证书校验）。网关拒绝一切明文 HTTP 请求（`403`），在核验 `HTTP CONNECT <host>:443` 命中白名单后解析首包（含跨记录分片重组）TLS `ClientHello` 的 `server_name` 扩展，要求 `SNI == CONNECT host` 且命中 `.vlt` 白名单、同时拒绝 `0xfe0d`（TLS ECH）隐藏内层 SNI，校验通过后方才建立上游连接（自动兼容 macOS 系统代理设置）。
- **零延迟流式输出打码、OAuth 自动重封存与退出即焚**：`StreamingSecretRedactor` 从快照中提取环境变量值与配置文件敏感字段，基于尾部最长前缀匹配在 `stdout` / `stderr` 管道实时将凭据掩码为 `[REDACTED]`（兼顾跨 `read()` 分块防漏与无换行交互提示零延迟输出）。命令退出或控制连接断开时，若文件型 OAuth 快照发生合法刷新则自动以硬件公钥重加密回写 `.vlt` 并续接活跃租约，随后对临时目录内全部普通文件执行零字节覆写 + `fsync` 并彻底移除目录。
- **常规终端与 Agent 二元租约隔离及全局免验证共享**：[Core/SecureMemory.swift](Core/SecureMemory.swift) 与 [Auth/AuthLeaseManager.swift](Auth/AuthLeaseManager.swift) 基于 BSD 进程祖先链将调用方收敛为 **常规终端**（`terminal:`）与 **Agent**（`agent:`）两类独立租约主体，二者普通租约缓存严格隔离；显式开启全局免 Touch ID 维护窗口时常规终端与 Agent 共享生效（同时覆盖 `.vlt` 沙盒、Git 签名与已验签客户端 SSH 请求），且始终禁止 Agent 会话执行 `set`、`record`、`rm` 或 `seal`。

## 2026-12-19 · SSH 和 CLI 授权弹窗的调用方

旧逻辑按程序名跳过部分进程，最多向上查 16 层，还会把中间命令拼到应用名后面。新版本从本地套接字的对端 PID 出发，逐级读取父 PID，显示当前用户能够识别的最高层进程。这样，新应用和自定义脚本都适用同一套规则。

- [进程识别](Core/SecureMemory.swift) 按 PID 查询内核的 BSD 进程信息，完整记录不可用时依次尝试简短记录和 `sysctl(KERN_PROC_PID)`。调用方名称解析只访问这条父进程链，无需枚举系统进程、维护程序名单或读取命令行参数。SSH 目标推断和历史命令摘要各自按原有用途读取参数。
- 到达 PID 1、其他用户的进程、重复 PID 或无法读取的节点时停止，最多检查 256 个节点。遇到真实 UID 属于当前用户、有效 UID 已改变的中间进程时，只沿父 PID 继续追溯。能取得启动时间时，排除启动时间晚于子进程的父节点。采用可执行路径前复核进程信息，降低 PID 复用造成误认的风险。
- 从最高层可识别节点开始，优先取最外层 `.app` 名称，其次取可执行文件名或内核短名。显示前过滤控制字符并限制为 48 个字符。父进程提前退出或被系统重新托管后，只能根据连接时可见的进程链判断。整条链缺少可用名称时显示对端 PID，连 PID 也无法取得时显示“未知进程”。
- [SSH 代理](Agent/UnifiedSSHAgent.swift) 和 [CLI 服务](Agent/CLIVaultServer.swift) 共用该显示名称。父进程名可能由用户控制，仅用于展示。授权和租约隔离继续依据直接连接方的审计令牌、代码签名及相应操作的验证条件。

本机使用系统 `ssh-add -l` 连接临时 Unix 套接字，对端 PID 匹配且签名验证通过，传给弹窗的调用方从 `ChatGPT (ssh-add)` 变为 `ChatGPT`。[回归测试](Tests/GlassVaultTests.swift) 覆盖嵌套应用、39 层命令行调用、UID 边界、进程退出、PID 复用、循环与名称清理。常规测试、AddressSanitizer 和开发版签名校验通过。缺少 `age` 和 `age-plugin-se`，跳过外部 age 互操作测试。

## 2026-12-19 · 主窗口流畅度复测

- [主窗口](UI/MainWindowView.swift) 把历史数量和免验证次数放在独立侧栏行中观察。查看密钥时，单纯的历史更新只需更新计数，避免重新构建整个窗口。SSH 和 CLI 行共用可比较的展示数据，跳过内容相同的行。切换密钥时仅重置发生变化的输入和提示，凭据列表重载结果相同时跳过发布。
- [租约管理器](Auth/AuthLeaseManager.swift) 在发布租约快照时按资源分组，侧栏和详情只查对应资源。分组索引仅用于展示，授权仍从受锁保护的实时状态判断。
- [历史列表](UI/AuditHistoryView.swift) 将筛选移到可取消的后台任务。筛选条件和记录版本相同时，点击列表行、展开详情等操作复用上次结果。继续输入会取消旧任务，提交结果前再次核对查询与版本。筛选过程中可能短暂保留上一批结果，清空历史时使旧结果失效。
- [历史存储](Core/AuditLogStore.swift) 在串行后台队列生成倒序快照，合并密集更新。渲染时从快照取得持久化状态，避免主线程等待写盘锁。新增[异步发布回归测试](Tests/GlassVaultTests.swift)，检查连续写入、清空和再次写入后的界面记录与实际存储一致。
- 初次创建窗口时，300 把模拟密钥触发了 AppKit 的 `NSTableView` 代理重入警告。把 SSH 侧栏行和首次选中操作放到主队列下一轮执行后，两轮复测均正确选中首把密钥，警告未再出现。

### 测量方法和结果

在本机 arm64 优化构建下，以独立透明的 SwiftUI 窗口挂载主界面，使用 1120 × 620 的内容区域、300 把模拟密钥和 10,000 条合成历史。对修改前与最终版本各测两轮，每轮每项连续操作 21 次。下表列出两轮各自的中位数，单位为毫秒。计时从更新视图状态到同步布局调用返回。

| 场景 | 修改前 | 最终版本 |
| --- | ---: | ---: |
| 连续切换 SSH 密钥 | 10.00 / 10.27 | 8.58 / 8.44 |
| 查看密钥时发布历史快照 | 5.54 / 5.79 | 0.62 / 0.46 |
| 输入搜索词时的同步界面更新 | 28.45 / 28.42 | 2.84 / 2.61 |
| 选中筛选后的历史记录 | 19.35 / 19.84 | 5.20 / 6.03 |

每轮单独发布 21 次历史快照时，主窗口根视图的 `body` 执行次数从 21 降至 0。测试同时核对搜索匹配数、快速修改搜索词后的最终结果和清空操作。搜索耗时仅衡量主线程同步更新，后台匹配和结果回填另计。该基准使用模拟的视图状态变化，未测量屏幕实际帧率、GPU 呈现或硬件密钥操作延迟。

常规回归测试和 AddressSanitizer 检查通过，外部 age 互操作因缺少工具继续跳过。开发版应用构建和本地签名校验通过。

## 2026-12-19 · 第三轮审计，免验证、调用历史与性能

本轮按开发机本地日期记录。审查当前工作目录中的源码、构建脚本和前两轮记录，重点复核全局免验证、凭据封条、CLI 与 SSH 代理、管道和套接字、明文生命周期、调用历史和 SwiftUI 异步状态。工作目录缺少 Git 历史，审查以当前代码为准。

### 授权与凭据传输

| 影响 | 原因与修复 |
| --- | --- |
| 高 · 全局免验证的适用范围过宽 | [授权管理器](Auth/AuthLeaseManager.swift) 在请求进入和排队结束时统一检查资格。只有调用方身份通过验证、允许缓存、调用点明确允许、保护级别为 `.userPresence` 且无需强制重新验证时，才能使用全局上下文。默认关闭这条路径。 |
| 高 · CLI 和 SSH 请求的信任边界 | [CLI 服务](Agent/CLIVaultServer.swift) 仅允许与当前程序签名标识、Team ID、CDHash 一致的客户端对封条验证通过的 GVLT v2 使用全局免验证。[进程身份检查](Core/SecureMemory.swift) 优先匹配本程序。旧版 age 与没有封条的文件按原有授权和普通租约规则处理。损坏的封条或无法解析的头部在派生硬件接收方和弹窗之前拒绝。[SSH 代理](Agent/UnifiedSSHAgent.swift) 还要求目标验证通过，涵盖已验证的主机绑定或通过格式校验的 SSHSIG 请求。 |
| 高 · 手动上锁后仍可能复用授权 | 激活时记录用户点击时的锁定状态，提交时再检查撤销状态和截止时间。点击红锁会结束全局免验证、撤销普通租约并取消待处理的授权。单条租约按钮改为“撤销租约”，明确它只影响该条租约。全局状态按变更顺序通知界面，倒计时使用单调时钟。 |
| 中 · 凭据明文等待日志落盘，断开连接后可能误记成功 | GET 仍在发送前复核密文快照、授权及截止时间。响应头和正文共享 10 秒发送期限。发送结束后立即擦除应用持有的明文缓冲区，再写入历史。发送失败按错误记录并撤销本次新建的租约。SSH 和 CLI 都区分设备已解锁、租约复用、全局免验证和新授权。 |

全局免验证期间，同一用户运行的脚本也能调用已验证的 GlassVault CLI。签名检查识别直接连接的程序，父进程链只用于展示。发送成功表示数据已交给本地套接字。若进程在发送完成和日志落盘之间退出，最后一次调用可能缺失。

### 调用历史、文件与隐私

- [进程记录与脱敏](Core/SecureMemory.swift) 只沿同一用户的进程链采集，使用系统报告的程序名判定解释器，复用脱敏后的参数生成摘要。新增对 API 密钥、认证头、Cookie、请求体、含用户信息或查询参数的 URL、Shell 命令及解释器内联代码的遮盖。CLI 文本输出会过滤控制字符，未知选项报错省略参数原文。
- [日志存储](Core/AuditLogStore.swift) 通过受校验的私有目录打开日志，限制文件类型、所有者、权限、链接数，使用非阻塞打开并拒绝跟随符号链接。首次创建使用排他创建。追加和轮转复核文件设备号、inode、修改时间及大小，轮转在原子替换前通过目录描述符再次检查。检测到文件替换、异常权限、写入或同步失败时暂停持久化，在内存中继续记录并提示用户。修复磁盘或权限问题后重启可重新载入磁盘文件，内存中尚未写入的记录会随进程结束而丢失。
- 历史按 30 天、10,000 条和 16 MiB 限制保留范围。加载时以打开文件的初始长度为界，超大旧日志仅读末尾有限字节并跳过首条残片。只读查询避免改写文件，损坏记录及过期内容在后续写入时整理。清空通过目录描述符删除文件，失败时保留内存历史并反馈错误。
- 套接字的 `HISTORY` 和 `CLEAR_HISTORY` 校验客户端程序身份。查询最多取 2,000 条，套接字响应超过 96 KiB 时返回错误。[本地命令](App/GlassVaultApp.swift) `glassvault history` 直接受限读取文件，读取被拒时返回失败状态。
- 本地 JSONL 仍含凭据名、进程信息、路径和可能含敏感内容的自由文本。参数脱敏依赖规则，已有历史也可能保留旧内容。文件身份校验可检测常见替换，无法证明日志完整性或抵御拥有同一用户权限的任意并发修改。已修正 CLI 帮助中的防篡改描述。

### 性能与资源开销

- 原先日志满额时每追加一条都要重新编码全部事件。现在每条事件只编码一次，轮转时复用编码结果并原子写入。代价是额外保留最多约 16 MiB 的有效行数据，另有对象、底层缓冲区和轮转临时副本的内存开销。满额轮转依然需要重写保留的文件。
- [历史界面](UI/AuditHistoryView.swift) 在每次渲染中只计算一次筛选结果和选中项，空筛选直接复用列表。日志集中到达时合并主线程更新，CLI 按需筛选至查询上限。[主窗口](UI/MainWindowView.swift) 丢弃过期的异步凭据加载结果。授权定时清理减少重复扫描和排序，主窗口、菜单和[悬浮窗](UI/FloatingBypassPill.swift) 使用一致的全局倒计时。
- 本机 arm64 优化构建下，用 10,000 条合成记录（2,888,894 字节）填满日志，连续调用真实的 `AuditLogStore.record` 9 次，单次耗时中位数从 **42.19 ms 降到 1.11 ms**，降低约 97.4%。重开后核对保留 10,000 条、最新序号 10,009。该测量包含轮转和文件同步，仅覆盖这组数据的写入路径，界面绘制、Touch ID 等待和端到端请求延迟另计。

### 验证与边界

- 执行 `./build.sh --build-tests` 和 `./build/GlassVaultTests`，并以 `-sanitize=address -g` 构建和运行同一套测试。两次运行的可用测试均通过，AddressSanitizer 在这些路径中未报告内存访问错误。Swift 和系统框架中所有明文副本的擦除情况仍无法据此确认。
- [回归测试](Tests/GlassVaultTests.swift) 覆盖二进制管道、超限、断管、超时、CLI 路径与权限、免验证资格、红锁撤销、脱敏、历史查询、过期及超大日志、残缺尾行、FIFO、硬链接、清空失败，以及启动后同长度文件替换时的追加和轮转。测试中损坏密钥库和异常日志触发的错误属于预期结果。
- 5 种硬件算法、OpenSSH 互操作、原生 GVLT v2 往返、4 项封条和 5 项内部篡改拒绝检查通过。外部 `age` 和 `age-plugin-se` 在测试路径中缺失，双向互操作与依赖旧版接收方的分支跳过，测试输出已明确区分。测试使用临时身份和封条路径。
- `./build.sh` 编译和本地签名校验通过，开发版位于 `build/GlassVault.app`。用该二进制验证 `history` 的非法选项及无效数量均返回状态码 2，非法选项原文未出现在报错中。真实图形界面 Touch ID 交互、睡眠唤醒与长时间并发压力测试仍待验证。

## 2026-12-18 · 第二轮审计，内存、管道、CLI 和授权

审查覆盖应用入口、SwiftUI 凭据输入、CLI、两个 Unix 套接字服务、授权租约、SSH 消息解析、密钥库读写、age 和 GVLT 数据处理。重点检查正常返回、抛错、客户端中断和并发锁定时的行为。

### 内存与密钥生命周期

| 位置 | 原因与改动 |
| --- | --- |
| [Core/SecureMemory.swift](Core/SecureMemory.swift) | 原有文件与标准输入分块追加到可扩容的 Data，扩容可能留下旧副本。现在按上限加一字节直接读取，用额外字节检测超限。文件、管道和定长套接字接收缓冲区在出错时清零，成功时通过 Data 自定义释放回调擦除原分配区。这样即使 Swift 写时复制，原分配区也有自己的清理路径。 |
| [Crypto/AgePQEngine.swift](Crypto/AgePQEngine.swift) | 原有加密流程在封装成功后才登记清理，封装出错可能遗漏文件密钥。现在先登记清理，再生成密钥。解封时交换缓冲区，混合密钥材料拼接前预留容量，并在解析身份文件后擦除原始输入。 |
| [UI/EncryptSecretSheet.swift](UI/EncryptSecretSheet.swift) | 单行和多行共用文本，切换模式可能把隐藏内容直接显示出来。现在切换前清空输入和文件缓存。保存导入文件时移交缓冲区，失败时允许重试，成功后清理。切换输入方式会丢弃未保存内容。 |
| [App/GlassVaultApp.swift](App/GlassVaultApp.swift) | CLI 和守护进程在启动时把进程 core 文件大小上限设为零。设置失败时终止启动，降低异常退出时明文写入传统 core 文件的风险。 |
| [进程信息读取](Core/SecureMemory.swift) | 调用方显示曾读取大量无关命令行参数。现在普通进程只取可执行文件名，脚本解释器最多解析两个参数，SSH 目标推断仅对 ssh 解析最多 32 个参数。读取进程参数的原始缓冲区在退出时擦除。父进程信息仅供显示。 |

### 管道与 Unix 套接字

- [CLI 服务](Agent/CLIVaultServer.swift) 和 [SSH 代理](Agent/UnifiedSSHAgent.swift) 现在对已连接套接字启用非阻塞模式、执行新程序时关闭描述符和断管信号保护。设置失败即关闭连接。监听套接字也检查关闭继承设置是否成功。
- 先前的阻塞读写可能在接近截止时间时再等待一个完整超时周期。现在使用单调时钟和 poll 计算剩余等待时间。CLI 请求行限时 10 秒，GET 响应头和正文共享 10 秒，SSH 每帧读写各限 30 秒。客户端从连接开始共用一次超时预算，GET 默认为 65 秒。超时预算约束套接字等待，系统签名验证等同步调用仍可能占用时间。
- GET 响应头写入失败就停止发送。头或正文发送失败时，按本次授权 ID 撤销新建的租约。套接字写入成功只表示内核接受数据，无法证明下游已成功消费。
- CLI 标准输入仍按二进制读取至 EOF，上限 60 KiB。标准输出保留管道背压，接收方关闭后返回失败并清理数据。接收方持续保持管道打开且不读取时，CLI 仍可能阻塞并持有明文。

### CLI、授权与 SSH

- [CLI 参数与终端](App/GlassVaultApp.swift) 拒绝重复的文件参数、空文件路径和缺少文件的 `--delete-source`。未知命令、未知选项、多余参数等错误不再回显误传的内容。隐藏输入关闭 ECHO 和 ECHONL，增加 SIGHUP、SIGQUIT 的终端恢复处理。命令行参数仍可能进入 shell 历史和进程信息，明文应由标准输入或文件传入。
- [删除操作](Agent/CLIVaultServer.swift) 现在要求直接发送 DELETE_SECRET 的客户端与守护进程 UID、代码标识、团队和 CDHash 一致。自定义套接字客户端需要改用同一构建的 `glassvault rm`。当套接字缺失或拒绝连接时，离线删除必须先取得守护进程实例锁，直至删除结束。锁文件必须为当前用户所有、链接数为一的普通文件，并且权限设置成功。
- [授权管理器](Auth/AuthLeaseManager.swift) 曾永久保存任意名称的上锁计数。现在全局锁定会清空计数表，累计 1024 个不同资源后新增资源会推进全局代次再清空旧计数，避免内存持续增长和旧请求重新生效。发生这种轮换时，其他进行中的旧授权请求也可能需要重试。
- [SSH 目标识别](Agent/SSHTargetResolver.swift) 将含 ASCII 控制字符的用户名、命名空间和保留字段非空的 SSHSIG 降级为未验证请求，避免复用已验证目标的租约。SSH 配置与 known_hosts 只作为显示提示，读取限于 4 MiB 内的普通文件。超限或读取失败时仍可显示主机指纹或推断信息。

### 审计边界与剩余风险

1. **授权复用范围**。同一用户的多个脚本启动同一 GlassVault CLI 时，服务端认证的是直接连接的可执行文件。其凭据路径、密文及身份摘要相同时，可以复用有效租约。租约上限与 Apple Silicon Secure Enclave 硬件令牌生命周期对齐，默认时长为 600 秒。需要逐次确认时，可在设置中把 CLI 凭据默认保持解锁设为单次，并执行 `glassvault lock` 清除已有授权。删除客户端校验也无法阻止有目录写权限的进程直接操作文件。
2. **明文范围**。Swift String、SwiftUI 编辑控件、系统框架、内核管道和接收程序可能持有副本。项目可以清理自己控制的缓冲区，无法保证全部副本均已擦除。明文可能进入终端滚屏、下游日志和重定向文件。进程 core 限制也无法保证内存常驻或阻止有权限的调试器读取。
3. **密钥库完整性**。[VaultKeyStore](Crypto/VaultKeyStore.swift) 校验硬件密钥、公钥和签名。修订号和验证材料与记录一同存放，缺少独立的最新修订号锚点。恢复一份旧的有效签名文件仍可能通过校验。引入外部可信状态涉及既有数据迁移和恢复策略，本轮保留现有存储格式。
4. **验证覆盖**。手工走查代码、运行集成测试和动态内存检查均有覆盖边界。未穷举并发时序，未进行长期模糊测试、GUI 人工交互验收或密码学安全证明。

### 第二轮验证记录

- [GlassVaultTests](Tests/GlassVaultTests.swift) 增加二进制管道、精确上限和超限、断管、截断帧、读写截止时间、描述符标志、硬链接锁文件、异常 SSHSIG、SSH 配置超限及 FIFO 测试。原有实例锁冲突和正常删除测试也通过。
- 优化构建与启用 `-sanitize=address` 的测试构建均运行新增检查和原有六组集成测试，全部通过。硬件测试在沙箱外运行。AddressSanitizer 在这些路径上未报告内存访问错误。该检查不能证明明文残留为零。
- 最终执行 `./build.sh`，开发版应用编译和本地签名校验通过，产物位于 `build/GlassVault.app`。
- 通过编译后的 CLI 实测帮助、异常参数脱敏、重复文件选项、缺失文件参数、非法 GET、空管道和 60 KiB 加一字节输入。在伪终端中检查回显关闭和 SIGINT、SIGTERM、SIGHUP、SIGQUIT 后的终端属性恢复。

## 2026-12-18 · 本地凭据读写与删除

本次检查聚焦 CLI、图形界面与本地守护进程之间的凭据文件操作。下面记录代码中发现的风险、触发条件和修复范围。

### 1. 统一凭据文件名校验

Swift 按扩展字形簇判断字符，POSIX 文件接口按字节处理路径。实测斜杠后紧跟 Unicode 组合标记时，原来的 `contains("/")` 会返回假。点号开头的判断也有类似问题。这可能让本应只接收单个文件名的操作处理子路径。原先通过完整路径读取时还可以选中隐藏文件。

在 [Core/SecureMemory.swift](Core/SecureMemory.swift) 中按 UTF-8 字节检查斜杠、开头的点号及协议控制字符。完整路径解析后，对相对于凭据目录的部分再次执行单个文件名校验。[CLI](App/GlassVaultApp.swift) 和 [图形界面](UI/EncryptSecretSheet.swift) 共用该规则。正常中文名称、原生 `.gvlt` 和旧版 `.age` 仍可读取。隐藏文件和含协议控制字符的文件会被过滤。

### 2. 防止 CLI 请求被截断

守护进程按换行符读取一条命令。此前客户端直接拼接参数，名称中的换行可能让守护进程只处理名称前半段，选中另一条凭据。

[CLIVaultClient.send](Agent/CLIVaultServer.swift) 现在在连接前拒绝空命令、ASCII 控制字符、DEL 和超过协议长度的请求。上限按 UTF-8 字节计算，4096 字节中为行尾预留 1 字节。

### 3. 在返回明文前复核密文

GET 先读取密文，随后才由授权管理器记录锁定状态。如果删除在两步之间完成，请求可能沿用删除前的密文并记录删除后的授权状态。覆盖文件也可能让请求返回旧值。

[CLIVaultServer](Agent/CLIVaultServer.swift) 仍然解密最初验证的快照。在提交授权和发送明文前，重新通过受限目录读取密文，比对规范路径、文件身份、修改时间、长度和 SHA-256。文件缺失、权限变化导致校验失败或快照不一致时，终止请求。每次成功读取会增加一次有大小限制的密文读取和摘要计算。

### 4. 降低导入后误删源文件的风险

`set --delete-source` 原先只核对设备号、inode、大小和秒级修改时间。同一秒内改写相同长度的内容可能导致新内容被误删。

[源文件删除逻辑](Core/SecureMemory.swift) 现在固定父目录描述符，重新读取源文件，比对原始明文和纳秒级修改时间，再复核目录项并使用 `unlinkat` 删除。复核缓冲区用完后清零。若复核或删除失败，CLI 保留已保存的密文并返回退出码 3。

文件复核与后续操作仍是独立的系统调用。其他进程在最后一次检查之后、删除或发送之前修改文件，仍有竞态窗口。固定父目录可以避免父路径被替换时将删除操作转向另一目录。

## 验证

[回归测试](Tests/GlassVaultTests.swift) 覆盖组合字符、控制字符、请求长度、中文名称、密文改写与删除、源文件内容不一致时拒绝删除，以及内容一致时正常删除。快照测试直接模拟文件状态变化，未覆盖全部并发时序。

- 在沙箱中运行 `./build.sh --test`，新增检查通过，随后因 Secure Enclave 不可用而停止。
- 在沙箱外运行同一份 `./build/GlassVaultTests`，新增检查及原有六组测试全部通过，覆盖硬件密钥、age、OpenSSH、CLI、权限及授权回归。损坏数据测试会按预期输出拒绝加载日志。
- 运行 `./build.sh`，本地开发版编译及代码签名校验通过。产物位于 `build/GlassVault.app`。

仅运行文件及协议测试时，可先执行 `./build.sh --build-tests`，再执行 `./build/GlassVaultTests --file-tests`。
