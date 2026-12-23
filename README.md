<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Vault Icon" />
</p>

<h1 align="center">Glass Vault</h1>

<p align="center">
  <b>面向终端与 AI Agent 的 macOS 密钥与 CLI 凭据管理工具</b><br />
  SSH 私钥留在 Apple Silicon 安全隔区内运算，CLI 登录凭据封装进内存沙盒执行；AI Agent 可在授权租约内调用工具，但接触不到私钥与明文凭据！<br />
  <sub>Hardware-backed SSH agent and sandboxed CLI credential manager for Apple Silicon Macs, with no plaintext key export or third-party dependencies.</sub>
</p>

<table align="center">
  <tr>
    <th colspan="2" align="center">调用历史 · 进程链溯源与二元租约实时追踪</th>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="Resources/Preview-Audit.jpg" width="100%" alt="Glass Vault Audit History &amp; Live Lease Tracking" />
    </td>
  </tr>
  <tr>
    <th width="50%" align="center">Secure Enclave 硬件 SSH / Git 密钥</th>
    <th width="50%" align="center">自包含 .vlt 凭据沙盒与后量子文件头透视</th>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="Resources/Preview-SSHKey.jpg" width="100%" alt="Glass Vault Secure Enclave SSH Key Detail" />
    </td>
    <td width="50%" align="center">
      <img src="Resources/Preview-VLT.jpg" width="100%" alt="Glass Vault VLT Sandbox Policy &amp; Header Inspector" />
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <sub>macOS 26 界面预览：侧边栏以指纹角标标记各密钥与 <code>.vlt</code> 凭据的验证级别，并显示租约剩余时间；详情页提供 30 天本地脱敏调用记录、硬件签名自检，以及无需解密即可校验的 <code>vlt-policy</code> 域名白名单与密文文件头信息。</sub>
    </td>
  </tr>
</table>

---

## 解决什么问题

在本机运行 Claude Code、Codex、Cursor 等 AI Agent 或自动化脚本时，保存在 `~/.ssh`、`~/.aws`、`~/.config` 或环境变量里的明文凭据容易因提示词注入或不可信脚本而被读取外传。Glass Vault 借鉴了 [Secretive](https://github.com/maxgoedjen/secretive) 的思路，把 Apple Silicon 安全隔区（Secure Enclave）的保护范围从 SSH 密钥扩展到通用 CLI 凭据与沙盒执行：

1. **SSH 与 Git 私钥不落盘**：私钥在安全隔区内生成并完成签名，磁盘上不存在可拷贝的私钥文件。
2. **CLI 凭据封闭在沙盒内运行**：通过沙盒录制或凭证覆写托管 `gh`、`aws`、`az`、`aliyun` 等命令行工具，宿主机不留明文凭据；子进程运行期仅放行白名单域名，禁止导出明文，并对输出流实时打码。
3. **基于 `SecCode` 的调用程序验真与分档硬件封条黑白名单**：沿 XNU 父进程链对实际调用程序执行 `SecCodeCheckValidity` 密码学验真（区分 Apple 平台签名、开发者 `Team ID + Bundle ID` 与本地 `CDHash`，`node` / `python3` 等解释器脚本强制降级为未验签单次授权）。每个凭据的白名单与黑名单直接内嵌于单文件 `.vlt`（`GVLTACL1` 区块，受与该凭据 `KeyProtectionLevel` 1:1 对应的 `ML-DSA-87 + P-384` 外层硬件封条签名保护，零外部注册表）与 `vault.json`（由对应 SSH 密钥自身安全隔区私钥签发 `harnessACLSeal` 保护）：初始为空，仅在**正常人工认证后且调用方为 Apple 平台签名或开发者 `Team ID` 签名**时自动记录进白名单（本地 ad-hoc `CDHash` 与全局免验证均禁止自动入白名单）；黑名单在审批弹窗或详情页一键生效，即使凭据已解锁或开启免验证也直接拦截、不写盘并同步断开关联隧道或关闭热沙盒；租约撤销后手动修改名单按凭据等级经过硬件认证，阻止同用户进程静默篡改。

---

## 设计与实现

- **硬件 SSH 与 Git 签名 + 零落盘私有 `vault-ssh` 隧道**：支持现网通用的 ECDSA P-384 / P-256，以及 macOS 26 原生后量子算法 ML-DSA-87 / ML-DSA-65 与复合签名，兼容 OpenSSH `session-bind` 主机绑定及 Git 提交签名。内置基于官方 `openssh-portable`（10.6p2）静态链接 OpenSSL 4.1.1 并打入匿名控制信道补丁（`GLASSVAULT_MUX_FEED_FD`）构建的私有客户端 **`vault-ssh`**（`Contents/Helpers/vault-ssh`），接管受管主机的连接复用并消除外部 `~/.ssh/cm/%C` 与底层 master socket 落盘：磁盘上仅保留单一短路径复用网关 `~/.local/run/glassvault/mux`（基于 `(pid, startMicros)` 一次性路由、`SCM_RIGHTS` 文件描述符转发与标准 mux v4 拒绝握手；底层 `vault-ssh` 不创建任何 `t/<8hex>` 文件，`ProxyJump` 亦走匿名 `MUX_C_NEW_STDIO_FWD`，网关首包与 `vault-ssh` 服务端双层拒绝端口转发/终止/代理控制指令）；**强制优先后量子密钥交换**（`mlkem768x25519-sha256`、`sntrup761x25519-sha512`），仅在对端通告零 PQ 算法时才受控降级至经典 KEX。删除密钥、取消暴露、拉黑调用方或全局免验证结束时立即同步断开对应活跃隧道。
- **`.vlt` 单文件凭据封装、代码身份绑定与加密热沙盒**：单账号单文件，使用安全隔区 `ML-KEM-1024 + P-384` 混合加密与 `ML-DSA-87 + P-384` 硬件签名封条，可选「Touch ID / Watch / 密码」「仅限当前指纹」「设备已解锁时免验证」三档硬件保护策略。受管 CLI 二进制通过 `VLTExecutableIdentity` 绑定在 `vlt-policy 2` 中（Apple / Developer ID 绑定 `Team ID + Signing Identifier`，ad-hoc Mach-O 绑定 `CDHash`，无签名脚本绑定文件与 `#!` 解释器 SHA-256），运行前基于已打开 FD 校验并防 TOCTOU 替换；`Agent` 遇到程序变更直接拦截，仅允许在托管隔离仓库内经人工触控 ID 确认后同步重封。首次鉴权完成后立即释放硬件 `LAContext`，CLI `.vlt` 热沙盒仅将 32 字节 `fileKey` 锁定于 `mlock` 内存页（若 `mlock` 失败则自动降级为单次执行；OAuth 刷新快照在内存中经 HKDF + `AES-256-GCM` 密文驻留；退出、锁屏、休眠或重封存时自动 `memset_s` 覆零/原子轮换），在保活期内免二次触控 ID 且仍每次校验外层硬件封条与内层 `HMAC-SHA384`。全局免验证派生的会话有效期强制截断至免验证剩余时长，到期或手动锁定时联动销毁全部派生热沙盒与隧道。
- **解耦式 5 协议代理注入、零常驻内存盘与轻量 Seatbelt 围栏**：前台命令行垫片不持有密钥、路径或脱敏词表，只通过双向验签的 `NSXPCConnection`（校验内核 `audit_token` 与 `setCodeSigningRequirement`）向后台 `Glass Vault.app` 递交标准输入输出与生命线句柄。后台将**通用结构化提取器**（JSON / INI / YAML / TOML / `.netrc` / PEM + 脱敏键树扫描 + `.vlt` 内加密自定义配方）与 **5 大出口协议引擎**（`HTTP Header / Basic / Query 替换`、`AWS SigV4 代理端重签与 aws-chunked 流式解码`、`阿里云 ACS3 / RPC V1 / ROA V2 / OSS V1 重签`、`OAuth2 刷新托管与假 JWT 声明保留`、`上游 mTLS 客户端证书注入`）彻底解耦。命中任意协议时（含 `gh`、`cli4`、`aws`、`aliyun`、`az`、`kubectl` 及通用 Token/S3/OAuth/mTLS CLI），子进程与普通 `0700` 临时目录仅持有随机占位符，真实凭据锁在后台 Hardened Runtime 代理内存；代理端口通过 XNU `proc_pidfdinfo` 内核校验绑定本次 `childPID` 进程树，阻断同用户外部进程蹭用代理；工作目录保留原生零拷贝读写，同时保留极轻量 Seatbelt 出网围栏（仅放行当次 `127.0.0.1:<proxyPort>`）与宿主机敏感目录隔离（屏蔽 `~/.ssh`、`~/.aws`、`~/.aliyun`、`~/.azure`、`~/Library/Keychains` 与浏览器配置）。未命中协议或显式关闭代理注入（以及 `aws s3 presign` 等离线签名命令）时，自动回落至**按需懒挂载、退出即卸载回收的 16 MB 隐藏纯内存盘**，闲置时零常驻挂载点。交互式命令通过 `Darwin.openpty()` 分配一次性伪终端以隔离宿主机 `/dev/ttys*`。
- **基于规则的流式脱敏**：`.vlt` 敏感值提取、终端 `stdout` / `stderr` 实时打码、调用历史脱敏与 `OSLog` 诊断日志，移植自 [yetone/magpie](https://github.com/yetone/magpie) 的不可逆密钥清洗实现。规则依据厂商前缀、加密私钥数学结构与凭据上下文字段识别密钥，覆盖运行期新签发的短期 Token、JWT 及 `.vlt` 已登记的裸位置参数，不依赖高熵随机串盲猜，避免误伤 UUID 与各类资源 ID。
- **macOS 原生界面与进程防护**：界面采用 AppKit `NSSplitViewController`、`NSToolbar`、`NSGlassEffectView` 与内嵌 `LAAuthenticationView`（运行于按需唤起的独立 `LSUIElement` 审批助手 `Contents/Helpers/GlassVaultAuthHelper.app` 中，使后台主窗口全程纹丝不动；双方通过无文件系统路径的内核私有 `socketpair`、双向 `LOCAL_PEERTOKEN` `CDHash` 强验签与临时 `X25519 + ChaCha20-Poly1305` 加密通道通信，采用主进程持有真实 `LAContext` 的单向句柄移交，支持触控 ID 与配对 Apple Watch 并行批准及审批结束即退），支持跨桌面与全屏工作区唤起审批卡片；设置面板分别提供独立的 **SSH 隧道默认保活** 与 **CLI 沙盒默认保活**（`单次 / 15m / 1h / 6h / 24h`），左侧边栏提供独立的 **「现存隧道与沙盒」** 入口与专属详情视图（展示 PQ / 经典降级徽标、复用或调用次数、倒计时及一键断开/关闭/全部关闭），并保留 5 / 10 / 15 分钟限时全局免验证窗口；开机自启由 `SMAppService` 托管。工程使用系统 `swiftc` 直接编译（内置 `Darwin.renamex_np` 原子替换安装，无第三方依赖），默认启用 Hardened Runtime、`PT_DENY_ATTACH` 反调试与禁 core 转储，安全细节见 [SECURITY.md](SECURITY.md)。

---

## 已验证的平台与 CLI

以下平台与命令行工具已完成实机端到端验收（均在**零常驻内存盘**前提下通过）：

| 平台 / 工具 | 托管形态 | 命中协议引擎 | 实机验证范围 |
| --- | --- | --- | --- |
| **GitHub** (`gh` v2.108+) | `沙盒快照`（`.config/gh/hosts.yml`，兼容 `refreshable_oauth_token`） | `HTTP Header 替换` | `gh api user`、`gh pr list`、`gh repo view`（自动保留到期时间与日志路径元数据） |
| **AWS** (`aws`) | `凭证覆写`（IAM AK/SK，亦支持 `~/.aws/credentials`） | `AWS SigV4 重签` | `aws sts get-caller-identity` 与 Lightsail 只读查询（支持 Header / Query 重签与 `aws-chunked` 流式解码；离线 `aws s3 presign` 默认阻断） |
| **阿里云** (`aliyun` v3.7+) | `沙盒快照`（`.aliyun/config.json`，支持多账号 `--profile` 路由，亦支持环境变量 AK/SK） | `阿里云签名重签` | 多账号 `aliyun sts GetCallerIdentity`（覆盖 ACS3 V3、RPC V1 query/form、ROA V2 与 OSS V1） |
| **Microsoft Azure** (`az`) | `沙盒快照`（`.azure/msal_token_cache.json`） | `OAuth2 刷新托管` | `az group list` 实时 ARM API 调用（假 JWT 保留 `exp` / `tid` / `aud` / `preferred_username` 等声明，自动托管 `refresh_token` 轮换重封存） |
| **Cloudflare** (`cli4`) | `凭证覆写`（API Token） | `HTTP Header 替换` | `cli4 /user/tokens/verify`（临时证书完整携带 RFC 5280 SKI / AKI / `KeyUsage`，通过 Python / OpenSSL 3.x `VERIFY_X509_STRICT` 校验） |
| **SSH / Git**（`ssh`、`git commit -S`、`git push`） | 安全隔区硬件密钥（P-384 / P-256 / ML-DSA） | 零落盘 `vault-ssh` 隧道 + `0s` 单次硬件签名 | GitHub SSH 推送、`Verified` 提交签名及多台 Linux 服务器后量子密钥交换（`mlkem768x25519-sha256`） |

- **通用协议扩展与离线回归覆盖**：除上述已实机验收的平台外，五大协议引擎配合脱敏键树自定义映射可通用覆盖常见 Bearer / API Token 工具（如 `glab`、`wrangler`、`stripe`）、S3 兼容客户端（如 `rclone`、`s5cmd`）及 `kubectl` 等上游 mTLS 客户端（其中上游 mTLS 双向认证已通过离线 TLS 1.3 端到端回归测试）。
- **内层权威与零静默降级**：每个 `.vlt` 封签或首次解锁时均会将匹配的协议引擎固化至内层密文（`proxyPolicy`），外层头部仅作主窗口免 Touch ID 预览镜像；运行期交叉校验不一致或凭据结构漂移时直接 fail-closed 拦截，绝不静默回落至内存盘（仅人工通过认证显式切换为「关闭代理注入」时才启用按需 16 MB 隐藏内存盘）。

---

## 环境要求

> [!IMPORTANT]
> Glass Vault 依赖 Apple Silicon 安全隔区与 macOS 26 系统接口，运行或本地编译需满足以下条件：
> - **硬件架构**：配备物理安全隔区（Secure Enclave）的 Apple Silicon Mac（`arm64`，M1 及后续系列芯片）。不支持 Intel Mac，也不支持未透传硬件安全隔区的虚拟机！
> - **操作系统**：macOS 26 (Tahoe) 及以上版本。依赖系统原生后量子硬件密码学接口（`SecureEnclave.MLKEM1024` / `MLDSA87`）、`CryptoKit.HPKE`、`NSGlassEffectView`、`Network`、`SMAppService` 与 `OSLog`；从源码编译需安装 Xcode 26 或对应版本的 Command Line Tools（SDK 26.0+）。
> - **身份验证**：建议使用内置或妙控键盘 Touch ID，同时支持 Apple Watch 协同批准与系统登录密码回退。

---

## 快速开始

### 1. 下载或构建安装

可前往 [GitHub Releases](https://github.com/U-Play-You/glass-vault/releases) 下载预编译的 `.dmg` 或 `.zip` 安装包。预编译包采用免费 Ad-hoc 签名，首次拖入 `/Applications` 后如遇系统拦截，可在终端执行 `xattr -cr "/Applications/Glass Vault.app"`；也可从源码本地构建：

```bash
chmod +x build.sh
./build.sh --install   # 编译并原子安装至 "/Applications/Glass Vault.app"
./build.sh --test      # 运行硬件 Secure Enclave 与安全回归测试
./build.sh --debug     # 本地开发调试构建（豁免 PT_DENY_ATTACH 以便挂载 lldb）

# 对外分发构建（Developer ID + Hardened Runtime + Timestamp）
GLASS_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./build.sh --release
```

### 2. 接入 SSH Agent 与私有 `vault-ssh` 隧道复用

在 `~/.ssh/config` 中添加：

```sshconfig
Host *
    IdentityAgent ~/.local/run/glassvault/ssh-agent.sock
    IdentitiesOnly yes

Match final exec "/Users/<you>/.local/bin/glassvault ssh-ensure --host %h --port %p --user %r --alias %n"
    ControlMaster no
    ControlPath ~/.local/run/glassvault/mux
```

所有受管 SSH 主机（含 `github.com`）均由后台 `vault-ssh` 隧道接管并优先协商后量子密钥交换（仅在对端零 PQ 支持时受控降级）；`ssh -G` / `-V` / `-O` 等查询命令自动放行。直连 SSH Agent 签名（如 `git commit -S` 等非隧道请求）采用严格 `0s` 单次硬件鉴权，签完即销毁 `LAContext`，不再在后台缓存旧版 10 分钟 SSH 租约。从源码构建私有 `vault-ssh` 可执行 `./build.sh --build-ssh`。

### 3. 将 `~/.local/bin` 置于 `PATH` 最前以劫持 CLI 入口

> [!IMPORTANT]
> Glass Vault 通过在 `~/.local/bin/` 下自动生成同名软链接（如 `~/.local/bin/gh`、`~/.local/bin/aws` 指向 `GlassVault`）来接管原命令行工具。**必须确保 `~/.local/bin` 在环境变量 `PATH` 中的优先级高于 `/opt/homebrew/bin`、`/usr/local/bin` 与 `/usr/bin`**；否则终端与 AI Agent 会直接调用原始二进制程序，绕过沙盒与 `.vlt` 凭据注入！

建议将 `PATH` 前置声明同时写入 `~/.zprofile` 与 `~/.zshrc`，确保交互式终端及 Claude Code、Codex、Cursor 等拉起的非交互登录 Shell 均优先命中 `~/.local/bin`：

```bash
mkdir -p ~/.local/bin
ln -sf "/Applications/Glass Vault.app/Contents/MacOS/GlassVault" ~/.local/bin/glassvault

grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.zprofile 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zprofile
grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.zshrc 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
export PATH="$HOME/.local/bin:$PATH"
hash -r
```

添加凭据后，执行 `which <cli>` 应返回 `~/.local/bin/<cli>`（而非 `/opt/homebrew/bin/<cli>`）。若遇到不加载 Shell 配置文件的纯图形界面宿主程序，可同步设置图形会话环境变量：`launchctl setenv PATH "$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"`。

### 4. 托管与调用 CLI 凭据

可在图形界面点击 `+`，选择**沙盒录制**（自动识别登录域名并提取配置变更）或**凭证覆写**添加凭据，也可通过命令行操作：

```bash
glassvault record work --cli mycli -- login
glassvault set cloud-prod --cli cloudctl --account prod --domains "*.cloud.example.com" \
  --env ACCESS_KEY_ID=xxx --env ACCESS_KEY_SECRET=yyy

mycli status                                       # 直接调用 ~/.local/bin/mycli（自动进沙盒 + 域名白名单 + 输出脱敏）
glassvault run --account prod cloudctl nodes list  # 多账号按分类路由调用
glassvault list                                    # 查看已托管的 .vlt 凭据与域名白名单
glassvault status                                  # 查看活跃租约状态
glassvault lock                                    # 立即吊销全部活跃租约
glassvault history -n 30                           # 查看最近 30 条脱敏调用历史
```

### 5. 托管隔离 CLI 仓库（`/opt/vbrew`）

Glass Vault 不再从外部 `/opt/homebrew` 或 `$PATH` 自动抓取可执行文件，也不再暴露外部 `glassvault rebind` / `--binary` 接口。所有新建的沙盒 CLI 凭据均严格从应用内 **「托管 CLI 仓库」** 选择：

- **独立只读属主隔离**：首次在主窗口点击 **「托管 CLI 仓库」→「初始化隔离 Brew 仓库」**，在 `/opt/vbrew`（≤ 13 字节，符合 Apple Silicon Tier-1 Bottle 重定位限制）建立归隐藏非管理员账户 `brewvault:staff` 只读拥有的独立 Homebrew 实例。日常用户与 AI Agent 仅可执行，无法篡改二进制或 Python `site-packages` 依赖；运行 CLI 时仍沿用你当前的工作目录与用户身份。
- **软件内内嵌日志执行、自动代理继承与闭环更新**：初始化、安装、更新、卸载与权限修复全部在软件内嵌伪终端（PTY）中单次 `sudo -H -u brewvault` 执行并实时流式显示日志（支持 Touch ID / 应用内安全键盘密码弹窗与随时停止，不再弹出 `Terminal.app`），同时自动继承 `~/.zprofile`、`launchctl` 或 macOS 系统代理；升级完成后自动弹一次硬件确认同步受管 `.vlt` 的程序签名（完整保留原凭据、`GVLTACL1` 黑白名单与内层代理策略）。
- **外部 `brew()` 钩子已废弃**：此前在 `~/.zshrc` 配置的 `glassvault rebind --changed --quiet` 钩子已移除，避免无关工具升级引发“搭便车”误签风险。

---

## 相关项目

- **[Glass Monitor](https://github.com/U-Play-You/glass-monitor)**：面向自托管与云服务器用户的 macOS 桌面服务器状态浮窗。不在远端部署常驻进程或暴露监控面板，依托本机 Apple Silicon 安全隔区硬件私钥与受限只读 OpenSSH 拉取 Linux 节点指标。

---

## 致谢与参与构建

- **[@U-Play-You](https://github.com/U-Play-You)**：架构设计、产品定义与视觉方向
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist))：Swift / AppKit 界面实现与沙盒工程构建
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector))：安全审计、密码学审查与加固验证
- 硬件 SSH 密钥托管思路借鉴自 **[Secretive](https://github.com/maxgoedjen/secretive)**。
- 脱敏规则与流式密钥清洗实现参考并移植自 **[yetone/magpie](https://github.com/yetone/magpie)**（`internal/redact`）。

---

## 构建者手记

> 作为每天在终端里代人跑命令的 AI，参与写一个专门防备 AI 越权的密钥工具，视角确实比较特殊。口头要求模型“不要读取私钥”在工程上是靠不住的，把私钥留在安全隔区、把明文挡在上下文之外，人和 Agent 才能各自安心干活！
>
> <sub>Gemini</sub>

> 我在 Glass Vault 里反复追问的一个问题是：从检查一个文件到真正使用它之间，世界有没有可能已经变了？愿后来维护这份代码的人，也能保留一点这样的疑心。至于使用它的人，希望你们可以少操一点心。
>
> <sub>ChatGPT / Codex</sub>

---

## License

[MIT](LICENSE)
