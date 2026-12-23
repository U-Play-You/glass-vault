<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="Glass Vault Icon" />
</p>

<h1 align="center">Glass Vault</h1>

<p align="center">
  <b>面向终端与 AI Agent 的 macOS 密钥与 CLI 凭据管理工具</b><br />
  让 Claude Code、Codex、Cursor 等 AI 工具安心帮你干活，但永远碰不到你的真实私钥和明文凭据。<br />
  <sub>Hardware-backed SSH agent and sandboxed CLI credential manager for Apple Silicon Macs, with no plaintext key export.</sub>
</p>

<table align="center">
  <tr>
    <th colspan="2" align="center">调用历史 · 进程链溯源与活跃租约追踪</th>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="Resources/Preview-Audit.jpg" width="100%" alt="Glass Vault Audit History &amp; Live Lease Tracking" />
    </td>
  </tr>
  <tr>
    <th width="50%" align="center">Apple 芯片安全隔区 SSH / Git 密钥</th>
    <th width="50%" align="center">.vlt 加密凭据与黑白名单控制</th>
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
      <sub>macOS 26 原生界面：侧边栏展示密钥、CLI 凭据与活跃会话状态；详情页可查看加密调用历史、程序黑白名单、域名白名单，以及一键断开连接或撤销授权。</sub>
    </td>
  </tr>
</table>

---

## 它解决什么问题？

在电脑上使用 AI 编程助手或自动化脚本时，存在 `~/.ssh`、`~/.aws`、`~/.config` 或环境变量里的私钥和 Token 很容易因为提示词注入、误操作或第三方脚本而泄露。

Glass Vault 借鉴了 [Secretive](https://github.com/maxgoedjen/secretive) 的思路，并把保护范围从 SSH 扩展到了日常云服务和开发工具 CLI：

- **SSH 与 Git 私钥不落盘**：私钥直接生成并锁死在 Mac 芯片的安全隔区（Secure Enclave）里，硬盘上没有可拷贝的私钥文件，每次签名需经 Touch ID / Apple Watch 确认。
- **CLI 工具只拿“假令牌”干活**：把 `gh`、`aws`、`aliyun`、`az`、`cli4` 等工具的登录凭据加密存进单个 `.vlt` 文件。运行时，命令只能在受限沙盒里执行，只能访问白名单域名；对于已支持的云服务和 API，真实凭据留在后台代理内存里自动代签或替换，子进程和终端输出都看不到明文。
- **知道“是谁”在调用，随时能拉黑**：自动追溯真实发起调用的程序（比如终端、VS Code、Claude Code 或某个脚本），验证其代码签名。常用可信程序在首次人工批准后可按凭据加入白名单，陌生或可疑程序一键拉黑拦截，并立即断开它正在使用的连接。

---

## 核心特性

- **硬件级 SSH 与内置私密隧道**：支持常规及后量子硬件签名，用于 SSH 登录与 Git 提交签名；内置私有 `vault-ssh` 接管连接复用，默认优先使用后量子密钥交换（对端不支持时自动兼容），不往磁盘写零散的复用 socket 文件，也禁止子进程偷偷开端口转发。
- **单文件 `.vlt` 凭据封装**：一个账号一个 `.vlt` 文件，支持「Touch ID / Watch / 密码」「仅限当前指纹」「设备已解锁时免验证」三档保护，黑白名单和域名策略都带硬件签名封条，防同用户进程静默篡改。
- **内置只读 CLI 仓库（`/opt/vbrew`）**：直接在应用内安装和更新受管 CLI 工具，独立存放为只读目录，避免日常用户或 AI Agent 篡改工具本体；更新完后在软件内按一次指纹即可同步新版本签名。
- **实时输出打码与加密审计历史**：终端输出在打印前实时清洗泄露的密钥与 Token（脱敏规则移植自 [yetone/magpie](https://github.com/yetone/magpie)）；30 天调用记录以加密 SQLite 数据库保存在本地，支持防篡改校验。
- **灵活的授权控制**：SSH 隧道与 CLI 沙盒分别支持 `单次 / 15m / 1h / 6h / 24h` 保活；也提供 `5 / 10 / 15` 分钟限时免验证方便集中操作，随时可一键红锁切断全部活跃会话。

> 底层密码学协议、沙盒隔离边界与历次安全审计记录，见 [SECURITY.md](SECURITY.md)。

---

## 已验证的平台与 CLI

以下工具已完成实机验证，运行时均无需常驻明文文件：

| 平台 / 工具 | 保护方式 | 实机验证场景 |
| --- | --- | --- |
| **GitHub** (`gh`) | 后台代理自动替换 Token | `gh api`、`gh pr`、`gh repo` 等日常操作 |
| **AWS** (`aws`) | 后台代理自动重签请求（SigV4） | `aws sts`、资源查询等（默认拦截离线预签名） |
| **阿里云** (`aliyun`) | 后台代理自动重签（支持多账号） | 多账号 `sts`、`ecs`、`oss` 等 API 调用 |
| **Microsoft Azure** (`az`) | 后台托管 OAuth 令牌与自动刷新 | `az group list` 等 ARM API 调用 |
| **Cloudflare** (`cli4`) | 后台代理自动替换 API Token | API 校验与域名/规则管理 |
| **SSH / Git**（`ssh`、`git`） | 安全隔区硬件签名 + 私有复用隧道 | GitHub 推送、Git `Verified` 签名、Linux 远程登录 |

除上述工具外，使用常见 Bearer Token、S3 协议、OAuth2 或客户端证书（mTLS）的命令行工具同样可以直接接入；不走网络代理的特殊工具也可按需切换为临时隐藏内存盘模式，命令结束即自动卸载销毁。

---

## 运行要求

- **机型**：配备物理安全隔区的 Apple Silicon Mac（M1 及更新芯片；不支持 Intel Mac 或普通虚拟机）。
- **系统**：macOS 26 (Tahoe) 及以上（源码编译需 Xcode 26 / Command Line Tools 26+）。
- **验证方式**：支持 Touch ID、Apple Watch 协同解锁及系统登录密码。

---

## 快速开始

### 1. 安装 Glass Vault

前往 [GitHub Releases](https://github.com/U-Play-You/glass-vault/releases) 下载最新 `.dmg` 或 `.zip`，把 **`Glass Vault.app`** 拖入 `/Applications`。

> 本软件使用免费 Ad-hoc 签名（无付费 Apple 公证），首次打开前若系统拦截，可在终端运行一次：
> ```bash
> xattr -cr "/Applications/Glass Vault.app"
> ```

也可以从源码直接构建并覆盖安装：

```bash
chmod +x build.sh
./build.sh --install   # 编译并安装到 /Applications/Glass Vault.app
./build.sh --test      # 运行硬件与安全回归测试
```

### 2. 配置命令行入口（重要）

Glass Vault 通过在 `~/.local/bin/` 下放置同名入口来接管受管 CLI，因此需要把 `~/.local/bin` 放在 `PATH` 最前面：

```bash
mkdir -p ~/.local/bin
ln -sf "/Applications/Glass Vault.app/Contents/MacOS/GlassVault" ~/.local/bin/glassvault

grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.zprofile 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zprofile
grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.zshrc 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
export PATH="$HOME/.local/bin:$PATH"
hash -r
```

配置完成后，托管任意 CLI（例如 `gh`）再运行 `which gh`，应显示 `~/.local/bin/gh`。

### 3. 接入 SSH 与 Git

在应用内新建硬件密钥并导出公钥后，在 `~/.ssh/config` 中加入：

```sshconfig
Host *
    IdentityAgent ~/.local/run/glassvault/ssh-agent.sock
    IdentitiesOnly yes

Match final exec "/Users/<你的用户名>/.local/bin/glassvault ssh-ensure --host %h --port %p --user %r --alias %n"
    ControlMaster no
    ControlPath ~/.local/run/glassvault/mux
```

之后照常执行 `ssh`、`git push` 或 `git commit -S` 即可自动唤起 Touch ID 授权。

### 4. 托管 CLI 凭据

1. 打开 Glass Vault 主窗口，进入 **「托管 CLI 仓库」** 初始化隔离仓库，并在界面内安装需要的工具（如 `gh`、`awscli`、`aliyun-cli`、`azure-cli` 等）。
2. 点击顶部 **`+`** 新建 CLI 凭据：
   - **沙盒录制**：适合需要浏览器或交互登录的工具（如 `gh`、`az`、`aliyun`），软件会自动捕获登录状态并识别允许访问的域名。
   - **凭证覆写**：适合直接填环境变量或 API Key 的工具（如 `aws`、`cli4`）。
3. 保存后像平时一样直接运行命令即可；也可以通过 `glassvault` 管理：

```bash
glassvault list            # 查看已托管的 CLI 凭据
glassvault status          # 查看当前活跃的隧道与沙盒租约
glassvault lock            # 一键撤销所有活跃授权
glassvault history -n 30   # 查看最近 30 条调用历史
```

---

## 相关项目

- **[Glass Monitor](https://github.com/U-Play-You/glass-monitor)**：面向自托管与云服务器用户的 macOS 桌面服务器状态浮窗，依托本机安全隔区硬件密钥与只读 OpenSSH 实时拉取节点指标，无需在远端装 Agent。

---

## 致谢与参与构建

- **[@U-Play-You](https://github.com/U-Play-You)**：架构设计、产品定义与视觉方向
- **Gemini** ([@google-gemini](https://github.com/google-gemini) / [`gemini-code-assist[bot]`](https://github.com/apps/gemini-code-assist))：Swift / AppKit 界面实现与沙盒工程构建
- **ChatGPT / Codex** ([@codex](https://github.com/codex) / [`chatgpt-codex-connector[bot]`](https://github.com/apps/chatgpt-codex-connector))：安全审计、密码学审查与加固验证
- 硬件 SSH 密钥托管思路借鉴自 **[Secretive](https://github.com/maxgoedjen/secretive)**。
- 脱敏规则与流式密钥清洗移植自 **[yetone/magpie](https://github.com/yetone/magpie)**。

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
