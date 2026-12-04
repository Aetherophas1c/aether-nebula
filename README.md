# Aether Nebula

**Aether Nebula** 是一款全栈开源的跨平台隐私防关联指纹浏览器管理控制台：桌面原生 WebView 零管理端口架构 + **Xray / Mihomo** 双引擎代理隔离 + 深度定制 **Fingerprint-Chromium `158.0.8127.36`** 17 补丁栈 + **WebDAV / S3 端到端加密云同步** + **内置 GitHub Mod 商城** + **远程 Web 控制台 & 双模式原生 MCP Server**。

> **开源协议**：本项目主程序与 Chromium 158 补丁栈采用 **[MIT License](LICENSE)** 开源；第三方运行时依赖、开源字体包及社区 Mod 数据集的独立许可见 **[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)**。

---

## 核心特性

- **零管理端口桌面架构 & 100% 离线前端**：PyWebView 原生窗口（Edge WebView2 / WKWebView / WebKitGTK）以 `http_server=False` 纯 IPC 通信；前端 UI 与所有 Mod 界面均由 CI 静态审计保证零 `http(s)://` 外链请求，支持 Claude Warm Alabaster（浅色）/ Warm Obsidian（深色）双主题。
- **跨平台指纹一致性（Fingerprint-Chromium `158.0.8127.36` · 17 补丁栈）**：见 [`chromium-patches/v158/`](chromium-patches/v158/README.md)。覆盖 UA / Client Hints、硬件并发与 8 GB 内存上限、ICU/V8 时区与原生 `--lang` 隔离、图内 DSP 音频微扰与 `48 kHz` 采样率对齐、三端进程私有字体注入、文本边界限定 Canvas 噪点、`ClientRects` 同步微偏、1:1 WebGL/WebGPU 硬件画像与扩展裁剪、全语种 `speechSynthesis` 隔离、自适应 rAF 刷新率、原生 Blink `window.screen` / DPR / CSS `@media` / `Sec-CH-DPR` 一致性。
- **Xray / Mihomo 双引擎代理隔离与防泄露**：每个指纹环境独占本地 `127.0.0.1` SOCKS5 端口、黑洞兜底策略、Chromium `--host-resolver-rules` 防 DNS 泄露与 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 防 WebRTC 泄露；支持 VLESS/Reality/链式代理及 Clash/Mihomo 订阅导入。
- **加密盘门卫与跨系统环境迁移**：所有敏感数据库（`vault.db`）、浏览器目录、Cookie 与 Mod 数据严格隔离在加密工作区；支持 `.nebula` 加密文件包与剪贴板胶囊跨 Windows / macOS / Linux 迁移，自动处理 `os_crypt` 剥离与离线 CDP Cookie 还原。
- **WebDAV / S3 端到端加密云同步与整库快照**：零重型依赖（纯标准库 + `httpx`）支持 WebDAV（Nextcloud / 坚果云 / Alist / 群晖）与 S3 兼容存储（Cloudflare R2 / AWS S3 / MinIO / 阿里云 OSS / 腾讯云 COS），全部数据上传前强制客户端 `NEBENC01`（PBKDF2 + CTR + HMAC-SHA256）加密，支持三向差异对比、显式冲突解决与定时快照轮转。
- **环境多选与悬浮批量操作栏**：支持 Shift 范围多选，一键批量错峰启动、关闭、分组、轮询/随机分配代理节点、并发测速与时区校准、批量生成离线 Chromium 158 真实浏览足迹、批量导出/云推送与容错删除。
- **内置 GitHub Mod 商城与零重编插件生态**：支持官方商城目录与任意 GitHub 仓库/Release `.zip` 二段安全安装（HTTPS-only / SSRF 防护 / Zip Slip / 符号链接 / Zip Bomb 校验 + SHA-256 摘要 + 权限预览确认后原子热重载）；自下个客户端版本起客户端默认零内置 Mod，全部社区插件按需一键安装。
- **可选远程 Web 控制台 & 双模式原生 MCP Server（AI Agent 接入）**：默认严格关闭且仅绑定 `127.0.0.1`；开启后支持浏览器远程管理（PBKDF2 密码、`HttpOnly; SameSite=Strict` 会话、IP/CIDR 白名单与防爆破锁定）以及 **`stdio`**（`--mcp`）与 **`Streamable HTTP`**（`/mcp`）双模式 MCP Server，提供 **27 个 MCP Tools** 与 **4 个 Resources**。

---

## 预编译客户端下载（`v1.4.0`）

前往 **[GitHub Releases (`v1.4.0`)](https://github.com/Aetherophas1c/aether-nebula/releases/tag/v1.4.0)** 或直接下载对应平台安装包（已内置定制 `Fingerprint-Chromium 158.0.8127.36`、三端开源度量兼容字体包及 `Xray` / `Mihomo` 双核心）：

| 操作系统与架构 | 安装包 / 便携版下载直链 | 大小 |
| :--- | :--- | ---: |
| **Windows x64（安装版，推荐）** | [Aether-Nebula-Setup-1.4.0-x64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-Setup-1.4.0-x64.exe) | 225 MB |
| **Windows x64（免安装便携版）** | [Aether-Nebula-v1.4.0-win-x64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-win-x64-portable.zip) | 295 MB |
| **Windows ARM64（安装版）** | [Aether-Nebula-Setup-1.4.0-arm64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-Setup-1.4.0-arm64.exe) | 209 MB |
| **Windows ARM64（便携版）** | [Aether-Nebula-v1.4.0-win-arm64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-win-arm64-portable.zip) | 281 MB |
| **macOS Apple Silicon (`arm64`)** | [Aether-Nebula-v1.4.0-macos-arm64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-macos-arm64.dmg) | 275 MB |
| **macOS Intel (`x86_64`)** | [Aether-Nebula-v1.4.0-macos-x86_64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-macos-x86_64.dmg) | 291 MB |
| **Linux x64（便携版）** | [Aether-Nebula-v1.4.0-linux-x64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-linux-x64.tar.gz) | 386 MB |
| **Linux ARM64（便携版）** | [Aether-Nebula-v1.4.0-linux-arm64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-linux-arm64.tar.gz) | 471 MB |
| **社区精选 Mod (`ai_login` v1.1.0 · 作者：余元)** | [nebula-mod-ai_login-v1.1.0.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/nebula-mod-ai_login-v1.1.0.zip) | 31 KB |
| **社区精选 Mod (`gpt_reset` v1.2.2 · 作者：owlcity)** | [nebula-mod-gpt_reset-v1.2.2.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/nebula-mod-gpt_reset-v1.2.2.zip) | 880 KB |
| **SHA-256 校验清单** | [SHA256SUMS.txt](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/SHA256SUMS.txt) | 1 KB |

### 首次运行提示

- **Windows**：直接运行安装版或解压便携版运行 `Nebula.exe`（支持 `Nebula.exe --mcp` 启动 stdio MCP Server）。
- **macOS**：将 `Aether Nebula.app` 拖入 `/Applications`，首次因本地 Ad-hoc 签名如遇拦截可在终端执行一次：
  ```bash
  xattr -cr "/Applications/Aether Nebula.app"
  ```
- **Linux**：解压 `.tar.gz` 后运行 `./aether-nebula`（支持 `./aether-nebula --mcp`）。
- **完整性校验**：`sha256sum -c SHA256SUMS.txt --ignore-missing`（Windows PowerShell：`Get-FileHash <文件名> -Algorithm SHA256`）。

---

## 社区 Mod 商城（`mods/` & `mod-store/`）

客户端内点击 **「Mod 扩展 → Mod 商城」** 即可一键预览权限、校验 SHA-256 并热重载安装：

| Mod | ID | 版本 | 作者 | 简介 | 源码 |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **AI 快速上号助手** | `ai_login` | `v1.1.0` | **余元** | ChatGPT / Grok / Claude / Gemini 加密盘账号库、代理验活与一键 Cookie 注入上号，支持外置状态列与内联工作台 | [`mods/ai_login/`](mods/ai_login/) |
| **GPT助手** | `gpt_reset` | `v1.2.2` | **owlcity** | ChatGPT 会话状态检测、5 小时/每周额度与重置卡到期时间读取、一键用卡重置及按环境时区临时聊天定时保活 | [`mods/gpt_reset/`](mods/gpt_reset/) |

> 欢迎社区开发者基于 [`PrivateBrowserManager/mods/_template/`](PrivateBrowserManager/mods/_template/) 开发新插件并向 [`mod-store/submissions/`](mod-store/submissions/README.md) 提交 PR 上架。

---

## 仓库目录结构

```text
.
├── PrivateBrowserManager/          # 桌面端管理程序（Python / PyWebView / Alpine.js 100% 离线 UI）
│   ├── api.py                      # 核心工作区、加密卷 DB、代理、批量操作与浏览器编排 API
│   ├── browser_launcher.py         # 跨平台 Chromium 启动器与全量指纹参数构建
│   ├── cloud_sync.py               # 零重依赖 WebDAV / S3 (SigV4) 端到端加密云同步与快照
│   ├── profile_transfer.py         # 跨系统 .nebula 文件包与剪贴板胶囊迁移（NEBENC01）
│   ├── footprint_generator.py      # 离线 Chromium 158 真实浏览历史/书签/快捷方式生成器
│   ├── local_api_server.py         # 可选本地 REST API、远程 Web 控制台与 Streamable HTTP MCP
│   ├── mcp_server.py               # 双模式（stdio + Streamable HTTP）原生 MCP Server（27 Tools / 4 Resources）
│   ├── mod_manager.py              # 可插拔 Mod 宿主、隔离命名空间、热重载与启停管理
│   ├── mod_store.py                # GitHub Mod 商城目录拉取、安全沙箱检查与二段原子安装
│   ├── updater.py                  # GitHub Releases SemVer 2.0.0 自动更新与强制 SHA-256 校验
│   ├── main.py                     # 零 HTTP 端口 PyWebView 入口、单实例锁与 --mcp CLI
│   ├── mods/_template/             # 官方 Mod 开发脚手架（默认零内置 Mod）
│   ├── ui/ & assets/               # 100% 离线前端页面与样式（零外部 URL）
│   └── tests/                      # 自动化单元测试、集成测试与安全红线审计（414+ pytest 用例）
├── chromium-patches/v158/          # Chromium 158.0.8127.36 全量 17 补丁栈（001–017，LF-only，zero-fuzz）
├── mods/                           # 社区精选 Mod 源码（ai_login / gpt_reset）
├── mod-store/                      # Mod 商城主索引（catalog.json）、分类、JSON Schema 与社区投稿区
├── registry/                       # 轻量兼容 Mod 索引（registry/mods.json）
├── scripts/                        # 跨平台打包脚本（Linux / macOS / Windows）、核心下载与 Mod 打包校验工具
├── installer/                      # Windows Inno Setup 6 安装脚本（Nebula.iss）与应用图标
├── docs/                           # Mod 开发手册与 Local HTTP API / MCP 手册
└── .github/workflows/              # 自动化 CI（安全卫生审计、Mod 打包校验、pytest）与构建工作流
```

---

## 从源码运行与构建

### 1. 本地开发运行与测试（Python 3.10+，推荐 3.12）

```bash
git clone https://github.com/Aetherophas1c/aether-nebula.git
cd aether-nebula

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r PrivateBrowserManager/requirements.txt pytest

# 运行完整测试与安全审计套件（414+ 离线用例）
pytest PrivateBrowserManager/tests -v

# 启动桌面管理控制台（零 HTTP 管理端口）
python -m PrivateBrowserManager.main

# 或以 stdio MCP Server 模式启动
python -m PrivateBrowserManager.main --mcp
```

### 2. 下载代理核心与打包桌面客户端

```bash
# Linux (x64 / arm64)
./scripts/download_linux_cores.sh
./scripts/build_linux_app.sh --bundle-binaries

# macOS (arm64 / x86_64)
./scripts/download_macos_cores.sh
./scripts/build_macos_app.sh --bundle-binaries --dmg
```

```powershell
# Windows (x64 / arm64)
.\scripts\download_windows_cores.ps1 -Arch x64
.\scripts\build_exe.ps1 -Arch x64
.\scripts\build_installer.ps1 -Arch x64
```

### 3. 校验并打包社区 Mod

```bash
python3 scripts/package_mods.py \
  --mods-dir mods \
  --validate-registry registry/mods.json \
  --validate-store mod-store/catalog.json \
  --validate-submissions mod-store/submissions \
  --validate-template \
  --output-dir mod-store/packages
```

### 4. 应用 Fingerprint-Chromium `158.0.8127.36` 补丁栈

基于 `ungoogled-software/ungoogled-chromium`（`cee9927bc2` / `158.0.8127.36`）源码树，按 [`chromium-patches/v158/README.md`](chromium-patches/v158/README.md) 依次无模糊（`patch -p1 --fuzz=0 --forward`）应用 `001`–`017` 共 17 个补丁。

---

## 文档与社区

| 文档 | 说明 |
| :--- | :--- |
| **[`chromium-patches/v158/README.md`](chromium-patches/v158/README.md)** | Chromium `158.0.8127.36` 17 补丁栈技术架构与应用说明 |
| **[`docs/MOD_DEVELOPMENT_GUIDE.md`](docs/MOD_DEVELOPMENT_GUIDE.md)** | Mod Schema v1、`ModContext` 权限沙箱与外置 UI 槽位开发手册 |
| **[`docs/LOCAL_API_GUIDE.md`](docs/LOCAL_API_GUIDE.md)** | Local HTTP API、远程控制台及 MCP 接入指南 |
| **[`mod-store/README.md`](mod-store/README.md)** | Mod 商城索引协议与社区投稿指南 |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | 贡献规范、代码安全红线与 PR 检查清单 |
| **[`SECURITY.md`](SECURITY.md)** | 安全架构说明与私密漏洞披露渠道 |
| **[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)** | 第三方组件、开源字体与社区 Mod 许可证声明 |

- **Issue / Bug 反馈 / Mod 投稿**：请使用 [GitHub Issues](https://github.com/Aetherophas1c/aether-nebula/issues) 或向 `mod-store/submissions/` 提交 PR。
- **许可证**：[MIT License](LICENSE)
