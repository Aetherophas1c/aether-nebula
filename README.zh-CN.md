# Aether Nebula

<p align="center">
  <a href="README.md">English</a> | <b>简体中文</b>
</p>

**Aether Nebula** 是一款跨平台隐私防关联指纹浏览器管理控制台：MIT 开源桌面原生 WebView 零管理端口控制台 + **Xray / Mihomo** 双引擎代理隔离 + 基于官方纯净 Chromium 源码定制的 **Fingerprint-Chromium `158.0.8127.36`** 核心引擎 + **WebDAV / S3 端到端加密云同步** + **内置 GitHub Mod 商城** + **远程 Web 控制台 & 双模式原生 MCP Server**。

> **开源与核心分发说明**：管理面板、Local API / MCP Server 与 Mod 生态持续采用 **[MIT License](LICENSE)** 开源；自 **`v1.5.0`** 起，浏览器底层核心切换为基于官方纯净 Chromium 源码的私有定制引擎，以预编译二进制形式随 GitHub Releases 免费分发（`v1.4.1` 历史归档补丁见旧 Tag [`v1.4.1`](https://github.com/Aetherophas1c/aether-nebula/tree/v1.4.1/chromium-patches/v158)，详情见 [`chromium-patches/README.md`](chromium-patches/README.md)）。第三方运行时依赖（Chromium BSD-3-Clause、Xray MPL-2.0、Mihomo GPL-3.0）、开源字体包及社区 Mod 数据集许可见 **[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)**。

---

## 核心特性

- **零管理端口桌面架构 & 100% 离线前端**：PyWebView 原生窗口（Edge WebView2 / WKWebView / WebKitGTK）以 `http_server=False` 纯 IPC 通信；前端 UI 与所有 Mod 界面均由 CI 静态审计保证零 `http(s)://` 外链请求，支持 Claude Warm Alabaster（浅色）/ Warm Obsidian（深色）双主题。
- **跨平台与同系统跨机指纹一致性（官方纯净源码底座 Fingerprint-Chromium `158.0.8127.36`）**：见 [`chromium-patches/README.md`](chromium-patches/README.md)。直接基于官方纯净 Chromium 源码构建（彻底移除 `ungoogled-chromium` `.qjz9zk` 域名替换与 OAuth 兼容性破坏），保留标准媒体编解码与网页登录鉴权能力（`proprietary_codecs`、Widevine、HEVC、GSI/FedCM/OAuth）。覆盖 UA / Client Hints、硬件并发与 8 GB 内存上限、ICU/V8 时区与原生 `--lang` 隔离、图内 DSP 音频微扰与解耦式 `48 kHz` 采样率对齐、三端进程私有字体注入与按平台锁定通用字体映射（`webkit.webprefs.fonts`）、文本边界限定 Canvas 噪点、`ClientRects` 同步微偏、1:1 WebGL/WebGPU 硬件画像与扩展裁剪、全语种 `speechSynthesis` 隔离、高刷屏自适应半帧 rAF 节流、`navigator.connection` 4G 桌面对齐、`BatteryManager` 笔记本/台式机显卡自洽及原生 Blink `window.screen` / `--force-device-scale-factor` 同步渲染缩放；提供可选 **跨机严格同像素模式（`strict_software_raster`）**（Windows 默认微软 D3D11 WARP 零黑屏，Linux 采用 SwiftShader ANGLE + 软件合成）。
- **Xray / Mihomo 双引擎代理隔离、启动预热与 IP 纯净度检测**：每个指纹环境独占本地 `127.0.0.1` SOCKS5 端口与黑洞兜底、TCP `tcpNoDelay` / 长连接保活、可选非阻塞启动前代理通道预热（`<= 2.5s`）、DNS/WebRTC 防泄露；内置 Cloudflare `/meta` + IP2Location.io + `ip-api.com` 多源 IP 质量检测与自动弹窗报告，并全入口展示节点占用环境名单以避免重复选撞节点。
- **加密盘门卫与跨系统环境迁移**：所有敏感数据库（`vault.db`）、浏览器目录、Cookie 与 Mod 数据严格隔离在加密工作区；支持 `.nebula` 加密文件包与剪贴板胶囊跨 Windows / macOS / Linux 迁移，完整保留通用字体偏好与 `strict_software_raster` 等环境配置，并自动处理 `os_crypt` 剥离与离线 CDP Cookie 还原。
- **WebDAV / S3 端到端加密云同步与整库快照**：零重型依赖（纯标准库 + `httpx`）支持 WebDAV（Nextcloud / 坚果云 / Alist / 群晖）与 S3 兼容存储（Cloudflare R2 / AWS S3 / MinIO / 阿里云 OSS / 腾讯云 COS），全部数据上传前强制客户端 `NEBENC01`（PBKDF2 + CTR + HMAC-SHA256）加密，支持三向差异对比、显式冲突解决与定时快照轮转。
- **环境多选与悬浮批量操作栏**：支持 Shift 范围多选，一键批量错峰启动、关闭、分组、轮询/随机分配代理节点、并发测速与时区校准、批量生成离线 Chromium 158 真实浏览足迹、批量导出/云推送与容错删除。
- **内置 GitHub Mod 商城与零重编插件生态**：支持官方商城目录与任意 GitHub 仓库/Release `.zip` 二段安全安装（HTTPS-only / SSRF 防护 / Zip Slip / 符号链接 / Zip Bomb 校验 + SHA-256 摘要 + 权限预览确认后原子热重载）；自 **`v1.4.1`** 起客户端默认零内置 Mod，全部社区插件按需在商城一键安装。
- **可选远程 Web 控制台 & 双模式原生 MCP Server（AI Agent 接入）**：默认严格关闭且仅绑定 `127.0.0.1`；开启后支持浏览器远程管理（PBKDF2 密码、`HttpOnly; SameSite=Strict` 会话、IP/CIDR 白名单与防爆破锁定）以及 **`stdio`**（`--mcp`）与 **`Streamable HTTP`**（`/mcp`）双模式 MCP Server，提供 **33 个 MCP Tools**（覆盖环境、节点、自定义标签管理，以及 `browser_click` / `browser_type` 可选拟人化贝塞尔鼠标轨迹与自然打字节奏）与 **4 个 Resources**。

---

## `v1.5.3` 更新亮点

- **三层防御彻底修复 Xray-core `>= v26.7.11` 公网明文 VLESS 拒绝回归**：
  - **全平台核心下载脚本默认锁定 Xray `v26.6.27`**：Linux / macOS / Windows / HPC 打包与核心拉取脚本默认版本统一锁定为 `v26.6.27`（同时完整保留 `--xray-version` / `-XrayVersion` 手动覆盖能力，支持指定版本或 `latest`）。
  - **公网明文 VLESS 自动路由至 Mihomo & 修复 Mihomo `flow`/TLS 泄漏**：公网地址且未开启 TLS/Reality 及自定义加密的 VLESS 节点（含中转链任一跳）自动路由至 Mihomo 伴随引擎（TLS/Reality、自定义加密及内网/回环/本地域名 VLESS 仍由 Xray 承载）；同步修复 `_build_mihomo_proxy` 在 `security=none` 时误泄漏默认 `flow: xtls-rprx-vision` 与 TLS/Reality 字段的缺陷（仅在 `network=tcp` 且 `tls`/`reality` 时输出 `flow`）。
  - **单出站 Xray 网关故障隔离、中文诊断与严禁直连兜底**：当单个异常出站导致 Xray 启动/热重载失败时，`XrayManager` 自动探测并仅隔离异常出站（输出明确中文诊断，直指具体环境/节点出站标签与根因），重新生成健康配置保障其余环境网关持续在线；`ManagerAPI` 对被隔离环境严格拒绝启动浏览器，绝不降级直连。

---

## `v1.5.2` 更新亮点

- **环境分类 / 节点文件夹 / 自定义标签丢失问题彻底根治**：
  - **全量动态 `<select>` 状态防丢加固**：为 `ui/index.html` 中全部 **28** 个动态 `<select>` 补齐显式 `:selected` 守卫、模态框 `$nextTick` DOM 同步（`syncSelectDomValue`）与缺失分组兜底 `<option>`，并在保存/删除/批量操作/刷新/导入/云拉取后自动同步刷新分组、节点文件夹与标签列表。
  - **订阅刷新保留手动归类文件夹**：开启「按标签自动分文件夹」的订阅刷新时，仅为新增节点或未归类节点（`group_id IS NULL`）分配订阅文件夹，彻底保留用户手动调整过的节点文件夹归属与手动标签（显式一键迁移功能仍按需迁移）。
  - **跨机迁移与云同步全链路保留分类与标签**：`.nebula` 导出/导入、剪贴板胶囊与 WebDAV/S3 云同步均完整携带并自动重建环境与节点的 `group_name`、`group_color` 及自定义 `tags`；云端拉取选择 `overwrite_local` 覆盖旧版无分类元数据的历史备份时，亦自动保留本地已有分组与标签。
- **零泄露浏览器窗口身份角标（Browser 进程原生渲染）**：
  - **原生窗口标题前缀 & 工具栏彩色身份胶囊**：按「标签 > 分组 > 编号/名称」优先级在操作系统原生窗口标题栏显示 `[<label>] - ` 前缀，并在浏览器右上角工具栏常驻彩色身份胶囊（WCAG 自动对比度文字 + 完整悬浮提示，通过 `--nebula-window-label` / `--nebula-window-color` 驱动）。
  - **严格零渲染进程转发与零网页暴露**：完全在 Chromium Browser 主进程 UI 层实现（`001` + `020-window-identity-badge.patch`），绝不向渲染进程透传参数，零 `document.title` / DOM / JS / 指纹面暴露；支持在系统设置中一键开关（`show_window_identity_badge`，默认开启）。

---

## `v1.5.1` 更新亮点

- **自定义标签系统 & 订阅按标签自动分文件夹**：新增可复用彩色自定义标签（`tags` / `node_tags` / `profile_tags` 增量 SQLite 结构 + 单次批量零 N+1 聚合），全面打通环境、节点与订阅。订阅新增 **按标签自动分文件夹**（`auto_folder_by_tag`，默认开启）：拉取/刷新订阅时自动创建或复用对应标签与节点分类文件夹（`node_groups`），开启自动建环境时亦自动归入同名环境分组并继承标签，且绝不覆盖用户手动添加的标签；支持 **一键迁移现有节点到新标签文件夹**（`migrate_subscription_tag_folder`）。完整覆盖 100% 离线前端（标签管理弹窗、快捷浮层、可折叠文件夹分组节点池、多入口标签/文件夹筛选与批量打标）、REST API（`/api/v1/tags`、`/api/v1/{profiles,nodes}/batch-tags`、`/api/v1/subscriptions/<id>/migrate-folder`、`?tag=`）与 6 个新 MCP 工具（`list_tags`、`create_tag`、`update_tag`、`delete_tag`、`tag_profiles`、`tag_nodes`，共 33 Tools）。
- **Chromium 158 指纹与硬件一致性深度审计修复**：
  - **Intel Mac (`x86_64`) / Linux / Windows 显卡画像对齐**：为 Intel Mac 新增专属 Metal WebGL1/2 参数表及 WebGPU（`rdna-1` / `gen-11`）画像；Linux 彻底告别 Windows D3D11 复用，换装专属 Mesa / NVIDIA OpenGL 4.6 WebGL1/2 参数表并同步 `DRM 3.61` / `6.14.0` / `LLVM 19.1.7` 内核信息；去重 Windows 显卡池全部 **13 个唯一 PCI 设备 ID**，补齐台式机/笔记本 `is_laptop` 元数据与 `static_assert` WebGPU 校验。
  - **品牌版本、硬件参数与开关精准匹配**：改用 Chrome 158 原生 `embedder_support` GREASE 与真实 Cr158 世代品牌默认版本（Chrome `158.0.8127.36`、Edge `158.0.3550.36`、Opera `144.0.0.0`、Vivaldi `8.4.4012.18`，且去除虚假 `Vivaldi/...` UA 后缀）；CPU 核心数改为真实桌面/笔记本白名单 `{4, 6, 8, 10, 12, 16}`；全部伪装补丁统一采用精确逗号分词匹配 `--disable-spoofing`；Linux 字体白名单剥离 Windows 专有字体名并改走度量兼容 Liberation 别名映射。
  - **官方 Google 云端语音 & 真实电池状态**：Windows、macOS 与 Linux 三端统一提供官方 Google Chrome 多语种云端语音（`is_local_service = false`）；`BatteryManager` 优化为约 75% 交流电满电常态与单调 `base::TimeTicks` 充放电演进，并直接联动所选 GPU 的 `is_laptop` 属性。
- **macOS M5 / ARM64 丝滑启动与零横幅优化**：
  - **渲染进程热路径缓存 & 编译链提速**：字体、Canvas 与 ClientRects 热路径（`008`/`009`/`010`）全面采用进程级 `static const` / `std::call_once` 缓存消除重复 CLI 解析；官方内核启用 ThinLTO（`use_thin_lto = true`）并动态校验 `DEPS` 锁定的 Metal AIR 着色器缓存（`gpu_shader_cache.bin`，前向兼容 Apple Silicon M1–M5）。
  - **零「缺少 Google API 密钥」横幅且不传 `--test-type`**：在官方 GN 构建参数与 Windows / macOS / Linux 子进程启动环境（`browser_launcher.py`、`api.py`、`profile_transfer.py`）统一注入 `"no"` Google API 密钥，彻底消除顶部黄色提示栏且完全不依赖 `--test-type`。
  - **macOS 快速校验、原生 DPR 适配与 ProMotion 高刷兼容**：将每次启动递归执行 `xattr -cr` 优化为进程级单次缓存检测 `xattr -p com.apple.quarantine`；macOS 匹配本机 Retina/非 Retina 缩放时自动省略冗余 `--force-device-scale-factor`，且默认不强行锁定 `refresh_rate`，保障 ProMotion 自适应高刷屏丝滑体验。

---

## 预编译客户端下载（`v1.5.3`）

前往 **[GitHub Releases (`v1.5.3`)](https://github.com/Aetherophas1c/aether-nebula/releases/tag/v1.5.3)** 或直接下载对应平台安装包（已内置官方纯净源码底座 `Fingerprint-Chromium 158.0.8127.36`、三端开源度量兼容字体包及 `Xray v26.6.27` / `Mihomo` 双核心，默认零内置 Mod）：

| 操作系统与架构 | 安装包 / 便携版下载直链 | 大小 |
| :--- | :--- | ---: |
| **Windows x64（安装版，推荐）** | [Aether-Nebula-Setup-1.5.3-x64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-Setup-1.5.3-x64.exe) | 235 MB |
| **Windows x64（免安装便携版）** | [Aether-Nebula-v1.5.3-win-x64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-v1.5.3-win-x64-portable.zip) | 307 MB |
| **Windows ARM64（安装版）** | [Aether-Nebula-Setup-1.5.3-arm64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-Setup-1.5.3-arm64.exe) | 216 MB |
| **Windows ARM64（便携版）** | [Aether-Nebula-v1.5.3-win-arm64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-v1.5.3-win-arm64-portable.zip) | 291 MB |
| **macOS Apple Silicon (`arm64`)** | [Aether-Nebula-v1.5.3-macos-arm64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-v1.5.3-macos-arm64.dmg) | 292 MB |
| **macOS Intel (`x86_64`)** | [Aether-Nebula-v1.5.3-macos-x86_64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-v1.5.3-macos-x86_64.dmg) | 310 MB |
| **Linux x64（便携版）** | [Aether-Nebula-v1.5.3-linux-x64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-v1.5.3-linux-x64.tar.gz) | 394 MB |
| **Linux ARM64（便携版）** | [Aether-Nebula-v1.5.3-linux-arm64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/Aether-Nebula-v1.5.3-linux-arm64.tar.gz) | 476 MB |
| **社区精选 Mod (`ai_login` v1.1.0 · 作者：余元)** | [nebula-mod-ai_login-v1.1.0.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/nebula-mod-ai_login-v1.1.0.zip) | 31 KB |
| **社区精选 Mod (`gpt_reset` v1.2.2 · 作者：owlcity)** | [nebula-mod-gpt_reset-v1.2.2.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/nebula-mod-gpt_reset-v1.2.2.zip) | 880 KB |
| **SHA-256 校验清单** | [SHA256SUMS.txt](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.3/SHA256SUMS.txt) | 1 KB |

### 首次运行提示

- **Windows**：直接运行安装版或解压便携版运行 `Nebula.exe`（支持 `Nebula.exe --mcp` 启动 stdio MCP Server）。开启「跨机严格同像素模式」时默认使用微软原生 D3D11 WARP；如需强制切换 SwiftShader 回退，可设置环境变量 `NEBULA_WIN_STRICT_RASTER_BACKEND=swiftshader`。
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
│   ├── mcp_server.py               # 双模式（stdio + Streamable HTTP）原生 MCP Server（33 Tools / 4 Resources）
│   ├── mod_manager.py              # 可插拔 Mod 宿主、隔离命名空间、热重载与启停管理
│   ├── mod_store.py                # GitHub Mod 商城目录拉取、安全沙箱检查与二段原子安装
│   ├── updater.py                  # GitHub Releases SemVer 2.0.0 自动更新与强制 SHA-256 校验
│   ├── main.py                     # 零 HTTP 端口 PyWebView 入口、单实例锁与 --mcp CLI
│   ├── mods/_template/             # 官方 Mod 开发脚手架（默认零内置 Mod）
│   ├── ui/ & assets/               # 100% 离线前端页面与样式（零外部 URL）
│   └── tests/                      # 自动化单元测试、集成测试与安全红线审计（496+ pytest 用例）
├── chromium-patches/README.md      # 浏览器引擎分发与开源边界说明（v1.5.0+ 私有核心 / v1.4.1 MIT 归档）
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

# 运行完整测试与安全审计套件（496+ 离线用例）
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

### 4. 浏览器内核（`Fingerprint-Chromium 158.0.8127.36`）

自 **`v1.5.0`** 起，基于官方纯净 Chromium 源码定制的浏览器内核以预编译二进制形式随 GitHub Releases 免费分发（无需本地编译 Chromium）。`v1.4.1` 历史 MIT 开源补丁见旧 Tag [`v1.4.1`](https://github.com/Aetherophas1c/aether-nebula/tree/v1.4.1/chromium-patches/v158)，详见 [`chromium-patches/README.md`](chromium-patches/README.md)。

---

## 文档与社区

| 文档 | 说明 |
| :--- | :--- |
| **[`README.md`](README.md)** | English Documentation |
| **[`chromium-patches/README.md`](chromium-patches/README.md)** | 浏览器核心开源边界与 `v1.4.1` MIT 补丁归档说明 |
| **[`docs/MOD_DEVELOPMENT_GUIDE.md`](docs/MOD_DEVELOPMENT_GUIDE.md)** | Mod Schema v1、`ModContext` 权限沙箱与外置 UI 槽位开发手册 |
| **[`docs/LOCAL_API_GUIDE.md`](docs/LOCAL_API_GUIDE.md)** | Local HTTP API、远程控制台及 MCP 接入指南 |
| **[`mod-store/README.md`](mod-store/README.md)** | Mod 商城索引协议与社区投稿指南 |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | 贡献规范、代码安全红线与 PR 检查清单 |
| **[`SECURITY.md`](SECURITY.md)** | 安全架构说明与私密漏洞披露渠道 |
| **[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)** | 第三方组件、开源字体与社区 Mod 许可证声明 |

- **Issue / Bug 反馈 / Mod 投稿**：请使用 [GitHub Issues](https://github.com/Aetherophas1c/aether-nebula/issues) 或向 `mod-store/submissions/` 提交 PR。
- **许可证**：[MIT License](LICENSE)
