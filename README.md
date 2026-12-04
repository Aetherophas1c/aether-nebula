# Aether Nebula — 官方客户端下载与 Mod 商城仓库

**Aether Nebula** 是一款跨平台隐私防关联指纹浏览器管理控制台（桌面原生 WebView 零管理端口架构 + **Xray / Mihomo** 双引擎代理隔离 + 深度定制 **Fingerprint-Chromium `158.0.8127.36`** 内核 + **WebDAV/S3 端到端加密云同步** + **GitHub Mod 商城** + **远程 Web 控制台 & 双模式原生 MCP Server**）。

> 本仓库为 **Aether Nebula 官方客户端发布分发、使用文档与 Mod 商城（`mod-store/`）公开仓库**。所有平台客户端安装包与官方 Mod 归档均托管在 **[GitHub Releases](https://github.com/Aetherophas1c/aether-nebula/releases)**。

---

## 最新版本下载：`v1.4.0`

前往 **[v1.4.0 Release 页面](https://github.com/Aetherophas1c/aether-nebula/releases/tag/v1.4.0)** 或直接点击下方链接下载（内置硬核定制 `Fingerprint-Chromium 158.0.8127.36`、三端离线字体包及 `Xray` / `Mihomo` 双代理核心，开箱即用）：

| 操作系统与架构 | 安装包 / 便携版下载直链 | 大小 |
| :--- | :--- | ---: |
| **Windows x64（安装版，推荐）** | [Aether-Nebula-Setup-1.4.0-x64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-Setup-1.4.0-x64.exe) | 225 MB |
| **Windows x64（免安装便携版）** | [Aether-Nebula-v1.4.0-win-x64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-win-x64-portable.zip) | 295 MB |
| **Windows ARM64（安装版）** | [Aether-Nebula-Setup-1.4.0-arm64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-Setup-1.4.0-arm64.exe) | 209 MB |
| **Windows ARM64（便携版）** | [Aether-Nebula-v1.4.0-win-arm64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-win-arm64-portable.zip) | 281 MB |
| **macOS Apple Silicon (M1/M2/M3/M4)** | [Aether-Nebula-v1.4.0-macos-arm64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-macos-arm64.dmg) | 275 MB |
| **macOS Intel (`x86_64`)** | [Aether-Nebula-v1.4.0-macos-x86_64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-macos-x86_64.dmg) | 291 MB |
| **Linux x64（便携版）** | [Aether-Nebula-v1.4.0-linux-x64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-linux-x64.tar.gz) | 386 MB |
| **Linux ARM64（便携版）** | [Aether-Nebula-v1.4.0-linux-arm64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/Aether-Nebula-v1.4.0-linux-arm64.tar.gz) | 471 MB |
| **社区精选 Mod (`ai_login` v1.1.0 · 作者：余元)** | [nebula-mod-ai_login-v1.1.0.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/nebula-mod-ai_login-v1.1.0.zip) | 31 KB |
| **社区精选 Mod (`gpt_reset` v1.2.2 · 作者：owlcity)** | [nebula-mod-gpt_reset-v1.2.2.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/nebula-mod-gpt_reset-v1.2.2.zip) | 880 KB |
| **SHA-256 校验清单** | [SHA256SUMS.txt](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.0/SHA256SUMS.txt) | 1 KB |

### 首次安装说明

- **Windows**：直接运行 `Aether-Nebula-Setup-1.4.0-<arch>.exe`（自动检查 WebView2 运行时与防火墙防直连规则），或解压 `portable.zip` 运行 `Nebula.exe`（支持 `Nebula.exe --mcp` 作为 stdio MCP Server 启动）。
- **macOS**：将 `Aether Nebula.app` 拖入「应用程序（Applications）」。因应用采用本地 Ad-hoc 签名，首次打开若系统提示无法验证开发者，在「终端 (Terminal)」执行一次以下命令（无需密码，1 秒完成）：
  ```bash
  xattr -cr "/Applications/Aether Nebula.app"
  ```
- **Linux**：解压 `.tar.gz` 后运行 `./aether-nebula`（支持 `./aether-nebula --mcp` 启动 stdio MCP Server，可按需配置 `aether-nebula.desktop.in` 快捷方式）。
- **校验完整性**：下载 `SHA256SUMS.txt` 后执行 `sha256sum -c SHA256SUMS.txt --ignore-missing`（Windows PowerShell 使用 `Get-FileHash <文件名> -Algorithm SHA256`）。

---

## v1.4.0 重大版本升级亮点

- **WebDAV / S3 端到端加密云同步与整库快照备份**：零重型依赖原生支持 WebDAV（Nextcloud / 坚果云 / Alist / 群晖，含 Basic & Digest Auth）与 S3 兼容对象存储（纯标准库 AWS SigV4，兼容 Cloudflare R2 / AWS S3 / MinIO / 阿里云 OSS / 腾讯云 COS）；全部单环境 `.nebula` 与整库快照均强制使用 `NEBENC01`（PBKDF2 + CTR + HMAC-SHA256）客户端加密上传，支持三向差异对比、显式冲突策略（覆盖本地 / 覆盖云端 / 另存为新环境）、环境关闭后自动异步同步、定时整库快照轮转与恢复前自动本地安全备份。
- **指纹环境多选与悬浮批量操作栏**：环境列表新增固定勾选列、全选当前页与 **Shift + 点击连续范围多选**，悬浮批量栏支持批量错峰打开、批量关闭、批量移动分组、批量分配代理节点（单节点 / 按节点分组顺序轮询 / 随机分配 / 解绑）、并发受控批量测速与时区校准、批量生成浏览痕迹、批量导出 `.nebula` 或批量云推送、批量删除（单条容错隔离并汇总明细），同步开放 REST `/api/v1/profiles/batch/*` 端点。
- **内置 GitHub Mod 商城与热重载一键安装**：支持官方商城索引（ETag 缓存 + `registry/mods.json` 兜底 + 镜像/代理）及任意 GitHub 仓库/Release/`.zip` 直装；强制「下载预览权限与 SHA-256 → 用户显式确认 → 原子安装热重载」二段流程，具备 HTTPS-only / SSRF / Zip Slip / 符号链接 / Zip Bomb 多重防护；用户安装目录（`installed_mods/`）与运行期数据目录（`mods/`）严格分离，支持单 Mod 持久化启用/禁用与安全卸载（绝不误删业务库）。
- **GitHub Releases 客户端自动更新**：严格 SemVer 2.0.0 版本比对（覆盖任意 patch/minor/major 更新）、精准匹配当前 OS × 架构安装包、强制 SHA-256 校验（失败自动删包拒绝执行）、可取消流式下载与实时进度/速率展示、应用更新前优雅关闭全部浏览器与网关进程，并支持镜像前缀、代理、预发布通道与忽略版本。
- **内置 Web 远程管理控制台 & 双模式原生 MCP Server（AI Agent 接入）**：
  - **Web 远程控制台（默认严格关闭、默认仅绑定 `127.0.0.1`）**：按需开启后可在浏览器远程登录完整离线 UI，具备加盐 PBKDF2-SHA256 密码、`HttpOnly; SameSite=Strict` 会话 Cookie、按源 IP 防爆破锁定（`429`）、IP/CIDR 白名单（`403`）、显式 `/api/v1/rpc` 方法白名单与零 CORS 泄露。
  - **双模式原生 MCP Server**：支持 **`stdio`**（`Nebula --mcp` / `python -m PrivateBrowserManager.mcp_server --stdio`，自动连接运行中实例或 `--headless-vault` 独立运行）与 **`Streamable HTTP`**（`/mcp` 端点，含 `Mcp-Session-Id` 与 SSE），内置 **27 个 MCP Tools**（含 7 个仅限 `127.0.0.1` 受控环境的回环 CDP 浏览操控工具）与 **4 个 Resources**，客户端内附「MCP 配置中心」一键复制 Antigravity / Claude Desktop / Cursor JSON 配置。

### v1.3.5 更新内容

- **Windows 10（含 LTSC / 精简版）深度兼容与标题版本号修复**：在客户端与安装器中自动检测缺失 Xbox Game Bar（`ms-gamingoverlay` 协议无处理器）的 Win10 环境并静默写入用户级 `HKCU` GameDVR 抑制项，彻底消除「需要使用新应用以打开此 ms-gamingoverlay 链接」弹窗（无需管理员权限，零指纹影响）；启动前主动检测 `.NET Framework 4.6.2+` 与 Edge WebView2 运行时（支持离线放置 `bin/WebView2Runtime`），阻断 Win10 缺失 WebView2 时静默降级 IE11 白屏；启用 Per-Monitor DPI V2 清晰度适配，并将桌面窗口标题版本号改为动态同步 `APP_VERSION`。
- **屏幕、DPR、CSS 媒体查询与 `Sec-CH-DPR` 请求头三端完全一致**：新增 Chromium 158 底层补丁 `016-screen-and-display-parity.patch`，在 Blink 原生层统一覆写 `window.screen`（含按伪装平台扣除系统任务栏/菜单栏后的 `availWidth/availHeight/availTop`、`colorDepth=24`、`isExtended=false`）、`outerWidth/outerHeight/screenX/screenY` 安全边界钳制、`window.devicePixelRatio`、`@media (device-width / device-height / resolution / color / color-gamut / dynamic-range / pointer / hover)`、HTTP `Sec-CH-DPR` / `DPR` Client Hints 以及同源 `iframe` 一致性；应用层同步持久化 `screen_resolution` 与 `device_scale_factor`（新建与订阅批量创建环境均自动按平台赋默认值 `1920x1080 / 1x` 或 `1440x900 / 2x`），消除跨机复制后 `hwid` 硬件编号跳变、Retina 缩放漂移及触屏/HDR 显示器泄漏。
- **跨后端 WebGL 扩展白名单与参数对齐**：更新 `011-webgl-webgpu-gpu-parity.patch`，采用纯过滤裁剪模式（零伪造扩展，保证每个公布扩展 `getExtension()` 均真实可用）将桌面 WebGL1（32 项）与 WebGL2（Windows/Linux 26 项、macOS 25 项）扩展集合跨 ANGLE/D3D11/Metal/Vulkan/SwiftShader 对齐，剔除移动端/SwiftShader 纹理扩展（`astc`/`etc`/`pvrtc`），并统一 `UNIFORM_BUFFER_OFFSET_ALIGNMENT=256`、`MIN_PROGRAM_TEXEL_OFFSET=-8`、默认帧缓冲位深/采样数与 `MAX_COLOR_ATTACHMENTS_EXT=8`。
- **Linux 端 WebGPU 全链路打通与软件适配清理**：`004` 补丁豁免 `--enable-unsafe-webgpu` 警示横幅，`011` 补丁清理 `GPUAdapterInfo` 软件驱动特征并将 `isFallbackAdapter` 规范化为 `false`；Linux 启动层在软件兜底时自动配置 Vulkan SwiftShader ICD 环境变量（不覆盖物理 `/dev/dri/renderD*` 硬件 GPU），确保 Linux 端完整支持 WebGPU 与一致的 GPU 信息。
- **音频采样率统一 `48 kHz` 与 `rAF` 60Hz 零掉帧**：新增 `017-audio-sample-rate-parity.patch` 将未指定采样率的 `new AudioContext()` 统一经原生 WebAudio 重采样管线输出 `48000 Hz`（不影响显式 `{sampleRate}` 与 `OfflineAudioContext`），彻底消除宿主机声卡 `192 kHz / 44.1 kHz` 差异；升级 `013-refresh-rate-throttle.patch` 引入宿主机帧间隔 EMA 自适应检测，修复 60Hz 显示器目标 60Hz 时误掉帧抖动问题；导出/复制环境时自动冻结 `color_scheme='auto'` 为宿主机当前深浅色。
- **字体地域误报修复与 `speechSynthesis` 跨系统/多语言语音完全隔离**：修复 `008` 字体白名单中 `PMingLiU` / `MingLiU-ExtB` 导致的 Linux 端 `syslang` 中国台湾误报；重构 `012-speech-synthesis-voices.patch`，彻底阻断 `linux` 平台及非英语语种（`zh`/`ja`/`ko`/`de`/`fr`/`es`/`it`/`pt`/`ru`）回退读取宿主机 TTS 语音导致的跨 OS 泄漏。

### v1.3.3 更新内容


- **离线浏览痕迹与书签生成器全面重构**：彻底消除书签栏单条目文件夹爆炸（按强度限制文件夹数并严禁创建少于 2 条的文件夹，增量追加亦控制书签栏顶层规模）；全量站点池新增自然短标题（`short_title`）避免书签/快捷方式截断，同时历史记录保持真实完整标题；修正文件夹与书签时间戳因果关系、与历史访问联动、`replace` 自动清理 `Bookmarks.bak`。
- **NTP 快捷方式解耦、书签栏开关与多地区画像扩展**：`Default/Top Sites` 与 Chromium 158 NTP 偏好键仅随「新标签页快捷方式」独立生成；新增「常驻显示书签栏」与新建环境分项痕迹勾选；新增新加坡 (`sg`)、香港英文 (`hk`)、加拿大 (`ca`)、澳大利亚 (`au`) 及通用国际池 (`intl`)，非美地区不再误塞美国本土电商站；搜索词年份动态适配。
- **跨平台指纹一致性与 Linux WebGL / 配色主题修复**：Chromium 158 全系列补丁（`003/005/009/010/011/012`）全面清除平台差异 `std::hash` 并统一为确定性 FNV-1a 64-bit + SplitMix64；Linux 启动端新增智能 SwiftShader/ANGLE GPU 兜底，无 `/dev/dri/renderD*` 硬件节点时亦可稳定启用 WebGL1/WebGL2 并命中 GPU 伪装；新增按环境持久化的页面配色主题（`auto / light / dark`）并支持跨端迁移保留。

### v1.3.2 更新内容

- **Windows / macOS / Linux 三端文件选择框彻底修复（默认 `.nebula` 扩展名）**：消除 PyWebView `parse_file_type` 拒绝含连字符扩展名导致的点击无反应问题；macOS 改用 `file_types=()` 防止自定义后缀灰显；显式传入初始目录并透传真实错误，同时新增导入弹窗文件拖拽兜底（完全向后兼容 `.nebula-profile` / `.zip`）。
- **macOS 加密重载横幅与登录态丢失彻底修复（同步覆盖 Linux）**：在正常 GUI 启动与离线 CDP Cookie 迁移中统一启用 macOS `--use-mock-keychain`（已核验 Chromium 158 `FakeKeychainV2` 确定性持久化密钥）与 Linux `--password-store=basic`，并在导入前自动清理跨平台 `Local State.os_crypt` 与旧 Cookie 库。
- **CDP Cookie 迁移与冷启动恢复加固**：完整修正 `__Host-*`、`__Secure-*`、Host-Only 与 `.domain` 作用域规范化、三级降级注入、写入后实存核验、慢速主机 `NetworkService` 冷启动重启自动恢复与 15s WAL 刷盘等待；Cookie 未完全还原时前端改弹琥珀色告警卡片。
- **三端剪贴板与配置胶囊防截断增强**：Windows 增至 `25×20ms` 重试 + `GlobalSize` 有界读取；macOS 强制 UTF-8 环境与 8s 超时；Linux 按 Wayland/X11 自动排序并用 `DEVNULL` 管道防卡死；自动清理 BOM/零宽字符/Markdown 代码块并识别微信/QQ截断胶囊，新增过期/核心 Cookie 过滤开关。

### v1.3.1 更新内容

- **Windows 中文 / 非 ASCII 用户名启动闪退修复**：安装程序写出纯 ASCII `\uXXXX` + 无 BOM UTF-8 配置；客户端读取端自动兼容并无感自愈旧版 GBK / BOM 编码的 `config.local.json`。
- **快捷操作列紧凑排版优化**：行内默认恢复 `打开 / 关闭` + `测速` + `编辑` + `更多 ▾` 单排紧凑布局，所有 Mod 行动作默认收纳至 `更多 ▾` 并动态去重；工具栏「列显示」下拉面板新增持久化「行内快捷按钮」外置开关。

### v1.3.0 基础核心特性

- **Claude Warm Alabaster + Apple macOS Sequoia 双主题桌面 UI**：浅色暖羊皮纸与深色暖黑曜石双主题、双强调色切换；彻底移除 `backdrop-filter` 根治 Windows WebView2 合成层丢帧空白与表头叠字。
- **自定义环境列表列 + 固定左侧标识列 + 紧凑操作列**：支持自由勾选显隐各列并持久化、1 次点击行内快捷编辑名称/备注（不重启代理）、紧凑快捷操作与不溢出 `更多 ▾` 浮层。
- **Mod 能力全面外置**：插件可将自定义状态列、环境行快捷按钮、工具栏批量按钮与可折叠内联工作台直接投射到主界面（内置 `ai_login` 已升级至 `v1.1.0`）。
- **代理节点分组与分组选择器**：支持节点分组增删改查、筛选、批量分配，环境/链式代理/导入弹窗按分组 `<optgroup>` 选择。
- **跨系统单环境导出/导入 & 剪贴板迁移**：支持 `.nebula-profile` 加密包与紧凑剪贴板胶囊，自动剥离 `os_crypt` 并支持跨系统 CDP Cookie 迁移。
- **离线 Chromium `158.0.8127.36` 真实浏览足迹生成**：自动生成符合 Chromium 158 Schema 的历史记录、高频站点、书签与偏好设置。

---

## Mod 商城与开发者文档

| 资源 | 路径 | 说明 |
| :--- | :--- | :--- |
| **Mod 商城预留区** | [`mod-store/`](mod-store/README.md) | 商城主索引 `catalog.json`、分类定义 `categories.json`、JSON Schema、社区投稿 `submissions/`、图标资源 `assets/` |
| **轻量 Mod 索引** | [`registry/mods.json`](registry/mods.json) | 精简版机器可读 Mod 清单与 SHA-256 校验和 |
| **Mod 开发模板** | [`mods/_template/`](mods/_template/README.md) | 官方空白 Mod 脚手架（演示外置列、快捷按钮、工具栏与加密盘隔离存储） |
| **Mod 打包校验工具** | [`scripts/package_mods.py`](scripts/package_mods.py) | 一键校验清单、检查离线规范并打包可复现 ZIP + `SHA256SUMS.txt` |
| **Mod 开发手册** | [`docs/MOD_DEVELOPMENT_GUIDE.md`](docs/MOD_DEVELOPMENT_GUIDE.md) | Schema v1 规范、权限白名单、`ModContext` 与前端 `bridge` 接口文档 |
| **Local HTTP API 手册** | [`docs/LOCAL_API_GUIDE.md`](docs/LOCAL_API_GUIDE.md) | 可选本地自动化 REST API 及 curl / Playwright / Puppeteer / Selenium 接入示例 |
| **安全与合规说明** | [`SECURITY.md`](SECURITY.md) · [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) | 安全漏洞披露渠道与第三方运行时组件许可证声明 |

---

## 反馈与社区

- **提交 Bug / 功能建议 / Mod 上架申请**：请使用 [GitHub Issues](https://github.com/Aetherophas1c/aether-nebula/issues) 模板或向 `mod-store/submissions/` 提交 PR。
- **使用交流**：欢迎在 [GitHub Discussions](https://github.com/Aetherophas1c/aether-nebula/discussions) 讨论。
