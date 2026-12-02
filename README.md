# 汽水音乐 · YesPlayMusic 插件

汽水音乐音乐源：支持扫码登录、个人曲库、推荐电台与逐字歌词。非官方插件，由 Neon 生成。

适用于 **YesPlayMusic 3.1.0** 及以上版本。核心逻辑使用零 npm 依赖的纯 JavaScript 在宿主内置 QuickJS 中运行；macOS Apple Silicon 附带轻量原生 Swift 组件，用于官方 WebKit 扫码登录及本地流式硬件加速播放。

---

## 功能特性

- **发现与电台**：浏览推荐歌单、排行榜、场景模式与精选电台。
- **搜索与曲库**：支持歌曲/专辑/艺人/歌单搜索、热门搜索与联想建议；登录后可访问个人歌单、我喜欢的音乐、收藏专辑、最近播放，并支持红心收藏与歌单管理。
- **逐字歌词**：支持逐字时间轴与中文译文对齐；登录态与播放流共享曲目请求以减少重复网络开销。
- **高音质与无损播放**：
  - **macOS Apple Silicon（开启「允许运行本机程序」后）**：通过本地 `127.0.0.1` 流式代理按 MP4 样本边界边下边硬件加速解密（支持进度条随机定位、多路滑动预读及无损 FLAC 播放），并可由 YesPlayMusic 内置磁盘缓存自动接管；遇到非 `faststart` 封装时自动降级为多路并发下载解密。
  - **其他平台或未开启本机程序权限时**：自动回退为纯 JS 原地解密（超过 24 MB 的加密无损会自动回落到高音质以确保 QuickJS 内存稳定）。

---

## 安装方式

### 方式一：通过 GitHub 链接安装（推荐）

1. 打开 YesPlayMusic → **设置 → 插件 → 安装插件**；
2. 粘贴本插件的 GitHub 仓库地址并确认权限后完成安装；
3. **macOS Apple Silicon 用户**：进入 **设置 → 插件 → 汽水音乐 → 设置**，开启 **「允许运行本机程序」**，即可使用扫码登录与流式硬件加速播放。

### 方式二：从本地文件夹安装

克隆或下载本仓库后，在 YesPlayMusic 的 **设置 → 插件 → 安装插件** 中选择「从本地文件夹安装…」，选中包含 `plugin.json` 的目录即可。

---

## 登录与配置说明

- **扫码登录（macOS Apple Silicon）**：开启「允许运行本机程序」后，插件会通过系统原生 `WKWebView` 运行官方安全组件完成扫码登录，触发 `2046` 安全验证时自动弹出官方验证窗口。
- **手动填写 Cookie（全平台通用）**：也可在插件设置中直接填写本人汽水音乐账号的 Cookie（手填凭证优先；退出登录后会忽略原手填凭证，直到重新登录或更换）。
- **签名服务（可选）**：用于会员完整播放流、曲库搜索与歌单编辑。留空默认使用上游 SodaM 公开的签名服务；你也可以在插件设置中填写自建签名服务地址与 Bearer Token。

---

## 安全与隐私说明

- 账号会话与 Cookie 仅由 YesPlayMusic 宿主保存在本机插件数据目录中，不会上传至任何第三方统计或存储服务。
- macOS 本地流式代理仅绑定 `127.0.0.1` 随机空闲端口，使用 64 位随机令牌鉴权、拒绝跨站 `Origin` 请求、控制面仅走私有进程 `stdin/stdout` 管道，并在插件重载、登出或空闲超时后自动退出，不留后台残留进程。
- 插件所有网络权限均在 [plugin.json](plugin.json) 中显式声明，无通配符域名权限。

---

## 从源码编译与验证

### 运行单元测试与静态检查（需要 Node.js 20+）

```bash
npm test
npm run check
```

### 重新编译 macOS ARM64 原生组件（需要 Xcode Command Line Tools）

```bash
swiftc -O -parse-as-library -target arm64-apple-macos13.0 \
  native/qishui-login.swift native/qishui-audio.swift native/qishui-proxy.swift \
  -o bin/darwin-arm64/qishui-login
chmod +x bin/darwin-arm64/qishui-login
```

---

## 开源协议与致谢

- 本项目遵循 **GNU Affero General Public License v3.0 or later（`AGPL-3.0-or-later`）**，详见 [LICENSE](LICENSE)。
- 鸣谢并参考了以下开源项目（完整来源、提交引用与第三方许可正文见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）：
  - [YesPlayMusic](https://github.com/qier222/YesPlayMusic)
  - [Coda](https://github.com/Wow-CaiCai/Coda)
  - [SodaM](https://github.com/sodahub-org/sodam) / [libresoda](https://github.com/sodahub-org/libresoda) / [music-lib](https://github.com/guohuiyuan/music-lib)
  - [qishui-api](https://github.com/guowenye/qishui-api)
  - [React 17.0.2](https://github.com/facebook/react)（MIT，用于离线支持 `2046` 官方验证组件）

---

## 免责声明

本项目为**非官方社区插件**，仅供个人学习、技术研究与自用，与汽水音乐、抖音或北京抖音科技有限公司无任何关联或官方授权。插件播放权限严格遵循用户自身账号权益，请遵守对应平台的服务条款与版权规范。相关商标、名称及图标权利归原权利人所有，如有侵权或异议请联系移除。
