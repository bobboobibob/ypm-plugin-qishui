# 第三方来源与开源许可声明（Third-Party Notices）

本项目以 **GNU Affero General Public License v3.0 or later（`AGPL-3.0-or-later`）** 开源分发，完整许可正文见仓库根目录 [LICENSE](LICENSE)。

---

## 1. 上游协议与参考项目

### YesPlayMusic
- 来源：<https://github.com/qier222/YesPlayMusic>
- 说明：宿主插件协议、清单结构与音乐数据模型参考 YesPlayMusic 3.1.0 插件规范。

### Coda
- 来源：<https://github.com/Wow-CaiCai/Coda>
- 许可：GNU AGPL-3.0-or-later
- 说明：汽水音乐的账号资料、曲库、电台字段映射，macOS 原生 WebKit Passport 扫码会话流程（参考 `QishuiPassportSession.swift`），以及签名播放与 CENC 音频解密架构（参考 `QishuiPlayback.swift`、`QishuiAudio.swift`）参考自 Coda 项目，并延续其 GNU AGPL-3.0-or-later 许可。

### SodaM 与 libresoda（衍生自 music-lib）
- 来源：
  - [SodaM](https://github.com/sodahub-org/sodam)（参考提交 `f43a22b6239e4fb6c4c099566f6722bcecfb9b60`）
  - [libresoda](https://github.com/sodahub-org/libresoda)（参考提交 `5edd2ff3b825f0a16b1e281204822ee06842df9c`）
  - 原始上游：[music-lib](https://github.com/guohuiyuan/music-lib)
- 许可：GNU AGPL-3.0-or-later
- 说明：
  - 本项目的 `src/mp4-decrypt.js`、`native/qishui-audio.swift` 与 `native/qishui-proxy.swift` 适配了 `play_auth` 密钥解码及 MP4 CENC（AES-128-CTR）解密流程，并保留 `AGPL-3.0-or-later` 许可；
  - `src/http.js` 中的 `DEFAULT_SIGNER_URL` 与 `DEFAULT_SIGNER_TOKEN` 沿用 SodaM 公开仓库中的默认公共配置（非本仓库私人凭据），用户可在插件设置中替换为自建签名服务地址与令牌。

### qishui-api
- 来源：<https://github.com/guowenye/qishui-api>
- 许可：MIT License
- 说明：部分接口路径、参数约定与数据结构映射参考该项目。

```text
MIT License

Copyright (c) 2026 arrow

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. 随附第三方运行时产物

### React 17.0.2 & ReactDOM 17.0.2
- 文件：`native/assets/react.production.min.js`、`native/assets/react-dom.production.min.js`
- 来源：<https://github.com/facebook/react>
- 许可：MIT License
- 用途：仅在 macOS 原生扫码组件触发官方 `2046` 二次验证弹窗时，离线提供官方验证页面所需的 React 运行时。

```text
MIT License

Copyright (c) Facebook, Inc. and its affiliates.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 3. 运行时组件与品牌权利说明

- **官方安全组件**：`native/qishui-login.swift` 在登录期间创建临时非持久化 `WKWebView`，仅于运行时从官方静态地址加载浏览器安全 SDK（`bdms.js`），本仓库不复制、不修改也不随仓库分发该 SDK 文件。
- **品牌与图标**：`qishui-logo.png` 为汽水音乐在中国区 App Store 页面展示的 256 × 256 PNG 图标。汽水音乐相关商标、品牌名称及图标资产的权利均归北京抖音科技有限公司及相关权利人所有；本项目为非官方社区插件，与权利人无任何隶属或授权关系。如权利人对图标或相关内容有任何异议，请联系仓库维护者，将在核实后第一时间移除。
