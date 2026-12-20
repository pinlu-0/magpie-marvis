# 第三方代码声明

本仓库包含以下第三方开源代码，按各自许可证使用。

---

## MiraiHub

- **来源**：https://github.com/xiaofan6ya/MiraiHub
- **许可证**：MIT License
- **Copyright (c) 2026 MiraiHub contributors**

### 使用的部分

| 本仓库路径 | 上游路径 | 用途 |
|---|---|---|
| `examples/uskey-service/uskey_local.py` | `admin/platform/marvis/core/uskey_local.py` | uskey 生成算法（AES-128-CBC + TEA 双反馈） |
| `examples/uskey-service/qimei_pkg/` | `admin/platform/marvis/core/qimei_*.py` | qimei36 设备指纹申请（报文构造 + RSA + 签名） |
| `examples/uskey-service/qimei_default.json` | 同名文件 | qimei 申请所需的端点与公钥配置 |

### JS 移植版（本仓库自有，基于上面三份改写）

0.2.85 起插件内建了纯 JS 的出票实现，全部从上面的 Python 版本逐函数移植：

| 本仓库路径 | 对应 Python | 验证方式 |
|---|---|---|
| `src/marvis/local-uskey.mjs` | `uskey_local.py` | 同一组输入下与 Python 输出逐字节一致（504 字符） |
| `src/marvis/qimei-wire.mjs` | `qimei_wire.py` | header 202B / device 279~289B / inner 逐字节一致 |
| `src/marvis/qimei-sign.mjs` | `qimei_request.py` | 68 字符签名，固定向量比对 |
| `src/marvis/qimei-packet.mjs` | `qimei_packet.py` | 整个 JSON 包逐字节一致 |
| `src/marvis/qimei-protocol.mjs` | `qimei_protocol.py` | 同一响应解出同一 qimei36 |
| `src/marvis/qimei-client.mjs` | `qimei_generate.py` | 同一 MAC 向上游申请，返回同一 qimei36 |
| `src/marvis/qimei-default.json` | `qimei_default.json` | 同名同内容 |

这些 JS 文件是**衍生作品**，同样适用 MiraiHub 的 MIT 许可。
其中签名用到的 ChaCha20 是自实现（Node 的 crypto 没有原始 ChaCha20，
bun 也不支持），已用固定向量验证与 Python `cryptography` 输出一致。

### 说明

这些文件**未作修改**（仅 `uskey_service.py` 外壳是本仓库自有代码）。
上游实现带有自检：4/4 条真实 uskey 逐字节 re-encode 相等，
纯 Python mint 的票可直接打上游 200。我们在此基础上做了端到端验证。

### MIT 许可证全文

```
MIT License

Copyright (c) 2026 MiraiHub contributors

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

## magpie-marvis（原始插件）

- **来源**：https://github.com/MYCF711/magpie-marvis
- **许可证**：MIT License

本仓库是它的修复分支，保留了原始版权声明与许可证（见 `LICENSE`）。
