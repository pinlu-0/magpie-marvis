# MAINTENANCE.md —— 维护台账

> 接手前先读这一页。上游协议随时会变，这里记录**已经验证过什么、下次该先查什么**。

## 一、身份

| 项 | 值 |
|---|---|
| 本仓库 | 维护分支，基线 = `try2223/magpie-marvis-2api@0.3.4` |
| 原始上游 | `MYCF711/magpie-marvis`（0.2.57，2026-11-17 起暂停维护） |
| provider id | `marvis` |
| 许可 | MIT（LICENSE + NOTICE.md + THIRD-PARTY.md 均保留） |

## 二、为什么上游会「调用模型直接有上游限制」

根因不是限流、不是密钥错、不是账号被封。**是 uskey 门禁。**

上游 `/v1/chat/completions` 从 2026-11-17 16:42 起校验请求头
`Ual-Access-MarvisExt.uskey` 必须按**本次请求**的 bus_info 现签：

```
marvisAgentTag & marvisConversationID & marvisResponseID
& marvisScene & model & nonce & originOpenID
```

0.2.57 的实现是 `randomBytes(376).toString("base64")`（见其
`src/marvis/fingerprint.mjs:85`）—— 随机串，必然 `403 {"code":4100404}`。
换账号、换 UA、换网络、改 system 首行全都无效，因为判据是签名本身。

**判据速查**：`4100404` = 风控/签名不对（可重试语义）；
`4100403` = 登录态过期；`4130001` = 模型 id 无效（套餐未授权）。

## 三、本分支修了什么

1. **uskey 按请求现签**：`src/marvis/local-uskey.mjs`，504 字符，
   与 MiraiHub Python 参考实现逐字节一致（KAT 见 `tests/qimei-vectors.test.mjs`）。
2. **qimei36 纯 JS 在线申请**：`src/marvis/qimei-*.mjs`，向 `snowflake.qq.com`
   申请真设备指纹，**不需要装 Marvis 客户端、不需要任何 DLL**。
   首次约 150~200ms，之后按 openid 缓存（1ms）。
3. **同源保证**：`pairOf()` 一次拿回 uskey + qimei36，两者必须来自同一设备，
   分开取会 4100404（见 `src/marvis/fingerprint.mjs` 注释）。
4. **每请求新 uskey**：同一 uskey 第 3 次请求起 403，不能缓存。

## 四、当前状态（2026-12-20 验证）

```
基线         try2223/magpie-marvis-2api 0.3.4
单测         node --test → 199 项，171 通过 / 0 失败 / 28 跳过（e2e 需凭据）
合规检查      node scripts/check.mjs → 42 通过 / 0 失败
入口自检      MarvisAuthPlugin() 正常返回 config / auth(6) / provider 三组钩子
指纹链路      沙箱实测：qimei36 36 位 ✓  uskey 504 字符 ✓  两次请求 uskey 不同 ✓
             qimei36 按账号稳定复用 ✓  冷启动 182ms / 热路径 1ms ✓
```

**未验证**：真实账号打上游拿 200（需用户授权并消耗额度）。

## 五、下次坏了先查什么（按顺序，成本从低到高）

1. `node --test` + `node scripts/check.mjs` —— 先确认不是自己的改动引入的。
2. 沙箱跑指纹链路（不消耗额度、不碰账号）：

```bash
node scripts/probe-fingerprint.mjs
```

   看三件事：qimei36 是否 36 位 hex、uskey 是否 504 字符、两次请求 uskey 是否不同。
   任何一项不满足 → 上游改了 uskey/qimei 协议，问题在 `src/marvis/local-uskey.mjs`
   或 `src/marvis/qimei-*.mjs`，与登录态无关。

3. 确认错误码：`4100404` 是签名/风控，`4100403` 是登录，`4130001` 是模型套餐。
   **不要**把 4100404 当登录失效去重登，白折腾。
4. 只有以上都正常、仍 4100404，才考虑设备被标记 —— 停几分钟、别并发、换出口。

## 六、已知边界

- **非官方**：腾讯随时可能再改协议（11-17 已经改过一次）。
- **一个 qimei36 只给一台机器用**：两台同时用会互相踩；同设备挂多号会被判批量操作。
  本分支按 openid 派生独立设备，避免共用。
- **模型表含已死槽位**：`claude-sonnet-4-6` / `claude-opus-4-6` / `gpt-5.4`
  对免费号回 4130001，`kimi-k2.5` 回 500。基线按原作者要求「全部列出」，
  需要时可改 `src/context.mjs` 的 `UNAVAILABLE_MODEL_IDS` 让它们从目录消失。
- **登录态 30 天**：refresh 成对轮换，旧 token 立刻失效；同号在 Marvis 客户端
  也登录会互相打掉。
- **与旧插件冲突**：本插件与 `magpie-marvis`（0.2.57）**同 provider id**，
  两个都装会抢签名权。装本分支前必须 `magpie plugin rm magpie-marvis`。

## 七、硬约束

- 只推功能分支，PR 绿了再合，**不要直推 main**。
- 交付前必跑：`node scripts/check.mjs`（退出 0）+ `node --test`。
- 改 `src/marvis/local-uskey.mjs` 或 `qimei-*.mjs` 必须跑 `tests/qimei-vectors.test.mjs`
  的固定向量，逐字节不能变。
