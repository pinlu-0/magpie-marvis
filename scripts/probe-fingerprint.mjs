#!/usr/bin/env node
// 离线自检：设备指纹链路是否还通
//
// 只回答一个问题 —— 「现在还能签出一张格式正确、且与 qimei36 同源的 uskey 吗」。
//
// 它**不读账号、不打模型网关、不消耗任何额度**：qimei36 走 snowflake 申请
// （一次匿名设备指纹请求，与登录无关），uskey 在本地签。所以登出状态、
// 供应商关着、magpie 没开都能跑。
//
// 为什么要有它：4100404 有三种成因（签名不对 / 登录过期 / 设备被标记），
// 先跑这个把第一种排掉，再去看账号。
//
// 用法：
//   node scripts/probe-fingerprint.mjs
//   node scripts/probe-fingerprint.mjs --json      # 机器可读
//
// 退出码：0 = 链路正常；2 = 指纹链路坏了（上游改协议，查 local-uskey / qimei-*）；
//         1 = 环境问题（网络不通、配置缺失）

import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

import { generateQimei } from "../src/marvis/qimei-client.mjs"
import { mintUskey } from "../src/marvis/local-uskey.mjs"
import { busInfoOf } from "../src/marvis/protocol.mjs"

/** 上游要求 uskey 恰好 504 字符（mintUskey 内部也断言这一点） */
const USKEY_LENGTH = 504

/**
 * 固定随机量。
 *
 * mintUskey 默认每次生成新的 dev18 / rnd8 / blob，并用 Date.now() 当时间戳，
 * 所以「同一 bus_info 两次结果不同」是**正常的**。要验证「票是否绑住了 bus_info」，
 * 必须先把这些量全部钉死，只让 bus_info 变 —— 否则测到的是随机源，不是绑定关系。
 *
 * 漏掉任何一个（尤其是 nowMs 与 blob 里的秒级 BCD）都会让「同输入可复现」假失败。
 */
const FIXED_RANDOM = {
  dev18: Buffer.from("00112233445566778899aabbccddeeff0011", "hex"),
  rnd8: Buffer.from("0102030405060708", "hex"),
  nowMs: 1794000000000, // 2026-11-07 前后，固定即可
  blob: Buffer.from("012345678901234", "hex"), // 15 字节：秒级 BCD + 尾部
}

const HERE = dirname(fileURLToPath(import.meta.url))
const QIMEI_CFG = join(HERE, "..", "src", "marvis", "qimei-default.json")

const asJson = process.argv.includes("--json")
const out = { ok: false, steps: [] }

function step(name, ok, detail) {
  out.steps.push({ name, ok, detail })
  if (!asJson) console.log(`${ok ? "✓" : "✗"} ${name}${detail ? " —— " + detail : ""}`)
}

/** 由固定串派生一个合法单播 MAC：确定性，且不涉及任何账号 */
function probeMac(seed = "magpie-marvis-probe") {
  const h = createHash("sha256").update(seed).digest("hex").slice(0, 12)
  return "02" + h.slice(2) // 首字节最低位为 0 → 单播；且非全零
}

function finish(code) {
  out.ok = code === 0
  if (asJson) console.log(JSON.stringify(out, null, 2))
  else if (code === 0) console.log("\n结论：指纹链路正常。若仍 4100404，问题在登录态或设备被标记。")
  else if (code === 2) console.log("\n结论：指纹链路已坏 —— 上游多半改了协议，查 src/marvis/local-uskey.mjs 与 qimei-*.mjs。")
  else console.log("\n结论：环境问题，先确认能访问 snowflake.qq.com。")
  process.exit(code)
}

// ① 配置在不在
let cfg
try {
  cfg = JSON.parse(readFileSync(QIMEI_CFG, "utf8"))
  step("qimei 配置可读", true, `${cfg.endpoint ?? "?"} / app_version ${cfg.app_version ?? "?"}`)
} catch (err) {
  step("qimei 配置可读", false, err.message)
  finish(1)
}

// ② 能否申请到 qimei36
let qimei
const t0 = Date.now()
try {
  const r = await generateQimei(probeMac(), cfg)
  qimei = String(r?.qimei36 ?? "")
  const ms = Date.now() - t0
  const good = /^[0-9a-f]{36}$/i.test(qimei)
  step("qimei36 申请成功", good, good ? `${qimei}（${ms}ms）` : `格式非法：${JSON.stringify(qimei)}`)
  if (!good) finish(2)
} catch (err) {
  step("qimei36 申请成功", false, err.message)
  finish(2)
}

// ③ 能否签出 504 字符 uskey
const busA = busInfoOf({
  agentTag: "main",
  conversationId: "conv_probe",
  responseId: "resp_probe",
  scene: "agent_chat",
  model: "main-auto",
  nonce: "probe-nonce-a",
  openid: "probe-openid",
})
const busB = busA.replace("probe-nonce-a", "probe-nonce-b")

let uskeyA
try {
  uskeyA = mintUskey(qimei, busA, { ...FIXED_RANDOM })
  const good = uskeyA.length === USKEY_LENGTH
  step("uskey 签名成功", good, `${uskeyA.length} 字符（应为 ${USKEY_LENGTH}）`)
  if (!good) finish(2)
} catch (err) {
  step("uskey 签名成功", false, err.message)
  finish(2)
}

// ④ 票必须绑住 bus_info —— 随机量钉死，只换 nonce。
//    不绑的话同一张票会被复用到别的请求上，上游按「票与请求对不上」直接 403。
const uskeyB = mintUskey(qimei, busB, { ...FIXED_RANDOM })
step(
  "uskey 绑住 bus_info",
  uskeyA !== uskeyB,
  uskeyA === uskeyB ? "换 bus_info 后票没变 —— 签名没绑请求上下文，上游会 403" : "换 nonce 即换票 ✓",
)

// ⑤ 同输入必须同输出（算法确定性）。不同说明有未受控的随机量混进了票，
//    会让复现问题和 KAT 对拍失效。
const uskeyA2 = mintUskey(qimei, busA, { ...FIXED_RANDOM })
step(
  "同输入可复现",
  uskeyA === uskeyA2,
  uskeyA === uskeyA2 ? "一致 ✓" : "不一致 —— 存在额外随机源",
)

const allOk = out.steps.every((s) => s.ok)
finish(allOk ? 0 : 2)
