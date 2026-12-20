// qimei-client.mjs — 向 snowflake 申请 qimei36（与 qimei_pkg/qimei_generate.py 一致）
//
// 流程：组装 header/device → inner frame → 外层包 → POST → 解密响应
// 算法来自 MiraiHub（MIT, Copyright (c) 2026 HanHan666666）。

import { createHash, randomBytes } from "node:crypto"
import { execFileSync } from "node:child_process"
import { encodeHeader, encodeDevicePayload, encodeInnerFrame, FALLBACK_INNER_KEY } from "./qimei-wire.mjs"
import { encodePacket } from "./qimei-packet.mjs"
import { decodeResponse } from "./qimei-protocol.mjs"

/**
 * 归一化 MAC 并做和 Python `normalize_mac` 同样的合法性检查。
 *
 * ⚠ 全零和多播地址必须拒绝：上游对这类 MAC 会回占位响应，
 *   看起来是 "成功" 但拿不到真 qimei36，排查时极难定位。
 */
function normalizeMac(mac) {
  const hex = String(mac || "").replace(/[:-]/g, "").toLowerCase()
  if (!/^[0-9a-f]{12}$/.test(hex)) throw new Error(`MAC 格式非法: ${mac}`)
  if (hex === "000000000000") throw new Error("MAC 不能是全零")
  if (parseInt(hex.slice(0, 2), 16) & 1) throw new Error("MAC 必须是单播地址（首字节最低位为 0）")
  return hex
}

/** 配置完整性检查 —— 缺字段时早失败，别等上游回占位响应 */
function validateConfig(config) {
  if (!config || typeof config !== "object") throw new Error("qimei 配置不是对象")
  for (const key of ["app_key", "app_version", "endpoint", "rsa_public_key_pem"]) {
    if (typeof config[key] !== "string" || config[key].length === 0) {
      throw new Error(`qimei 配置缺少 ${key}`)
    }
  }
  if (!config.device || typeof config.device !== "object" || Object.keys(config.device).length === 0) {
    throw new Error("qimei 配置缺少 device 字段表")
  }
  return config
}

/** RFC 4122 风格随机 hex（对应 Python 的 secrets.token_hex(8)） */
function tokenHex(n) {
  return randomBytes(n).toString("hex")
}

/** 221 个非零随机字节（RSAES-PKCS1-v1_5 的 PS） */
function randomNonZero(count) {
  const out = Buffer.alloc(count)
  for (let i = 0; i < count; i += 1) {
    let b = 0
    while (b === 0) b = randomBytes(1)[0]
    out[i] = b
  }
  return out
}

/** 从配置拼出 13 个 header 字段 */
function buildHeader(config, guid, timestampMs) {
  const header = {}
  for (let i = 1; i <= 13; i += 1) header[i] = Buffer.alloc(0)
  for (const [key, value] of Object.entries(config.header || {})) {
    header[Number(key)] = Buffer.from(String(value), "utf8")
  }
  header[1] = 1
  header[2] = Buffer.from(String(timestampMs) + tokenHex(8), "ascii")
  header[3] = 3
  header[4] = Buffer.from(config.app_key, "ascii")
  header[5] = Buffer.from("5.1.4.2", "ascii")
  header[6] = Buffer.from(config.app_version, "ascii")
  header[8] = Buffer.from(guid, "ascii")
  header[9] = Buffer.alloc(0)
  header[13] = 1
  return header
}

/** 从配置拼出 device 字段，并补上 MAC / guid / 网卡描述 */
function buildDevice(config, mac, guid) {
  const device = {}
  for (const [key, value] of Object.entries(config.device || {})) {
    const n = Number(key)
    device[n] = (n === 49 || n === 53) ? Number(value) : Buffer.from(String(value), "utf8")
  }
  device[20] = Buffer.from(mac, "ascii")
  device[32] = Buffer.from(guid, "ascii")
  device[42] = Buffer.from("Synthetic Ethernet Adapter,6," + mac + ";", "ascii")
  return device
}

/**
 * 用指定 MAC 申请一个 qimei36。
 *
 * @param {string} mac 形如 "02:00:00:8a:3f:19"
 * @param {object} config qimei_default.json 的内容
 * @param {{timeoutMs?: number}} [opts]
 * @returns {Promise<{qimei36: string, fields: object}>}
 */
export async function generateQimei(mac, config, opts = {}) {
  validateConfig(config)
  // ⚠ 必须按 Python 的 normalize_mac 归一化：去掉冒号、转小写。
  //   直接拿 "02:00:00:8a:3f:19" 去算 guid / 填字段，device 会多 10 字节，
  //   上游据此判为异常设备，只回一个 64 字符的占位 data。
  const macHex = normalizeMac(mac)

  const guid = createHash("md5")
    .update("qimei-experimental-mac-v1:" + macHex, "ascii")
    .digest("hex")
    .toUpperCase()

  // ⚠ 时钟精度必须到 100ns 量级：Date.now() 只有毫秒，乘 10000 之后
  //   低四位恒为 0，签名里的 fraction_us 就会是整千，上游据此判定异常并回占位响应
  //   （实测：固定输入对拍一致，但实际请求只拿到 64 字符的空 data）。
  //   用 hrtime 补足毫秒以下的精度。
  const nowNs = BigInt(Date.now()) * 1000000n + (process.hrtime.bigint() % 1000000n)
  const timestampMs = Number(nowNs / 1000000n)
  const ticks100ns = nowNs / 100n

  const header = buildHeader(config, guid, timestampMs)
  const device = buildDevice(config, macHex, guid)

  const innerKey = config.inner_key_hex
    ? Buffer.from(config.inner_key_hex, "hex")
    : FALLBACK_INNER_KEY
  const key = randomBytes(16)
  const iv = randomBytes(16)
  const nonce = randomBytes(8)
  const rsaPadding = randomNonZero(221)

  const inner = encodeInnerFrame(
    encodeHeader(header),
    encodeDevicePayload(device),
    { version: config.inner_version ?? 1, key: innerKey },
  )

  const signingCfg = config.signing || {}
  const body = encodePacket(inner, {
    appKey: Buffer.from(config.app_key, "ascii"),
    rsaPublicKeyPem: config.rsa_public_key_pem,
    key,
    iv,
    nonce,
    timestampMs,
    ticks100ns,
    signing: {
      version: signingCfg.version ?? 0,
      seed8: Buffer.from(signingCfg.seed8_hex || "0000000000000000", "hex"),
      tail4: Buffer.from(signingCfg.tail4_hex || "00000000", "hex"),
      enabled: signingCfg.enabled !== false,
    },
    rsaPadding,
  })

  const headers = { ...(config.headers || {}), "Accept-Encoding": "identity" }
  const response = await fetch(config.endpoint, {
    method: "POST",
    headers,
    body,
    redirect: "manual",
    signal: AbortSignal.timeout(opts.timeoutMs ?? 8000),
  })
  const text = await response.text()
  if (!response.ok) {
    throw new Error(`QIMEI 上游 HTTP ${response.status}: ${text.slice(0, 200)}`)
  }
  return decodeResponse(text, { key, iv })
}


/**
 * 同步版：组包逻辑相同，HTTP 用 curl 子进程发。
 *
 * 为什么要有同步版：`pairOf()` 在协议层是同步调用的（构造请求头时必须立刻拿到
 * uskey + qimei36），没法 await。出票桥不可用时用它现场申请。
 */
export function generateQimeiSync(mac, config, opts = {}) {
  validateConfig(config)
  const macHex = normalizeMac(mac)

  const guid = createHash("md5")
    .update("qimei-experimental-mac-v1:" + macHex, "ascii")
    .digest("hex")
    .toUpperCase()

  const nowNs = BigInt(Date.now()) * 1000000n + (process.hrtime.bigint() % 1000000n)
  const timestampMs = Number(nowNs / 1000000n)
  const ticks100ns = nowNs / 100n

  const header = buildHeader(config, guid, timestampMs)
  const device = buildDevice(config, macHex, guid)

  const innerKey = config.inner_key_hex
    ? Buffer.from(config.inner_key_hex, "hex")
    : FALLBACK_INNER_KEY
  const key = randomBytes(16)
  const iv = randomBytes(16)
  const nonce = randomBytes(8)
  const rsaPadding = randomNonZero(221)

  const inner = encodeInnerFrame(
    encodeHeader(header),
    encodeDevicePayload(device),
    { version: config.inner_version ?? 1, key: innerKey },
  )

  const signingCfg = config.signing || {}
  const body = encodePacket(inner, {
    appKey: Buffer.from(config.app_key, "ascii"),
    rsaPublicKeyPem: config.rsa_public_key_pem,
    key,
    iv,
    nonce,
    timestampMs,
    ticks100ns,
    signing: {
      version: signingCfg.version ?? 0,
      seed8: Buffer.from(signingCfg.seed8_hex || "0000000000000000", "hex"),
      tail4: Buffer.from(signingCfg.tail4_hex || "00000000", "hex"),
      enabled: signingCfg.enabled !== false,
    },
    rsaPadding,
  })

  const args = ["-sS", "--max-time", String(Math.round((opts.timeoutMs ?? 8000) / 1000)),
                "-X", "POST"]
  for (const [name, value] of Object.entries({ ...(config.headers || {}), "Accept-Encoding": "identity" })) {
    args.push("-H", `${name}: ${value}`)
  }
  args.push("--data-binary", "@-", "-w", "\n%{http_code}", config.endpoint)

  let out
  try {
    out = execFileSync("curl", args, {
      input: body,
      maxBuffer: 1 << 20,
      timeout: (opts.timeoutMs ?? 8000) + 2000,
      stdio: ["pipe", "pipe", "pipe"],
    })
  } catch (err) {
    const msg = err && err.message ? err.message : String(err)
    if (/timed?\s*out|ETIMEDOUT|max-time|SIGTERM/i.test(msg)) {
      throw new Error("QIMEI 请求超时")
    }
    throw new Error(`QIMEI 请求失败: ${msg.slice(0, 120)}`)
  }

  // curl 默认不因 HTTP 错误码退出，必须自己判 —— 否则 500 的错误页会被当 JSON 解析，
  // 报出来的是一句 "Unexpected token"，看不出真实原因。
  const text = out.toString("utf8")
  const cut = text.lastIndexOf("\n")
  const httpCode = Number(text.slice(cut + 1).trim())
  const payload = cut >= 0 ? text.slice(0, cut) : text
  if (!Number.isInteger(httpCode) || httpCode < 200 || httpCode >= 300) {
    throw new Error(`QIMEI 上游 HTTP ${httpCode}: ${payload.slice(0, 120)}`)
  }
  return decodeResponse(payload, { key, iv })
}
