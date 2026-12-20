#!/usr/bin/env node
// Windows 出票命令：直接调官方 Beacon SDK（beacon_napi.node）。
//
// 用法（由 uskey_service.py 调用，argv[1] = bus_info）：
//   node mint-win.mjs "marvisAgentTag=main&marvisConversationID=..."
//
// 需要的 4 个文件放在下面 NATIVE_DIR 指向的目录里（从 Marvis 客户端取）：
//   beacon_napi.node / qimei.dll / beacon_sdk.dll / beacon_wrapper.dll
//
// 环境变量：
//   MARVIS_NATIVE_DIR   默认 ../native（相对本文件）
//   MARVIS_QIMEI36      真机指纹；SDK 自己也能取，取不到时用它兜底

import { createRequire } from "node:module"
import { existsSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const require = createRequire(import.meta.url)
const HERE = dirname(fileURLToPath(import.meta.url))
const NATIVE_DIR = resolve(process.env.MARVIS_NATIVE_DIR || join(HERE, "..", "native"))

const REQUIRED = ["beacon_napi.node", "qimei.dll", "beacon_sdk.dll", "beacon_wrapper.dll"]
const APP_KEY = "0WIN06Y06DKV1IUQ"        // 与插件里一致
const APP_VERSION = "1.60.3300.408"

const busInfo = process.argv[2] || ""
if (!busInfo) {
  console.error("用法: node mint-win.mjs <bus_info>")
  process.exit(2)
}

const missing = REQUIRED.filter((f) => !existsSync(join(NATIVE_DIR, f)))
if (missing.length) {
  console.error(`native 目录缺文件（${NATIVE_DIR}）: ${missing.join(", ")}`)
  process.exit(3)
}

let mod
try {
  mod = require(join(NATIVE_DIR, "beacon_napi.node"))
} catch (e) {
  console.error("加载 beacon_napi.node 失败：" + (e?.message || e))
  process.exit(4)
}

try {
  if (typeof mod.init === "function") mod.init({ appKey: APP_KEY, appVersion: APP_VERSION })
} catch {
  /* 有些版本不需要 init，忽略 */
}

let ticket = ""
try {
  // SDK 的真实入口：getUskey(businessId, bus_info)
  ticket = String(mod.getUskey("marvis_client", busInfo) ?? "")
} catch (e) {
  console.error("getUskey 调用失败：" + (e?.message || e))
  process.exit(5)
}

ticket = ticket.trim()
if (!ticket || ticket === "null") {
  console.error("SDK 返回空票（bus_info 可能不被接受）")
  process.exit(6)
}

process.stdout.write(ticket)
