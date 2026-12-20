// test-errors.mjs — 异常路径测试
import { readFileSync } from "node:fs"
import { generateQimeiSync } from "../src/marvis/qimei-client.mjs"

const base = JSON.parse(readFileSync("../src/marvis/qimei-default.json", "utf8"))
const MAC = "0200008a3f19"
const PORT = 18999

function cfgFor(mode) {
  return { ...base, endpoint: `http://127.0.0.1:${PORT}/ola/v2?mode=${mode}` }
}

const cases = [
  ["ok（key 不匹配，应解密失败）", "ok"],
  ["上游 500", "http500"],
  ["上游 429", "http429"],
  ["空 body", "empty"],
  ["非 JSON", "notjson"],
  ["缺 data 字段", "nodata"],
  ["data 非 base64", "badb64"],
  ["业务码非 0", "badcode"],
  ["data 是随机字节", "garbage"],
]

console.log("=== A. 上游异常 ===")
for (const [name, mode] of cases) {
  const t0 = Date.now()
  try {
    const r = generateQimeiSync(MAC, cfgFor(mode), { timeoutMs: 5000 })
    console.log(`  ${name.padEnd(26)} → 成功 ${r.qimei36} (${Date.now() - t0}ms)  ⚠️ 不该成功`)
  } catch (err) {
    console.log(`  ${name.padEnd(26)} → 抛错: ${String(err.message).slice(0, 60)} (${Date.now() - t0}ms)`)
  }
}

console.log("\n=== B. 配置异常 ===")
const badConfigs = [
  ["缺 rsa_public_key_pem", (c) => { delete c.rsa_public_key_pem; return c }],
  ["缺 app_key", (c) => { delete c.app_key; return c }],
  ["缺 device", (c) => { delete c.device; return c }],
  ["endpoint 为空", (c) => { c.endpoint = ""; return c }],
  ["endpoint 非 URL", (c) => { c.endpoint = "not-a-url"; return c }],
]
for (const [name, mutate] of badConfigs) {
  const c = mutate(JSON.parse(JSON.stringify(base)))
  try {
    const r = generateQimeiSync(MAC, c, { timeoutMs: 3000 })
    console.log(`  ${name.padEnd(26)} → 成功 ${r.qimei36}  ⚠️ 不该成功`)
  } catch (err) {
    console.log(`  ${name.padEnd(26)} → 抛错: ${String(err.message).slice(0, 60)}`)
  }
}

console.log("\n=== C. 输入异常 ===")
for (const [name, mac] of [["MAC 带冒号", "02:00:00:8a:3f:19"], ["MAC 非法", "zz"], ["MAC 空", ""], ["MAC 全零", "000000000000"]]) {
  try {
    const r = generateQimeiSync(mac, cfgFor("http500"), { timeoutMs: 2000 })
    console.log(`  ${name.padEnd(26)} → 成功  ⚠️ MAC 应该被归一化或拒绝`)
  } catch (err) {
    console.log(`  ${name.padEnd(26)} → ${String(err.message).slice(0, 70)}`)
  }
}
