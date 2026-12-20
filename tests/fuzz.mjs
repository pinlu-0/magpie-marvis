// fuzz.mjs — 极端输入测试
import { pairOf } from "../src/marvis/fingerprint.mjs"
import { mintUskey } from "../src/marvis/local-uskey.mjs"
import { decodeResponse } from "../src/marvis/qimei-protocol.mjs"
import { randomBytes } from "node:crypto"

async function main() {
  process.env.MARVIS_USKEY_URL = "http://127.0.0.1:1/uskey" // 立刻拒绝，不拖时间

  const BIG = "A".repeat(1_000_000)

  const busCases = [
    ["1MB 超长", "originOpenID=" + BIG],
    ["10 万位 openid", "originOpenID=" + "A".repeat(100_000)],
    ["NUL 字节", "originOpenID=\u0000\u0000\u0000"],
    ["路径穿越", "originOpenID=../../../etc/passwd"],
    ["中文", "originOpenID=中文测试"],
    ["空字符串", ""],
    ["纯符号", "&&&===&&&"],
    ["只有参数名", "originOpenID="],
    ["重复 openid", "originOpenID=a&originOpenID=b"],
    ["含空格", "originOpenID=a b c"],
    ["换行注入", "originOpenID=a\noriginOpenID=b"],
    ["超长参数名", "x".repeat(100_000) + "=1"],
  ]

  console.log("=== A. pairOf 畸形 bus_info ===")
  for (const [name, bus] of busCases) {
    const t0 = Date.now()
    let out
    try {
      const r = await pairOf(bus, "guid")
      out = `uskey=${r.uskey.length} qimei=${r.qimei36 ? r.qimei36.slice(0, 8) : "(空)"}`
    } catch (err) {
      out = `抛错: ${String(err.message).slice(0, 50)}`
    }
    const ms = Date.now() - t0
    const flag = ms > 5000 ? "  ⚠️ 超 5 秒" : ""
    console.log(`  ${name.padEnd(18)} ${ms.toString().padStart(5)}ms  ${out}${flag}`)
  }

  console.log("\n=== B. mintUskey 畸形输入 ===")
  const qimeiOk = "ae4d11adae8bf584ed1aed8730001911ac06"
  const uskeyCases = [
    ["qimei36 太短", "abc", "model=m"],
    ["qimei36 非 hex", "z".repeat(36), "model=m"],
    ["qimei36 为空", "", "model=m"],
    ["bus_info 1MB", qimeiOk, "model=" + BIG],
    ["bus_info 含 NUL", qimeiOk, "model=a\u0000b"],
    ["bus_info 空", qimeiOk, ""],
  ]
  for (const [name, q, bus] of uskeyCases) {
    const t0 = Date.now()
    try {
      const s = mintUskey(q, bus)
      console.log(`  ${name.padEnd(18)} ${(Date.now()-t0).toString().padStart(5)}ms  成功 ${s.length} 字符`)
    } catch (err) {
      console.log(`  ${name.padEnd(18)} ${(Date.now()-t0).toString().padStart(5)}ms  抛错: ${String(err.message).slice(0, 45)}`)
    }
  }

  console.log("\n=== C. decodeResponse 畸形输入 ===")
  const key = randomBytes(16), iv = randomBytes(16)
  const respCases = [
    ["null", null],
    ["数组", [1, 2, 3]],
    ["数字", 42],
    ["超长字符串", "x".repeat(1_000_000)],
    ["嵌套很深", { code: 0, data: { a: { b: { c: {} } } } }],
    ["data 超长", { code: 0, data: "A".repeat(1_000_000) }],
    ["code 是对象", { code: {}, data: "AAAA" }],
  ]
  for (const [name, resp] of respCases) {
    const t0 = Date.now()
    try {
      decodeResponse(resp, { key, iv })
      console.log(`  ${name.padEnd(18)} ${(Date.now()-t0).toString().padStart(5)}ms  ⚠️ 没抛错`)
    } catch (err) {
      console.log(`  ${name.padEnd(18)} ${(Date.now()-t0).toString().padStart(5)}ms  抛错: ${String(err.message).slice(0, 45)}`)
    }
  }

  console.log("\n=== D. 内存占用 ===")
  const before = process.memoryUsage().heapUsed
  for (let i = 0; i < 200; i += 1) {
    try { mintUskey(qimeiOk, "model=m") } catch { /* ignore */ }
  }
  const after = process.memoryUsage().heapUsed
  console.log(`  200 次签名后堆增长: ${((after - before) / 1024 / 1024).toFixed(1)} MB`)
}
main()
