// mock-upstream.mjs — 模拟 snowflake 上游的各种异常响应
//
// 用法：node mock-upstream.mjs <port>
// 路由：/ola/v2?mode=<模式>
//   ok        正常（返回一个合法加密响应）
//   http500   500
//   http429   429
//   empty     200 + 空 body
//   notjson   200 + "not json"
//   nodata    200 + {"code":0}
//   badb64    200 + {"code":0,"data":"!!!!"}
//   badcode   200 + {"code":123,"data":"..."}
//   garbage   200 + {"code":0,"data":"<合法base64但不是加密数据>"}
//   slow      拖 20 秒再返回

import { createServer } from "node:http"
import { createCipheriv, randomBytes } from "node:crypto"

function mkEncryptedResponse(key, iv, qimei) {
  const field = (n, data) => {
    const out = []
    let v = (n << 3) | 2
    while (v >= 0x80) { out.push((v & 0x7f) | 0x80); v >>= 7 }
    out.push(v)
    let len = data.length
    while (len >= 0x80) { out.push((len & 0x7f) | 0x80); len >>= 7 }
    out.push(len)
    return Buffer.concat([Buffer.from(out), data])
  }
  const plain = Buffer.concat([field(1, Buffer.from(qimei, "ascii"))])
  const pad = 16 - (plain.length % 16)
  const padded = Buffer.concat([plain, Buffer.alloc(pad, pad)])
  const c = createCipheriv("aes-128-cbc", key, iv)
  c.setAutoPadding(false)
  const ct = Buffer.concat([c.update(padded), c.final()])
  return JSON.stringify({ code: 0, data: ct.toString("base64") })
}

const PORT = Number(process.argv[2] || 18999)

createServer((req, res) => {
  const url = new URL(req.url, "http://x")
  const mode = url.searchParams.get("mode") || "ok"
  let body = ""
  req.on("data", (c) => { body += c })
  req.on("end", () => {
    // 从请求里提取 key/iv：这里无法解出 RSA，所以用一个固定 key/iv 的响应，
    // 客户端解不出来 —— 用来测「解密失败」路径。
    const send = (code, text, ctype = "application/json") => {
      res.writeHead(code, { "content-type": ctype })
      res.end(text)
    }
    switch (mode) {
      case "http500": return send(500, "internal error", "text/plain")
      case "http429": return send(429, "too many requests", "text/plain")
      case "empty": return send(200, "")
      case "notjson": return send(200, "this is not json")
      case "nodata": return send(200, JSON.stringify({ code: 0 }))
      case "badb64": return send(200, JSON.stringify({ code: 0, data: "!!!!" }))
      case "badcode": return send(200, JSON.stringify({ code: 123, data: "AAAA" }))
      case "garbage": return send(200, JSON.stringify({ code: 0, data: randomBytes(48).toString("base64") }))
      case "slow":
        return setTimeout(() => send(200, "{}"), 20000)
      default:
        // ok：用固定 key/iv 加密，客户端必然解不开（也算测解密失败）
        return send(200, mkEncryptedResponse(randomBytes(16), randomBytes(16),
          "aa6e2ecff91f93c820465ef4300010b1ac0e"))
    }
  })
}).listen(PORT, "127.0.0.1", () => console.log("mock upstream on", PORT))
