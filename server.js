const http = require("http");
const net = require("net");
const { WebSocketServer } = require("ws");
const { homeYaml } = require("./home");

const PORT = process.env.PORT || 8080;
const UUID = (process.env.UUID || "00000000-0000-4000-8000-000000000000").toLowerCase();
// SUB_NODES: "host1|美国加利福尼亚机房,host2|新加坡机房"
const NODES = (process.env.SUB_NODES || "")
  .split(",").map((s) => s.trim()).filter(Boolean)
  .map((s) => { const [host, remark] = s.split("|"); return { host: host.trim(), remark: (remark || host).trim() }; });

function subscription() {
  const links = NODES.map(({ host, remark }) =>
    `vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${host}&type=ws&host=${host}&path=%2Fws#${encodeURIComponent(remark)}`);
  return Buffer.from(links.join("\n")).toString("base64");
}

function clashYaml() {
  const q = (s) => JSON.stringify(String(s));
  const proxies = NODES.map(({ host, remark }) => [
    `  - name: ${q(remark)}`,
    `    type: vless`,
    `    server: ${q(host)}`,
    `    port: 443`,
    `    uuid: ${q(UUID)}`,
    `    network: ws`,
    `    tls: true`,
    `    udp: false`,
    `    servername: ${q(host)}`,
    `    client-fingerprint: chrome`,
    `    ws-opts:`,
    `      path: /ws`,
    `      headers:`,
    `        Host: ${q(host)}`,
  ].join("\n")).join("\n");
  const names = NODES.map(({ remark }) => `      - ${q(remark)}`).join("\n");
  return [
    `mixed-port: 7890`,
    `allow-lan: false`,
    `mode: rule`,
    `log-level: info`,
    `ipv6: false`,
    `dns:`,
    `  enable: true`,
    `  enhanced-mode: fake-ip`,
    `  fake-ip-range: 198.18.0.1/16`,
    `  default-nameserver:`,
    `    - 223.5.5.5`,
    `    - 119.29.29.29`,
    `  proxy-server-nameserver:`,
    `    - https://223.5.5.5/dns-query`,
    `    - https://119.29.29.29/dns-query`,
    `  nameserver:`,
    `    - https://223.5.5.5/dns-query`,
    `    - https://119.29.29.29/dns-query`,
    `proxies:`,
    proxies,
    `proxy-groups:`,
    `  - name: "节点选择"`,
    `    type: select`,
    `    proxies:`,
    `      - "自动测速"`,
    names,
    `  - name: "自动测速"`,
    `    type: url-test`,
    `    url: http://www.gstatic.com/generate_204`,
    `    interval: 300`,
    `    tolerance: 50`,
    `    proxies:`,
    names,
    `rules:`,
    `  - MATCH,节点选择`,
    ``,
  ].join("\n");
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/") { res.writeHead(200, { "content-type": "text/plain" }); return res.end("ok\n"); }
  if (url.pathname === "/clash" || url.pathname === "/clash.yaml" || (url.pathname === "/sub" && url.searchParams.get("format") === "clash")) {
    res.writeHead(200, { "content-type": "text/yaml; charset=utf-8", "cache-control": "no-store", "content-disposition": "attachment; filename=clash.yaml", "profile-update-interval": "6" });
    return res.end(clashYaml());
  }
  if (url.pathname === "/home" || url.pathname === "/home.yaml") {
    try {
      const fronts = NODES.map((n) => ({ host: n.host, name: n.remark }));
      const { yaml } = await homeYaml(fronts, UUID);
      res.writeHead(200, { "content-type": "text/yaml; charset=utf-8", "cache-control": "no-store", "content-disposition": "attachment; filename=home.yaml", "profile-update-interval": "1" });
      return res.end(yaml);
    } catch {
      res.writeHead(503, { "content-type": "text/plain" });
      return res.end("home pool temporarily unavailable");
    }
  }
  if (url.pathname === "/sub") { res.writeHead(200, { "content-type": "text/plain", "cache-control": "no-store" }); return res.end(subscription()); }
  res.writeHead(404); res.end("not found");
});

const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (req, socket, head) => {
  if (new URL(req.url, "http://x").pathname !== "/ws") return socket.destroy();
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
});

function parseHeader(buf) {
  if (buf.length < 18) return null;
  if (buf[0] !== 0) throw new Error("version");
  const got = [...buf.slice(1, 17)].map((b) => b.toString(16).padStart(2, "0")).join("");
  if (got !== UUID.replaceAll("-", "")) throw new Error("uuid");
  let p = 18 + buf[17];
  if (buf.length < p + 4) return null;
  if (buf[p] !== 1) throw new Error("tcp only");
  const port = buf.readUInt16BE(p + 1);
  const type = buf[p + 3]; p += 4;
  let host;
  if (type === 1) { if (buf.length < p + 4) return null; host = [...buf.slice(p, p + 4)].join("."); p += 4; }
  else if (type === 2) { if (buf.length < p + 1) return null; const n = buf[p++]; if (buf.length < p + n) return null; host = buf.slice(p, p + n).toString(); p += n; }
  else if (type === 3) {
    if (buf.length < p + 16) return null;
    const parts = []; for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(p + i).toString(16));
    host = parts.join(":"); p += 16;
  } else throw new Error("address type");
  return { host, port, payload: buf.slice(p) };
}

wss.on("connection", (ws) => {
  let remote = null, header = Buffer.alloc(0), closed = false;
  const close = () => { if (closed) return; closed = true; try { ws.close(); } catch {} try { remote?.destroy(); } catch {} };
  ws.on("message", (data) => {
    try {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
      if (remote) return remote.write(buf);
      header = Buffer.concat([header, buf]);
      if (header.length > 65536) throw new Error("header too large");
      const parsed = parseHeader(header);
      if (!parsed) return;
      remote = net.connect(parsed.port, parsed.host, () => {
        if (parsed.payload.length) remote.write(parsed.payload);
        ws.send(Buffer.from([0, 0]));
      });
      remote.on("data", (chunk) => { if (ws.readyState === ws.OPEN) ws.send(chunk); });
      remote.on("close", close); remote.on("error", close);
    } catch { close(); }
  });
  ws.on("close", close); ws.on("error", close);
});

server.listen(PORT, () => console.log("listening", PORT));
