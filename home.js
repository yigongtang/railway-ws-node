// Multi-country residential (volunteer) pool generator for FlClash/Mihomo.
// Own implementation: fetches the public VPN Gate feed, filters TCP nodes,
// ranks by quality signals, TCP-probes candidates, emits Clash YAML.
// Untrusted feed/configs are parsed with a whitelist; nothing is executed
// and no OpenVPN directive is copied verbatim into the output.
const net = require("net");

const FEED = "https://www.vpngate.net/api/iphone/";
const COUNTRY_CN = {
  JP: "日本", KR: "韩国", TH: "泰国", US: "美国", AR: "阿根廷",
  CA: "加拿大", VN: "越南", RO: "罗马尼亚", MY: "马来西亚",
  TW: "台湾", HK: "香港", SG: "新加坡", GB: "英国", DE: "德国",
  FR: "法国", NL: "荷兰", AU: "澳大利亚", IN: "印度", ID: "印尼",
  PH: "菲律宾", RU: "俄罗斯", UA: "乌克兰", PL: "波兰", ES: "西班牙",
  IT: "意大利", BR: "巴西", MX: "墨西哥", TR: "土耳其",
};
const PER_COUNTRY = { JP: 4, KR: 4 };
const DEFAULT_PER_COUNTRY = 2;
const DANGEROUS = new Set([
  "script-security", "up", "down", "route-up", "route-pre-down",
  "ipchange", "learn-address", "auth-user-pass-verify", "client-connect",
  "client-disconnect", "plugin", "management", "config",
]);
const ALLOWED_CIPHERS = new Set([
  "AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "AES-128-GCM",
  "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "BF-CBC", "none",
]);
const ALLOWED_AUTHS = new Set(["MD5", "SHA1", "SHA256", "SHA384", "SHA512", "none"]);

let cache = { at: 0, yaml: null, stats: null };

function extractEndpoint(cfg) {
  const blocks = {};
  let text = cfg.replace(/\r\n/g, "\n");
  for (const tag of ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"]) {
    const m = text.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));
    if (m) {
      const body = m[1].trim();
      if (body.length > 20000) throw new Error("block too large");
      if ((tag === "ca" || tag === "cert") && !body.includes("BEGIN CERTIFICATE")) throw new Error("bad cert");
      if (tag === "key" && !body.includes("PRIVATE KEY")) throw new Error("bad key");
      if (!/^[A-Za-z0-9+/=\s\-:]+$/.test(body.replace(/-----[A-Z ]+-----/g, ""))) throw new Error("block charset");
      blocks[tag] = body;
      text = text.replace(m[0], "");
    }
  }
  if (!blocks.ca || !blocks.cert || !blocks.key) throw new Error("missing blocks");
  let host = null, port = null, proto = null, cipher = null, auth = null, keyDirection = null;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const [dir, ...args] = line.split(/\s+/);
    if (DANGEROUS.has(dir)) throw new Error("dangerous directive");
    if (dir === "remote" && args.length >= 2) { host = args[0]; port = Number(args[1]); }
    else if (dir === "proto") proto = args[0];
    else if (dir === "cipher") {
      let v = (args[0] || "").toUpperCase();
      if (v === "AES-CBC") v = "AES-128-CBC";
      if (!ALLOWED_CIPHERS.has(v)) throw new Error("cipher");
      cipher = v;
    } else if (dir === "auth") {
      const v = (args[0] || "").toUpperCase();
      if (!ALLOWED_AUTHS.has(v)) throw new Error("auth");
      auth = v;
    } else if (dir === "key-direction") keyDirection = args[0];
  }
  if (!host || !/^[A-Za-z0-9.\-]+$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("remote");
  if (!proto || !proto.startsWith("tcp")) throw new Error("not tcp");
  return { host, port, cipher, auth, keyDirection: blocks["tls-auth"] ? keyDirection : null, blocks };
}

function parseFeed(text) {
  const rows = [];
  for (const line of text.split("\n")) {
    if (!line || line.startsWith("*") || line.startsWith("#")) continue;
    const p = line.split(",");
    if (p.length < 15) continue;
    const [hostname, ip, score, ping, speed, countryLong, countryShort, sessions, uptime] = p;
    if (hostname.startsWith("public-vpn")) continue;
    let ep;
    try {
      const cfg = Buffer.from(p[p.length - 1], "base64").toString("utf8");
      ep = extractEndpoint(cfg);
    } catch { continue; }
    const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
    rows.push({
      hostname, ip, countryLong, countryShort,
      score: num(score), ping: num(ping), speed: num(speed),
      sessions: num(sessions), uptime: num(uptime), ep,
    });
  }
  return rows;
}

function rank(r) {
  // Quality: feed score, bandwidth, uptime; penalize ping and crowding.
  return Math.log10(r.score + 10) * 40
    + Math.log10(r.speed / 1e6 + 1) * 25
    + Math.min(r.uptime / 86400000, 30)
    - Math.min(r.ping, 500) / 25
    - Math.min(r.sessions, 100) / 20;
}
function grade(r) {
  const s = rank(r);
  return s >= 95 ? "A" : s >= 80 ? "B" : "C";
}

function probe(host, port, timeoutMs = 4000, handshake = true) {
  // OpenVPN-over-TCP handshake probe: send P_CONTROL_HARD_RESET_CLIENT_V2
  // and require a server control packet back, not just an open TCP port.
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = net.connect(port, host);
    let done = false;
    const finish = (ok) => { if (!done) { done = true; sock.destroy(); resolve(ok ? Date.now() - started : null); } };
    sock.setTimeout(timeoutMs);
    sock.once("timeout", () => finish(false));
    sock.once("error", () => finish(false));
    sock.once("connect", () => {
      if (!handshake) return finish(true);
      const session = Buffer.alloc(8);
      for (let i = 0; i < 8; i++) session[i] = Math.floor(Math.random() * 256);
      const payload = Buffer.concat([Buffer.from([0x38]), session]);
      sock.write(Buffer.concat([Buffer.from([0, payload.length]), payload]));
    });
    sock.once("data", (d) => finish(d.length >= 3));
  });
}

async function selectNodes(rows, handshake = true) {
  const byCountry = new Map();
  const seen = new Set();
  for (const r of rows.sort((a, b) => rank(b) - rank(a))) {
    const key = `${r.ep.host}:${r.ep.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (!byCountry.has(r.countryShort)) byCountry.set(r.countryShort, []);
    byCountry.get(r.countryShort).push(r);
  }
  const perCountry = await Promise.all([...byCountry].map(async ([cc, list]) => {
    const cap = PER_COUNTRY[cc] || DEFAULT_PER_COUNTRY;
    const candidates = list.filter((r) => r.sessions <= 60 && (r.ping === 0 || r.ping <= 250)).slice(0, cap + 8);
    const probed = await Promise.all(candidates.map(async (r) => ({ r, ms: await probe(r.ep.host, r.ep.port, 4000, handshake) })));
    return probed.filter((x) => x.ms !== null)
      .sort((a, b) => rank(b.r) - rank(a.r))
      .slice(0, cap)
      .map(({ r, ms }) => ({ ...r, probeMs: ms }));
  }));
  return perCountry.flat();
}

const q = (s) => JSON.stringify(String(s));
function block(lines, key, value) {
  lines.push(`    ${key}: |`);
  for (const l of value.split("\n")) lines.push(`      ${l}`);
}

function buildYaml(nodes, fronts, uuid) {
  const lines = [
    "mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: info", "ipv6: false",
    "dns:", "  enable: true", "  enhanced-mode: fake-ip", "  fake-ip-range: 198.18.0.1/16",
    "  default-nameserver:", "    - 223.5.5.5", "    - 119.29.29.29",
    "  proxy-server-nameserver:", "    - https://223.5.5.5/dns-query", "    - https://119.29.29.29/dns-query",
    "  nameserver:", "    - https://223.5.5.5/dns-query", "    - https://119.29.29.29/dns-query",
    "proxies:",
  ];
  for (const f of fronts) {
    lines.push(
      `  - name: ${q(f.name)}`, "    type: vless", `    server: ${q(f.host)}`, "    port: 443",
      `    uuid: ${q(uuid)}`, "    network: ws", "    tls: true", "    udp: false",
      `    servername: ${q(f.host)}`, "    client-fingerprint: chrome",
      "    ws-opts:", "      path: /ws", "      headers:", `        Host: ${q(f.host)}`,
    );
  }
  const counters = {};
  const named = nodes.map((n) => {
    const cn = COUNTRY_CN[n.countryShort] || n.countryLong || n.countryShort;
    counters[cn] = (counters[cn] || 0) + 1;
    const mbps = Math.round(n.speed / 1e6);
    return { ...n, cn, name: `${cn}家宽${counters[cn]}·${grade(n)}级·${mbps}Mbps` };
  });
  for (const n of named) {
    lines.push(
      `  - name: ${q(n.name)}`, "    type: openvpn", `    server: ${q(n.ep.host)}`,
      `    port: ${n.ep.port}`, "    proto: tcp", "    udp: false", "    handshake-timeout: 30",
    );
    if (n.ep.cipher) lines.push(`    cipher: ${n.ep.cipher}`);
    if (n.ep.auth) lines.push(`    auth: ${n.ep.auth}`);
    block(lines, "ca", n.ep.blocks.ca);
    block(lines, "cert", n.ep.blocks.cert);
    block(lines, "key", n.ep.blocks.key);
    for (const tag of ["tls-auth", "tls-crypt", "tls-crypt-v2"]) {
      if (n.ep.blocks[tag]) block(lines, tag, n.ep.blocks[tag]);
    }
    if (n.ep.keyDirection) lines.push(`    key-direction: ${q(n.ep.keyDirection)}`);
    lines.push("    dialer-proxy: 前置入口");
  }
  const countries = [...new Set(named.map((n) => n.cn))];
  lines.push("proxy-groups:");
  lines.push(
    `  - name: "节点选择"`, "    type: select", "    proxies:",
    `      - "机房自动（稳定）"`,
    `      - "家宽自动"`,
    ...countries.map((c) => `      - ${q(c + "家宽")}`),
    ...fronts.map((f) => `      - ${q(f.name)}`),
  );
  lines.push(
    `  - name: "家宽自动"`, "    type: fallback", "    url: http://www.gstatic.com/generate_204",
    "    interval: 600", "    timeout: 15000", "    lazy: true", "    proxies:",
    ...named.map((n) => `      - ${q(n.name)}`),
    "      - REJECT",
  );
  for (const c of countries) {
    lines.push(
      `  - name: ${q(c + "家宽")}`, "    type: fallback",
      "    url: http://www.gstatic.com/generate_204", "    interval: 600", "    timeout: 15000", "    lazy: true", "    proxies:",
      ...named.filter((n) => n.cn === c).map((n) => `      - ${q(n.name)}`),
      "      - REJECT",
    );
  }
  lines.push(
    `  - name: "机房自动（稳定）"`, "    type: fallback",
    "    url: http://www.gstatic.com/generate_204", "    interval: 600", "    timeout: 15000", "    lazy: true", "    proxies:",
    ...fronts.map((f) => `      - ${q(f.name)}`),
  );
  lines.push(
    `  - name: "前置入口"`, "    type: fallback",
    "    url: http://www.gstatic.com/generate_204", "    interval: 600", "    timeout: 15000", "    lazy: true", "    proxies:",
    ...fronts.map((f) => `      - ${q(f.name)}`),
  );
  lines.push("rules:", "  - MATCH,节点选择", "");
  return { yaml: lines.join("\n"), named };
}

async function homeYaml(fronts, uuid) {
  if (cache.yaml && Date.now() - cache.at < 30 * 60 * 1000) return cache;
  try {
    const res = await fetch(FEED, { headers: { "user-agent": "Mozilla/5.0" }, signal: AbortSignal.timeout(25000) });
    if (!res.ok) throw new Error(`feed ${res.status}`);
    const text = await res.text();
    if (text.length > 20 * 1024 * 1024) throw new Error("feed too large");
    const rows = parseFeed(text);
    let nodes = await selectNodes(rows, true);
    if (nodes.length < 3) nodes = await selectNodes(rows, false);
    if (nodes.length < 3) throw new Error("too few alive nodes");
    const { yaml, named } = buildYaml(nodes, fronts, uuid);
    const stats = {};
    for (const n of named) stats[n.cn] = (stats[n.cn] || 0) + 1;
    cache = { at: Date.now(), yaml, stats, total: named.length };
    return cache;
  } catch (err) {
    if (cache.yaml) return cache; // serve stale rather than break the subscription
    throw err;
  }
}

module.exports = { homeYaml, parseFeed, selectNodes, buildYaml, rank, grade };
