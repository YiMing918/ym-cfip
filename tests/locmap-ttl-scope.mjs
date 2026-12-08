// ym-cfip 测地区结果订阅 v1.35：有效期自选与地区范围（node tests/locmap-ttl-scope.mjs）
// stub KV + stub ASSETS（假池子），覆盖：
//   ① 默认 POST（不传 ttl/scope/regions）→ 30 天 TTL、记录 ttl=30、
//      scope=all，短码与老口径 locmapCode(map, fmt) 算出的一致（老链
//      接的码一个字不变）；
//   ② ttl=90 → 另一个码、KV 写入带 90 天 expirationTtl、记录 ttl=90；
//   ③ ttl=0 与 ttl="permanent" → 同一个码、KV 写入不带 expirationTtl
//      （永久）、记录 ttl=0；
//   ④ 非法 ttl 整单 400：0.5、-5、366、"abc"、400；
//   ⑤ scope=only + regions=[JP,US] → GET 只出 JP/US 两组；同映射
//      scope=all → 三组全出；
//   ⑥ 非法范围整单 400：scope=only 但 regions 为空、坏地区码、
//      regions 不是数组、scope 取值非法；
//   ⑦ 续期走记录自带的有效期：预置 25 小时前、ttl=90 的旧记录再
//      POST → 重写用 90 天 TTL、回包 ttlDays=90；
//   ⑧ 不存在的 m 码 → 404 且文案仍含「链接已过期」「重新测地区生成」。
import { onRequestPost } from "../functions/save.js";
import { handlePresetGet } from "../functions/_preset.js";
import { locmapCode, parseLocmapTtl } from "../functions/_locmap.js";

let pass = 0, failN = 0;
const chk = (name, cond, extra = "") => { if (cond) { pass++; console.log("PASS", name); } else { failN++; console.log("FAIL", name, extra); } };

class KVStub {
  constructor() { this.m = new Map(); this.puts = []; }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v, opts) { this.puts.push({ k, opts }); this.m.set(k, v); }
}
const kv = new KVStub();

const POOL = [
  "104.16.0.1:443#US12 [官方CF]",
  "104.16.0.2:8443#US34 [官方CF]",
  "8.216.44.94:443#JP56 [第三方]",
  "1.2.3.4:443#HK78 [某源 50ms]",
  "5.6.7.8:443#SG90 [某源]",
].join("\n") + "\n";
const assets = {
  fetch: async (url) => {
    const u = typeof url === "string" ? url : url.href;
    if (u.includes("/data/")) return new Response(POOL, { status: 200 });
    return new Response("", { status: 404 });
  },
};
const env = { SNAP: kv, ASSETS: assets };

const post = async (body) => {
  const req = new Request("https://example.com/save", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const resp = await onRequestPost({ request: req, env });
  return { status: resp.status, json: await resp.json().catch(() => null) };
};
const get = async (code) => {
  const resp = await handlePresetGet(
    { request: new Request("https://example.com/s/" + code + ".txt"), env }, code);
  return { status: resp.status, text: await resp.text() };
};

const MAP = { "104.16.0.1": "HK", "8.216.44.94": "JP", "1.2.3.4": "HK", "5.6.7.8": "SG" };

// ── ① 默认：30 天、老码不变 ───────────────────────────────────────
const r1 = await post({ mode: "locmap", map: MAP });
chk("① 默认 POST 200、ttlDays=30、scope=all", r1.status === 200 && r1.json.ttlDays === 30 && r1.json.scope === "all", JSON.stringify(r1.json));
const oldCode = await locmapCode(MAP, null);
chk("① 默认短码与老口径算出的一致", r1.json.code === oldCode, `${r1.json.code} vs ${oldCode}`);
const put1 = kv.puts.find(p => p.k === "locmap:" + r1.json.code);
chk("① KV 写入带 30 天 expirationTtl", !!put1 && put1.opts && put1.opts.expirationTtl === 30 * 24 * 3600, put1 ? JSON.stringify(put1.opts) : "no put");
const rec1 = JSON.parse(kv.m.get("locmap:" + r1.json.code));
chk("① 记录含 ttl=30、scope=all、regions=null", rec1.ttl === 30 && rec1.scope === "all" && rec1.regions === null, JSON.stringify(rec1));

// ── ② ttl=90：另一个码、90 天 ─────────────────────────────────────
const r2 = await post({ mode: "locmap", map: MAP, ttl: 90 });
chk("② ttl=90 POST 200、码与默认不同", r2.status === 200 && r2.json.code !== r1.json.code && r2.json.ttlDays === 90, JSON.stringify(r2.json));
const put2 = kv.puts.find(p => p.k === "locmap:" + r2.json.code);
chk("② KV 写入带 90 天 expirationTtl", !!put2 && put2.opts && put2.opts.expirationTtl === 90 * 24 * 3600, put2 ? JSON.stringify(put2.opts) : "no put");

// ── ③ 永久：ttl=0 与 "permanent" 同码、不带过期 ───────────────────
const r3 = await post({ mode: "locmap", map: MAP, ttl: 0 });
const r3b = await post({ mode: "locmap", map: MAP, ttl: "permanent" });
chk("③ ttl=0 与 ttl=permanent 同码", r3.status === 200 && r3b.status === 200 && r3.json.code === r3b.json.code, `${r3.json && r3.json.code} vs ${r3b.json && r3b.json.code}`);
chk("③ 永久码与默认/90 天码都不同", r3.json.code !== r1.json.code && r3.json.code !== r2.json.code);
const put3 = kv.puts.find(p => p.k === "locmap:" + r3.json.code);
chk("③ 永久 KV 写入不带 expirationTtl", !!put3 && (put3.opts === undefined || put3.opts.expirationTtl === undefined), put3 ? JSON.stringify(put3.opts) : "no put");
const rec3 = JSON.parse(kv.m.get("locmap:" + r3.json.code));
chk("③ 永久记录 ttl=0", rec3.ttl === 0, JSON.stringify(rec3));
chk("③ parseLocmapTtl：空=30、永久字样=0、365 收、366 拒", parseLocmapTtl().days === 30 && parseLocmapTtl("永久").days === 0 && parseLocmapTtl(365).days === 365 && !parseLocmapTtl(366).ok);

// ── ④ 非法 ttl 整单 400 ───────────────────────────────────────────
for (const [name, ttl] of [["小数", 0.5], ["负数", -5], ["366 天", 366], ["乱字符串", "abc"], ["400 天", 400]]) {
  const r = await post({ mode: "locmap", map: MAP, ttl });
  chk("④ 400：ttl " + name, r.status === 400, "got " + r.status);
}

// ── ⑤ 地区范围：only 只出所选，all 全出 ──────────────────────────
const r5 = await post({ mode: "locmap", map: MAP, scope: "only", regions: ["JP", "SG"] });
chk("⑤ only POST 200", r5.status === 200 && r5.json.scope === "only", JSON.stringify(r5.json));
const g5 = await get(r5.json.code);
const lines5 = g5.text.split("\n").filter(Boolean);
chk("⑤ only 出 JP/SG 两组共 2 条（HK 不进）", g5.status === 200 && lines5.length === 2
  && lines5.some(l => l.includes("#日本")) && lines5.some(l => l.includes("#新加坡")) && !g5.text.includes("#香港"), g5.text.trim());
const gAll = await get(r1.json.code);
const linesAll = gAll.text.split("\n").filter(Boolean);
chk("⑤ 同映射 all 出三组 4 条", gAll.status === 200 && linesAll.length === 4, gAll.text.trim());
const r5b = await post({ mode: "locmap", map: MAP, scope: "only", regions: ["SG", "JP"] });
chk("⑤ 地区顺序不同仍同码", r5b.json.code === r5.json.code, `${r5b.json.code} vs ${r5.json.code}`);

// ── ⑥ 非法范围整单 400 ───────────────────────────────────────────
for (const [name, body] of [
  ["only 但 regions 为空", { mode: "locmap", map: MAP, scope: "only", regions: [] }],
  ["坏地区码", { mode: "locmap", map: MAP, scope: "only", regions: ["XX"] }],
  ["regions 不是数组", { mode: "locmap", map: MAP, scope: "only", regions: "US" }],
  ["scope 取值非法", { mode: "locmap", map: MAP, scope: "bogus", regions: ["US"] }],
]) {
  const r = await post(body);
  chk("⑥ 400：" + name, r.status === 400, "got " + r.status);
}

// ── ⑦ 续期走记录自带的有效期 ─────────────────────────────────────
const code90 = await locmapCode(MAP, null, { ttlDays: 90, scope: "all", regions: null });
kv.m.set("locmap:" + code90, JSON.stringify({ v: 1, created: Date.now() - 25 * 3600e3, fmt: null, map: MAP, ttl: 90, scope: "all", regions: null }));
const putsBefore = kv.puts.filter(p => p.k === "locmap:" + code90).length;
const r7 = await post({ mode: "locmap", map: MAP, ttl: 90 });
chk("⑦ 旧记录续期同码、回包 ttlDays=90", r7.status === 200 && r7.json.code === code90 && r7.json.ttlDays === 90, JSON.stringify(r7.json));
const put7 = kv.puts.filter(p => p.k === "locmap:" + code90).slice(-1)[0];
chk("⑦ 续期重写用 90 天 TTL", kv.puts.filter(p => p.k === "locmap:" + code90).length === putsBefore + 1
  && put7.opts && put7.opts.expirationTtl === 90 * 24 * 3600, put7 ? JSON.stringify(put7.opts) : "no put");

// ── ⑧ 不存在的 m 码 404 ───────────────────────────────────────────
const g404 = await get("m000000000");
chk("⑧ 不存在短码 404", g404.status === 404, "got " + g404.status);
chk("⑧ 404 写明已过期、请重新测地区生成",
  g404.text.includes("链接已过期") && g404.text.includes("重新测地区生成"), g404.text.trim());

console.log(`\nlocmap-ttl-scope: pass=${pass} fail=${failN}`);
if (failN) process.exit(1);
