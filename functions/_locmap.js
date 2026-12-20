// 测地区结果订阅（v1.33，v1.35 加有效期自选与地区范围）：把访客在浏览器
// 里测出的「IP → 真实地区」映射存进 KV（SNAP，键 locmap:<短码>，默认
// 30 天自动过期；生成时可选 7/90/180/365 天或永久，永久不设过期），
// 订阅链接仍走 /s/<短码>.txt——短码是 'm' + 9 位十六进制：'m' 不是
// 十六进制字符，preset 的 10 位纯十六进制短码永不以 m 开头，两个命名
// 空间零碰撞，_preset.js 按码形分流。写入口在 save.js（mode:"locmap"，
// 与 preset 并列，同一套 Origin 校验与限额口径）。
// 拉取时现算（本文件 handleLocmapGet）：拿当前总池 ∩ 映射——只收
// 映射里有的 IP，地区代码改成映射的，再按地区分组、套用生成时存下
// 的导出格式（fmt）出名单，与页面「按实测/注册地导出」同口径：序号
// 按地区从 1 编；名字带不带源标注方括号由 fmt 里有没有 {来源}/{标签}
// 决定。映射里的 IP 若已被聚合轮换出池子，自然不在名单里；没测过
// 的新 IP 没有映射、也不会进。映射只存「IP → 地区」这一件测得的
// 事实，不存访客的任何其他东西。
import { loadPool, parseLine, applyFmt, NAMES } from "./_sub_core.js";

export const LOCMAP_CODE_RE = /^m[a-f0-9]{9}$/;
export const LOCMAP_TTL = 30 * 24 * 3600; // 30 天（秒，KV expirationTtl 口径）
export const LOCMAP_TTL_DEFAULT_DAYS = 30;
export const LOCMAP_TTL_MAX_DAYS = 365;
export const LOCMAP_MAX = 2000;
// 合法地区集合：订阅端点国家名表（含 SW 三网专区）+ ISO 3166-1
// alpha-2 全部 249 个国家/地区码。注册地数据（data/geo.json，
// GeoLite2 口径）每轮聚合都会冒出名表里没有的新国家——2026-12-21
// 实测已多出 LU/CR/CO/UZ/NG/IQ/VG/SY/BH/SK/BZ/MU/TJ 共 13 个，
// 旧口径「出现新国家先补名单」没跟上，结果访客测出的映射里只要
// 混进一条这类补标，整单被 invalid map 拒掉、订阅链接生成不了。
// 改成认全量 ISO 码后新国家自动放行、不再复发；XX 这类未分配码
// 仍不在集合里、照样整单 400。中文名没补到的地区，命名回退显
// 示两位代码（NAMES[cc] || cc），不影响出名单。
export const LOCMAP_CCS = new Set([...Object.keys(NAMES),
  "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT",
  "AU", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI",
  "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY",
  "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
  "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
  "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK",
  "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL",
  "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
  "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR",
  "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
  "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS",
  "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
  "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW",
  "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP",
  "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
  "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
  "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM",
  "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF",
  "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW",
  "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
  "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW"]);

// 与 aggregate.py / save.js 同口径的全球单播 IPv4 判定（本站第三份
// 同口径实现：save.js 的快照校验、probe.js 的建记录校验各一份——
// 模块间不互相 import 校验函数，是本站既有格局，避免循环依赖）。
function ipv4Nums(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  if (!parts.every(p => /^[0-9]+$/.test(p) && p.length <= 3 && Number(p) <= 255))
    return null;
  return parts.map(Number);
}
function ipv4GlobalNums(n) {
  const [a, b] = n;
  if (a === 0 || a === 10 || a === 127) return false;          // 本网络 / 私有 / 环回
  if (a === 100 && b >= 64 && b <= 127) return false;          // 100.64/10 CGNAT
  if (a === 169 && b === 254) return false;                    // 链路本地
  if (a === 172 && b >= 16 && b <= 31) return false;           // 172.16/12 私有
  if (a === 192 && b === 0 && n[2] === 0) return false;        // 192.0.0/24
  if (a === 192 && b === 0 && n[2] === 2) return false;        // 192.0.2/24 文档示例
  if (a === 192 && b === 168) return false;                    // 私有
  if (a === 198 && (b === 18 || b === 19)) return false;       // 198.18/15 基准测试
  if (a === 198 && b === 51 && n[2] === 100) return false;     // 文档示例
  if (a === 203 && b === 0 && n[2] === 113) return false;      // 文档示例
  if (a >= 224) return false;                                  // 组播 224/4 + 保留 240/4
  return true;
}
export function validGlobalIPv4(ip) {
  const n = ipv4Nums(ip);
  return n !== null && ipv4GlobalNums(n);
}

// 映射整单校验：普通对象、1..2000 条、键全是合法公网 IPv4、值全是
// 合法地区集合内的两位代码。任何一条不合格整单拒（与 /save 快照的
// 「有行不对整单 400」同口径），不静默丢条目——丢了访客不会知道，
// 名单会悄悄缺节点。
export function validLocmap(map) {
  if (!map || typeof map !== "object" || Array.isArray(map)) return false;
  const keys = Object.keys(map);
  if (!keys.length || keys.length > LOCMAP_MAX) return false;
  return keys.every(ip => validGlobalIPv4(ip)
    && typeof map[ip] === "string" && LOCMAP_CCS.has(map[ip]));
}

// fmt 与订阅端点同口径清洗：截断 300、去换行，纯空白等同未设（null）。
export function cleanLocmapFmt(raw) {
  if (typeof raw !== "string") return null;
  const f = raw.slice(0, 300).replace(/[\r\n]/g, "");
  return f.trim() === "" ? null : f;
}

// ── 有效期自选（v1.35）：ttl 入参 → 天数 ──
// 不传/空 → 默认 30 天；0、"0"、"permanent"、"永久" → 0 天 = 永久
// （KV 写记录时不带 expirationTtl）；1..365 的整数天数照收；其余
// （小数、负数、>365、乱字符串）一律非法，调用方回 400。
export function parseLocmapTtl(raw) {
  if (raw === undefined || raw === null || raw === "") return { ok: true, days: LOCMAP_TTL_DEFAULT_DAYS };
  if (raw === 0 || raw === "0" || raw === "permanent" || raw === "永久") return { ok: true, days: 0 };
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) return { ok: false };
  const n = Number(s);
  if (!Number.isInteger(n) || n < 1 || n > LOCMAP_TTL_MAX_DAYS) return { ok: false };
  return { ok: true, days: n };
}
// 天数 → KV expirationTtl（秒）：永久回 null，调用方写记录时不带过期。
export function locmapTtlSeconds(days) {
  return days === 0 ? null : days * 24 * 3600;
}
export function locmapTtlLabel(days) {
  return days === 0 ? "永久" : days + " 天";
}

// ── 地区范围（v1.35）：scope + regions ──
// scope 省缺/空 → "all"（全部实测地区，老口径）；"only" = 只出 regions
// 里列的地区；其他值非法。regions 省缺/空数组 → null（不限）；须为
// 合法地区码数组，去重后按码排序；含非法码或不是数组一律非法。
// 注意：scope=only 但 regions 为空/未给 = 选了个空集合，调用方应按
// 非法处理（否则会生成一条永远空的订阅），这里只做形状校验。
export function cleanLocmapScope(raw) {
  if (raw === undefined || raw === null || raw === "") return "all";
  if (raw === "all" || raw === "only") return raw;
  return null;
}
export function cleanLocmapRegions(raw) {
  if (raw === undefined || raw === null) return { ok: true, regions: null };
  if (!Array.isArray(raw)) return { ok: false };
  const set = new Set();
  for (const v of raw) {
    if (typeof v !== "string" || !LOCMAP_CCS.has(v)) return { ok: false };
    set.add(v);
  }
  return { ok: true, regions: set.size ? [...set].sort() : null };
}

// 短码由内容派生（与快照 contentId / preset presetCode 同思路）：
// 规范化 JSON（条目按 IP 排序、fmt 在内）的 SHA-256 取前 9 位十六
// 进制、加 'm' 前缀。同一份映射永远同一个码——重复生成直接命中
// 已存记录、零写入、不计限额。
// v1.35：非默认的 ttl/scope/regions 同样进规范化 JSON——同一份映射
// 选不同有效期或不同地区范围，必须是不同的码、不同的记录；默认
// 选项（30 天 + 全部地区）不进 JSON，老链接的码一个字不变。
export async function locmapCode(map, fmt, opts = {}) {
  const ttlDays = opts.ttlDays === undefined ? LOCMAP_TTL_DEFAULT_DAYS : opts.ttlDays;
  const scope = opts.scope || "all";
  const regions = opts.regions || null;
  const canon = { f: fmt || "", m: Object.keys(map).sort().map(ip => [ip, map[ip]]) };
  if (ttlDays !== LOCMAP_TTL_DEFAULT_DAYS) canon.t = ttlDays;
  if (scope !== "all") canon.s = scope;
  if (regions) canon.r = regions;
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(canon)));
  return "m" + [...new Uint8Array(buf)]
    .map(x => x.toString(16).padStart(2, "0")).join("").slice(0, 9);
}

// GET /s/<m 短码>.txt 的生成逻辑（由 _preset.js 按码形转交）。
export async function handleLocmapGet(context, code) {
  const headers = { "content-type": "text/plain; charset=utf-8", "cache-control": "no-cache", "profile-update-interval": "24" };
  if (!context.env || !context.env.SNAP)
    return new Response("# locmap storage not configured\n", { status: 501, headers });
  const raw = await context.env.SNAP.get("locmap:" + code);
  if (!raw)
    return new Response("# 链接已过期或不存在，请重新测地区生成（测地区结果默认只保存 30 天，选了永久的链接不会过期）\n", { status: 404, headers });
  let rec = null;
  try { rec = JSON.parse(raw); } catch (e) { rec = null; }
  if (!rec || typeof rec !== "object" || Array.isArray(rec)
      || !rec.map || typeof rec.map !== "object" || Array.isArray(rec.map))
    return new Response("# locmap corrupted\n", { status: 500, headers });
  // v1.35 地区范围：scope=only 时只出记录里 regions 列的地区；老记录
  // 没 scope/regions 字段按全部地区走，口径不变。
  const onlyRegions = rec.scope === "only" && Array.isArray(rec.regions) && rec.regions.length
    ? new Set(rec.regions) : null;
  const url = new URL(context.request.url);
  let pool = null;
  try { pool = await loadPool(context, url.origin, "/data/all.txt"); } catch (e) { pool = null; }
  if (pool === null)
    return new Response("# data unavailable\n", { status: 502, headers });
  // 当前池 ∩ 映射：逐行取 IP（去端口）查映射，命中才收、地区改成
  // 映射的；同行去重与页面导出一致（改名后完全相同的行只留一条）。
  const byRegion = {};
  const seen = new Set();
  for (const rawLine of pool) {
    const p = parseLine(rawLine);
    if (!p) continue;
    const ip = p.addr.replace(/:\d+$/, "");
    const cc = rec.map[ip];
    if (!cc) continue;
    if (onlyRegions && !onlyRegions.has(cc)) continue;
    const nl = rawLine.replace(/#[A-Z]{2}\d*/, "#" + cc + "1");
    if (seen.has(nl)) continue;
    seen.add(nl);
    (byRegion[cc] = byRegion[cc] || []).push(nl);
  }
  const out = [];
  for (const cc of Object.keys(byRegion).sort()) out.push(...byRegion[cc]);
  const fmt = cleanLocmapFmt(rec.fmt);
  return new Response(applyFmt(out, fmt).join("\n") + "\n", { headers });
}
