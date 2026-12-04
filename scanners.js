import dns from "dns/promises";
import tls from "tls";
import net from "net";

const R = new dns.Resolver({ timeout: 3500, tries: 1 });
const RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const fail = (m, code) => Object.assign(new Error(m), { code });

export function clean(raw) {
  const d = String(raw || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (!RE.test(d)) throw fail("Enter a valid domain, for example example.com", 400);
  return d;
}
const priv = (ip) => net.isIPv4(ip)
  ? /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.)/.test(ip)
  : /^(::1?$|f[cd]|fe[89ab]|ff|::ffff:)/i.test(ip);
export async function publicIps(d) {
  let a;
  try { a = await dns.lookup(d, { all: true }); } catch { throw fail("That domain does not resolve. Check the spelling", 404); }
  const ips = [...new Set(a.map((x) => x.address))];
  if (ips.some(priv)) throw fail("Private and internal addresses are blocked", 400);
  return ips;
}

export async function dnsScan(d) {
  const q = {
    A: () => R.resolve4(d), AAAA: () => R.resolve6(d), NS: () => R.resolveNs(d), CNAME: () => R.resolveCname(d),
    MX: async () => (await R.resolveMx(d)).sort((a, b) => a.priority - b.priority).map((m) => `${m.priority} ${m.exchange}`),
    TXT: async () => (await R.resolveTxt(d)).map((t) => t.join("")),
  };
  const out = {};
  await Promise.all(Object.entries(q).map(async ([k, f]) => { try { out[k] = await f(); } catch { out[k] = []; } }));
  return out;
}

export async function whoisScan(d) {
  try {
    const r = await fetch(`https://rdap.org/domain/${d}`, { signal: AbortSignal.timeout(8000), headers: { accept: "application/rdap+json" } });
    if (!r.ok) throw new Error(`RDAP lookup returned ${r.status}`);
    const j = await r.json();
    const ev = (n) => j.events?.find((e) => e.eventAction === n)?.eventDate || null;
    const reg = j.entities?.find((e) => e.roles?.includes("registrar"));
    return {
      registrar: reg?.vcardArray?.[1]?.find((v) => v[0] === "fn")?.[3] || null,
      created: ev("registration"), expires: ev("expiration"), updated: ev("last changed"),
      status: j.status || [], name_servers: (j.nameservers || []).map((n) => n.ldhName.toLowerCase()),
    };
  } catch (e) { return { error: e.message }; }
}

export const sslScan = (d) => new Promise((res) => {
  const s = tls.connect({ host: d, port: 443, servername: d, timeout: 6000 }, () => {
    const c = s.getPeerCertificate(), proto = s.getProtocol(); s.end();
    res({
      issuer: c.issuer?.O || c.issuer?.CN, subject: c.subject?.CN, valid_from: c.valid_from, valid_to: c.valid_to,
      days_left: Math.floor((new Date(c.valid_to) - Date.now()) / 864e5), protocol: proto,
      san: (c.subjectaltname || "").split(", ").map((x) => x.replace("DNS:", "")).slice(0, 25),
    });
  });
  s.on("error", (e) => res({ error: e.message }));
  s.on("timeout", () => { s.destroy(); res({ error: "Connection timed out" }); });
});

const WORDS = "www mail api dev test admin blog vpn ftp cdn staging portal app smtp ns1 shop support beta git docs status static assets m intranet remote webmail".split(" ");
export async function subsScan(d) {
  const found = {};
  try {
    const r = await fetch(`https://crt.sh/?q=%25.${d}&output=json`, { signal: AbortSignal.timeout(12000) });
    for (const e of await r.json()) for (let n of e.name_value.split("\n")) {
      n = n.trim().toLowerCase().replace(/^\*\./, "");
      if (n === d || n.endsWith("." + d)) found[n] = "Certificate logs";
    }
  } catch {}
  const wild = await R.resolve4(`zz${Date.now()}.${d}`).then(() => true, () => false);
  const names = [...new Set([...Object.keys(found), ...(wild ? [] : WORDS.map((w) => `${w}.${d}`))])].slice(0, 120);
  const out = await Promise.all(names.map(async (n) => {
    try { return { name: n, source: found[n] || "Common names", ip: (await R.resolve4(n))[0] }; }
    catch { return found[n] ? { name: n, source: found[n], ip: null } : null; }
  }));
  return out.filter(Boolean).sort((a, b) => a.name.localeCompare(b.name));
}

const HEADERS = {
  "Strict-Transport-Security": "Forces browsers to use HTTPS", "Content-Security-Policy": "Limits where scripts can load from",
  "X-Frame-Options": "Stops the page being framed (clickjacking)", "X-Content-Type-Options": "Stops MIME type sniffing",
  "Referrer-Policy": "Controls what referrer data is shared", "Permissions-Policy": "Limits camera, mic and other browser features",
};
const SIGS = { "Next.js": "/_next/", WordPress: "wp-content", React: "data-reactroot", jQuery: "jquery", Bootstrap: "bootstrap",
  Shopify: "cdn.shopify.com", Wix: "wix.com", "Google Analytics": "googletagmanager", "Tailwind CSS": "tailwind" };
export async function webScan(d) {
  const H = { "user-agent": "OSINT-Recon/2.0 (educational)" };
  const get = (u) => fetch(u, { redirect: "manual", headers: H, signal: AbortSignal.timeout(7000) }).catch(() => null);
  let [home, sec, rob] = await Promise.all([get(`https://${d}/`), get(`https://${d}/.well-known/security.txt`), get(`https://${d}/robots.txt`)]);
  const loc = home?.headers.get("location");
  if (home && home.status >= 300 && home.status < 400 && loc) {
    try {
      const u = new URL(loc, `https://${d}`);
      if (u.protocol === "https:" && (u.hostname === d || u.hostname.endsWith("." + d))) { await publicIps(u.hostname); home = (await get(u)) || home; }
    } catch {}
  }
  if (!home) return { error: "Website did not respond over HTTPS", headers: [], tech: [] };
  const h = home.headers, body = (await home.text().catch(() => "")).slice(0, 300000).toLowerCase(), tech = [];
  const add = (name, type) => tech.push({ name, type });
  if (h.get("server")) add(h.get("server"), "Web server");
  if (h.get("x-powered-by")) add(h.get("x-powered-by"), "Backend");
  if (h.get("cf-ray")) add("Cloudflare", "CDN / proxy");
  if (h.get("x-vercel-id")) add("Vercel", "Hosting");
  if (h.get("x-amz-cf-id")) add("Amazon CloudFront", "CDN / proxy");
  if (h.get("x-github-request-id")) add("GitHub Pages", "Hosting");
  for (const [k, v] of Object.entries(SIGS)) if (body.includes(v)) add(k, "Page clue");
  return {
    status: home.status, security_txt: sec?.status === 200, robots: rob?.status === 200, tech,
    headers: Object.entries(HEADERS).map(([header, purpose]) => ({ header, purpose, value: h.get(header), present: !!h.get(header) })),
  };
}

export async function emailScan(d) {
  const txt = async (n) => { try { return (await R.resolveTxt(n)).map((t) => t.join("")); } catch { return []; } };
  const [root, dmarcs, ...sel] = await Promise.all([txt(d), txt(`_dmarc.${d}`),
    ...["default", "google", "selector1", "selector2", "k1", "mail"].map(async (s) => ((await txt(`${s}._domainkey.${d}`)).length ? s : null))]);
  const dmarc = dmarcs.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null;
  return { spf: root.find((t) => t.toLowerCase().startsWith("v=spf1")) || null, dmarc,
    dmarc_policy: dmarc?.match(/;\s*p=(\w+)/i)?.[1]?.toLowerCase() || null, dkim: sel.filter(Boolean) };
}

export async function geoScan(d, ips) {
  const rows = await Promise.all(ips.slice(0, 3).map(async (ip) => {
    try {
      const j = await (await fetch(`https://ipwho.is/${ip}`, { signal: AbortSignal.timeout(5000) })).json();
      return j.success === false ? null : { ip, country: j.country, city: j.city, org: j.connection?.org, asn: j.connection?.asn };
    } catch { return null; }
  }));
  return rows.filter(Boolean);
}
