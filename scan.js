import { clean, publicIps, dnsScan, whoisScan, sslScan, subsScan, webScan, emailScan, geoScan } from "../../lib/scanners";

const MODULES = { dns: dnsScan, whois: whoisScan, ssl: sslScan, subs: subsScan, web: webScan, email: emailScan, geo: geoScan };
const hits = new Map(); // best-effort rate limit per serverless instance

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress).split(",")[0];
  const now = Date.now(), recent = (hits.get(ip) || []).filter((t) => now - t < 600000);
  if (recent.length >= 80) return res.status(429).json({ detail: "Too many scans. Wait a few minutes and try again" });
  hits.set(ip, [...recent, now]);
  try {
    const run = MODULES[req.query.module];
    if (!run) return res.status(400).json({ detail: "Unknown module" });
    const d = clean(req.query.domain);
    res.status(200).json(await run(d, await publicIps(d)));
  } catch (e) { res.status(e.code || 500).json({ detail: e.message }); }
}
