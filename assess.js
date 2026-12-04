export function assess(r) {
  const f = []; let s = 100;
  const add = (level, text, fix, pen) => { f.push({ level, text, fix }); s -= pen; };
  const { ssl, web, email, whois, subs } = r;
  if (ssl?.error) add("high", `No valid HTTPS certificate (${ssl.error})`, "Install a trusted certificate. Let’s Encrypt is free and most hosts automate it.", 25);
  else if (ssl && ssl.days_left < 30) add("medium", `TLS certificate expires in ${ssl.days_left} days`, "Enable auto-renewal or renew the certificate now.", 8);
  const miss = (web?.headers || []).filter((h) => !h.present).map((h) => h.header);
  if (web && !web.error && miss.length) add(miss.length > 3 ? "medium" : "low", `${miss.length} security headers missing: ${miss.join(", ")}`, "Set them at your host or CDN. On Vercel, use the headers() option in next.config.js.", miss.length * 3);
  if (email && !email.error) {
    if (!email.spf) add("medium", "No SPF record, so email spoofing is easier", "Publish a TXT record such as v=spf1 include:<your-mail-provider> -all.", 8);
    if (!email.dmarc) add("medium", "No DMARC policy published", "Add a TXT record at _dmarc with v=DMARC1; p=quarantine; rua=mailto:you@yourdomain.", 10);
    else if (email.dmarc_policy === "none") add("low", "DMARC is monitor-only (p=none)", "Move to p=quarantine or p=reject once reports look clean.", 4);
  }
  if (web && !web.error && !web.security_txt) add("low", "No security.txt, so researchers have no clear way to report issues", "Publish /.well-known/security.txt (see securitytxt.org).", 2);
  if (web?.tech?.some((t) => /\d+\.\d+/.test(t.name))) add("low", "Server software version is disclosed in headers", "Hide version banners, for example server_tokens off in nginx.", 3);
  if (whois && !whois.error && whois.expires && (new Date(whois.expires) - Date.now()) / 864e5 < 30) add("medium", "Domain registration expires in under 30 days", "Renew the domain and turn on auto-renew.", 10);
  if ((subs?.length || 0) > 50) add("low", `${subs.length} subdomains found, a large attack surface`, "Retire unused subdomains and check for dangling DNS records.", 3);
  if (!f.length) f.push({ level: "info", text: "No obvious exposure found in public data", fix: "" });
  s = Math.max(0, s);
  return { score: s, level: s >= 80 ? "Low" : s >= 55 ? "Medium" : "High", findings: f };
}
