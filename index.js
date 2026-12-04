import { useState, useEffect, useMemo } from "react";
import Head from "next/head";
import dynamic from "next/dynamic";
import { assess } from "../lib/assess";

const Graph = dynamic(() => import("../components/Graph"), { ssr: false });
const MODS = [["dns", "DNS records"], ["whois", "RDAP registration"], ["ssl", "TLS certificate"], ["subs", "Subdomain discovery"],
  ["web", "Headers and technologies"], ["email", "SPF, DKIM, DMARC"], ["geo", "IP geolocation"]];
const TABS = ["Overview", "Records", "Subdomains", "Web"];
const LV = { high: "bg-red-400", medium: "bg-amber-400", low: "bg-sky-400", info: "bg-emerald-400" };
const COL = { Low: "#34d399", Medium: "#fbbf24", High: "#f87171" };

const Panel = ({ title, right, children }) => (
  <section className="rounded-lg border border-ink-line bg-ink-800 p-4">
    {title && <div className="mb-3 flex items-center justify-between gap-3"><h3 className="font-medium text-white">{title}</h3>{right}</div>}
    {children}
  </section>
);
const Pill = ({ good, children }) => (
  <span className={`rounded px-2 py-0.5 text-xs ${good ? "bg-emerald-400/10 text-emerald-300" : "bg-red-400/10 text-red-300"}`}>{children}</span>
);
const Rows = ({ rows }) => (
  <dl className="divide-y divide-ink-line text-sm">
    {rows.map(([k, v]) => (
      <div key={k} className="grid grid-cols-3 gap-3 py-2">
        <dt className="text-mute">{k}</dt>
        <dd className="col-span-2 break-all font-mono text-[13px]">{Array.isArray(v) ? v.join(", ") || "None" : v || "Not available"}</dd>
      </div>
    ))}
  </dl>
);
const Err = ({ text }) => <p className="rounded border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">Could not read this data: {text}</p>;
const Ring = ({ score, level }) => {
  const c = 2 * Math.PI * 52;
  return (
    <svg viewBox="0 0 120 120" className="h-32 w-32 flex-none" role="img" aria-label={`Security score ${score} out of 100`}>
      <circle cx="60" cy="60" r="52" fill="none" stroke="#1E3550" strokeWidth="9" />
      <circle cx="60" cy="60" r="52" fill="none" stroke={COL[level]} strokeWidth="9" strokeLinecap="round" strokeDasharray={c}
        strokeDashoffset={c * (1 - score / 100)} transform="rotate(-90 60 60)" />
      <text x="60" y="60" textAnchor="middle" fill="#fff" fontSize="30" fontWeight="600">{score}</text>
      <text x="60" y="78" textAnchor="middle" fill="#8FA3B8" fontSize="9">{level.toUpperCase()} RISK</text>
    </svg>
  );
};

function buildGraph(d, r) {
  const nodes = [{ id: d, label: d, r: 11, color: "#F2B544", root: true }], links = [];
  const add = (id, label, rad, color, from) => { if (!nodes.some((n) => n.id === id)) nodes.push({ id, label, r: rad, color }); links.push([from, id]); };
  [...(r.dns?.A || []), ...(r.dns?.AAAA || [])].forEach((ip) => add(ip, ip, 7, "#fbbf24", d));
  (r.dns?.NS || []).forEach((n) => add("ns:" + n, n.replace(/\.$/, ""), 6, "#38bdf8", d));
  (r.dns?.MX || []).forEach((m) => { const h = m.split(" ")[1]; add("mx:" + h, h.replace(/\.$/, ""), 6, "#a78bfa", d); });
  (r.subs || []).slice(0, 40).forEach((s) => add(s.name, s.name, 4, s.ip ? "#34d399" : "#64748b", s.ip && nodes.some((n) => n.id === s.ip) ? s.ip : d));
  return { nodes, links };
}

export default function Home() {
  const [domain, setDomain] = useState("");
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [res, setRes] = useState({});
  const [done, setDone] = useState([]);
  const [log, setLog] = useState([]);
  const [target, setTarget] = useState("");
  const [tab, setTab] = useState("Overview");
  const [filter, setFilter] = useState("");
  const [history, setHistory] = useState([]);
  const [copied, setCopied] = useState("");

  useEffect(() => { try { setHistory(JSON.parse(localStorage.getItem("recon-history") || "[]")); } catch {} }, []);

  const finished = !busy && res.dns;
  const A = useMemo(() => (finished ? assess(res) : null), [finished, res]);
  const graph = useMemo(() => (finished ? buildGraph(target, res) : null), [finished, res, target]);

  async function scan(input) {
    const d = (input ?? domain).trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    if (!d) return setErr("Enter a domain to scan, for example example.com");
    if (!ok) return setErr("Confirm that you own this domain or have permission to check it");
    setErr(""); setBusy(true); setRes({}); setDone([]); setFilter(""); setTab("Overview"); setTarget(d); setDomain(d);
    setLog([`$ recon --target ${d} --passive`]);
    const say = (m) => setLog((l) => [...l, m]);
    const acc = {}; let fatal = "";
    await Promise.all(MODS.map(async ([k, label]) => {
      try {
        const r = await fetch(`/api/scan?module=${k}&domain=${encodeURIComponent(d)}`), j = await r.json();
        if (!r.ok) { if ([400, 404, 429].includes(r.status)) fatal = fatal || j.detail; throw new Error(j.detail || "failed"); }
        acc[k] = j; say(`[ ok ] ${label}`);
      } catch (e) { acc[k] = k === "subs" ? [] : { error: e.message }; say(`[fail] ${label}: ${e.message}`); }
      setDone((x) => [...x, k]);
    }));
    setBusy(false);
    if (fatal) { setErr(fatal); return; }
    setRes(acc);
    const a = assess(acc);
    const h = [{ domain: d, score: a.score, level: a.level }, ...history.filter((x) => x.domain !== d)].slice(0, 6);
    setHistory(h); try { localStorage.setItem("recon-history", JSON.stringify(h)); } catch {}
  }

  const copy = (t) => { navigator.clipboard?.writeText(t); setCopied(t); setTimeout(() => setCopied(""), 1200); };
  const download = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify({ domain: target, scanned_at: new Date().toISOString(), score: A.score, findings: A.findings, ...res }, null, 2)], { type: "application/json" }));
    a.download = `osint-recon-${target}.json`; a.click();
  };
  const subs = (res.subs || []).filter((s) => s.name.includes(filter.toLowerCase()));
  const passed = res.web?.headers?.filter((h) => h.present).length ?? 0;

  return (
    <>
      <Head>
        <title>OSINT Recon | Domain intelligence</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="description" content="Passive domain intelligence: DNS, RDAP, TLS, subdomains, email security and an interactive attack surface graph." />
      </Head>
      <header className="border-b border-ink-line">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-4 py-3">
          <div className="font-semibold text-white"><span className="text-signal">◉</span> OSINT Recon <span className="ml-2 font-normal text-mute">Domain intelligence</span></div>
          <span className="hidden text-xs text-mute sm:block">Public data only. No exploitation.</span>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-5 px-4 py-8">
        <div className="no-print">
          <h1 className="text-2xl font-semibold text-white sm:text-3xl">What does a domain reveal to the public?</h1>
          <p className="mt-2 max-w-2xl text-mute">Seven passive modules run in parallel and build a security score, fix-it advice and a live attack surface map.</p>
          <form className="mt-5 flex flex-col gap-2 sm:flex-row" onSubmit={(e) => { e.preventDefault(); scan(); }}>
            <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" aria-label="Domain"
              className="flex-1 rounded-md border border-ink-line bg-ink-950 px-3 py-2.5 font-mono text-sm placeholder:text-mute" />
            <button type="submit" disabled={busy} className="rounded-md bg-signal px-5 py-2.5 text-sm font-semibold text-ink-950 hover:brightness-110 disabled:opacity-60">{busy ? "Scanning..." : "Scan domain"}</button>
          </form>
          <label className="mt-3 flex items-start gap-2 text-sm text-mute">
            <input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} className="mt-1 accent-amber-400" />
            I own this domain or have permission to check it.
          </label>
          {err && <p role="alert" className="mt-3 rounded border border-red-400/30 bg-red-400/10 p-3 text-sm text-red-200">{err}</p>}
          {history.length > 0 && (
            <div className="mt-4 flex flex-wrap items-center gap-2 text-sm">
              <span className="text-mute">Recent</span>
              {history.map((h) => (
                <button key={h.domain} onClick={() => scan(h.domain)} className="rounded border border-ink-line px-2 py-1 font-mono text-xs hover:bg-ink-700">
                  <span style={{ color: COL[h.level] }}>{h.score}</span> {h.domain}</button>))}
              <button onClick={() => { setHistory([]); localStorage.removeItem("recon-history"); }} className="text-xs text-mute underline">Clear</button>
            </div>
          )}
        </div>

        {(busy || log.length > 0) && !err && (
          <Panel title={busy ? "Scan in progress" : "Scan log"} right={<span className="font-mono text-xs text-mute">{done.length}/{MODS.length}</span>}>
            <div className="mb-3 h-1.5 overflow-hidden rounded bg-ink-700"><div className="h-full bg-signal transition-all duration-500" style={{ width: `${(done.length / MODS.length) * 100}%` }} /></div>
            <pre className="max-h-40 overflow-auto rounded bg-ink-950 p-3 font-mono text-xs leading-5 text-emerald-300">{log.join("\n")}{busy ? "\n▌" : ""}</pre>
          </Panel>
        )}

        {finished && A && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div><div className="font-mono text-lg text-white">{target}</div><div className="text-xs text-mute">Scanned {new Date().toLocaleString()}</div></div>
              <div className="no-print flex gap-2">
                <button onClick={download} className="rounded-md border border-ink-line px-3 py-1.5 text-sm hover:bg-ink-700">Download JSON</button>
                <button onClick={() => window.print()} className="rounded-md border border-ink-line px-3 py-1.5 text-sm hover:bg-ink-700">Print</button>
              </div>
            </div>

            <nav className="no-print flex gap-1 overflow-x-auto border-b border-ink-line" role="tablist">
              {TABS.map((t) => (
                <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
                  className={`whitespace-nowrap border-b-2 px-3 py-2 text-sm ${tab === t ? "border-signal text-white" : "border-transparent text-mute hover:text-white"}`}>{t}</button>))}
            </nav>

            {tab === "Overview" && (
              <div className="space-y-4">
                <Panel>
                  <div className="flex flex-col items-center gap-5 sm:flex-row">
                    <Ring score={A.score} level={A.level} />
                    <div className="grid w-full flex-1 grid-cols-2 gap-3 md:grid-cols-4">
                      {[["IP address", <span key="i" className="font-mono text-base">{res.dns.A?.[0] || res.dns.AAAA?.[0] || "n/a"}</span>],
                        ["Hosting", res.geo?.[0] ? `${res.geo[0].org || "Unknown"}${res.geo[0].country ? `, ${res.geo[0].country}` : ""}` : "Unknown"],
                        ["Subdomains", (res.subs || []).length], ["Headers passed", `${passed} of ${res.web?.headers?.length || 0}`]].map(([k, v]) => (
                        <div key={k} className="rounded border border-ink-line p-3"><div className="text-xs text-mute">{k}</div><div className="mt-1 text-sm font-semibold text-white">{v}</div></div>))}
                    </div>
                  </div>
                </Panel>
                <Panel title="Findings and how to fix them">
                  <ul className="space-y-3 text-sm">{A.findings.map((f, i) => (
                    <li key={i} className="flex items-start gap-3"><span className={`mt-1.5 h-2 w-2 flex-none rounded-full ${LV[f.level]}`} />
                      <span><span className="text-mute">{f.level === "info" ? "Info" : `${f.level[0].toUpperCase()}${f.level.slice(1)} risk`}:</span> {f.text}
                        {f.fix && <span className="mt-0.5 block text-mute">Fix: {f.fix}</span>}</span></li>))}</ul>
                </Panel>
                <Panel title="Attack surface map" right={<span className="text-xs text-mute">Drag nodes. Hover for names.</span>}>
                  <Graph nodes={graph.nodes} links={graph.links} />
                  <div className="mt-2 flex flex-wrap gap-4 text-xs text-mute">
                    {[["#F2B544", "Domain"], ["#fbbf24", "IP"], ["#38bdf8", "Name server"], ["#a78bfa", "Mail server"], ["#34d399", "Live subdomain"], ["#64748b", "Unresolved"]].map(([c, l]) => (
                      <span key={l}><span className="mr-1 inline-block h-2 w-2 rounded-full" style={{ background: c }} />{l}</span>))}
                  </div>
                </Panel>
              </div>
            )}

            {tab === "Records" && (
              <div className="space-y-4">
                <Panel title="DNS records">
                  {Object.entries(res.dns).map(([type, vals]) => (
                    <div key={type} className="grid grid-cols-4 gap-3 border-t border-ink-line py-2 text-sm first:border-0">
                      <div className="text-mute">{type}</div>
                      <div className="col-span-3 space-y-1 font-mono text-[13px]">{vals.length ? vals.map((v) => (
                        <div key={v} className="flex items-center justify-between gap-2 break-all"><span>{v}</span>
                          <button onClick={() => copy(v)} className="no-print flex-none text-xs text-mute hover:text-white">{copied === v ? "Copied" : "Copy"}</button></div>)) : <span className="text-mute">No records</span>}</div>
                    </div>))}
                </Panel>
                <Panel title="Email security">{res.email.error ? <Err text={res.email.error} /> : (
                  <Rows rows={[["SPF", res.email.spf], ["DMARC", res.email.dmarc], ["DMARC policy", res.email.dmarc_policy], ["DKIM selectors found", res.email.dkim]]} />)}</Panel>
                <Panel title="Registration (RDAP)">{res.whois.error ? <Err text={res.whois.error} /> : (
                  <Rows rows={[["Registrar", res.whois.registrar], ["Created", res.whois.created], ["Updated", res.whois.updated], ["Expires", res.whois.expires], ["Status", res.whois.status], ["Name servers", res.whois.name_servers]]} />)}</Panel>
                <Panel title="TLS certificate" right={!res.ssl.error && <Pill good={res.ssl.days_left > 30}>{res.ssl.days_left} days left</Pill>}>{res.ssl.error ? <Err text={res.ssl.error} /> : (
                  <Rows rows={[["Issued to", res.ssl.subject], ["Issuer", res.ssl.issuer], ["Valid from", res.ssl.valid_from], ["Valid until", res.ssl.valid_to], ["Protocol", res.ssl.protocol], ["Alternative names", res.ssl.san]]} />)}</Panel>
              </div>
            )}

            {tab === "Subdomains" && (
              <Panel title={`Subdomains (${subs.length})`} right={<input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter" aria-label="Filter subdomains" className="rounded border border-ink-line bg-ink-950 px-2 py-1 text-sm" />}>
                {subs.length ? <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-mute"><tr><th className="py-1 font-normal">Name</th><th className="py-1 font-normal">IP</th><th className="py-1 font-normal">Found in</th></tr></thead>
                  <tbody>{subs.map((s) => <tr key={s.name} className="border-t border-ink-line"><td className="break-all py-2 font-mono text-[13px]">{s.name}</td><td className="py-2 font-mono text-[13px] text-mute">{s.ip || "No A record"}</td><td className="py-2 text-mute">{s.source}</td></tr>)}</tbody></table></div>
                  : <p className="text-sm text-mute">No subdomains match.</p>}
              </Panel>
            )}

            {tab === "Web" && (
              <div className="space-y-4">
                {res.web.error ? <Err text={res.web.error} /> : (
                  <>
                    <Panel title="Detected technologies">{res.web.tech.length ? (
                      <ul className="grid gap-2 sm:grid-cols-2">{res.web.tech.map((t, i) => <li key={i} className="flex justify-between rounded border border-ink-line px-3 py-2 text-sm"><span>{t.name}</span><span className="text-mute">{t.type}</span></li>)}</ul>)
                      : <p className="text-sm text-mute">Nothing was detected from headers or page content.</p>}</Panel>
                    <Panel title="Security headers" right={<Pill good={passed >= 4}>{passed} of {res.web.headers.length}</Pill>}>
                      {res.web.headers.map((h) => (
                        <div key={h.header} className="flex items-start justify-between gap-3 border-t border-ink-line py-2 text-sm first:border-0">
                          <div><div className="font-mono text-[13px]">{h.header}</div><div className="text-mute">{h.purpose}</div></div>
                          <Pill good={h.present}>{h.present ? "Present" : "Missing"}</Pill></div>))}
                    </Panel>
                    <Panel title="Disclosure files"><Rows rows={[["security.txt", res.web.security_txt ? "Found" : "Not found"], ["robots.txt", res.web.robots ? "Found" : "Not found"]]} /></Panel>
                  </>)}
              </div>
            )}
          </>
        )}
      </main>
      <footer className="mx-auto max-w-5xl px-4 pb-8 text-xs text-mute">Built for learning. Use only on domains you own or have written permission to assess.</footer>
    </>
  );
}
