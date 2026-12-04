import { useEffect, useRef } from "react";

export default function Graph({ nodes, links }) {
  const ref = useRef();
  useEffect(() => {
    const c = ref.current, x = c.getContext("2d"), dpr = window.devicePixelRatio || 1;
    const W = c.clientWidth, H = 440;
    c.width = W * dpr; c.height = H * dpr; x.scale(dpr, dpr);
    const N = nodes.map((n) => ({ ...n, x: W / 2 + (Math.random() - 0.5) * 200, y: H / 2 + (Math.random() - 0.5) * 200, vx: 0, vy: 0 }));
    const by = Object.fromEntries(N.map((n) => [n.id, n]));
    const L = links.map(([a, b]) => [by[a], by[b]]).filter(([a, b]) => a && b);
    let drag = null, hover = null, raf, t = 0;
    const near = (e) => { const r = c.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      return N.find((n) => Math.hypot(n.x - px, n.y - py) < n.r + 6) || null; };
    const down = (e) => { drag = near(e); };
    const move = (e) => { const r = c.getBoundingClientRect(); hover = near(e); c.style.cursor = hover ? "grab" : "default";
      if (drag) { drag.x = e.clientX - r.left; drag.y = e.clientY - r.top; drag.vx = drag.vy = 0; } };
    const up = () => { drag = null; };
    c.addEventListener("pointerdown", down); window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
    const tick = () => {
      t++;
      for (const a of N) {
        for (const b of N) { if (a === b) continue; const dx = a.x - b.x, dy = a.y - b.y, d = dx * dx + dy * dy + 0.5; a.vx += (dx / d) * 900; a.vy += (dy / d) * 900; }
        a.vx += (W / 2 - a.x) * 0.002; a.vy += (H / 2 - a.y) * 0.002;
      }
      for (const [a, b] of L) { const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, f = (d - 75) * 0.02;
        a.vx += (dx / d) * f; a.vy += (dy / d) * f; b.vx -= (dx / d) * f; b.vy -= (dy / d) * f; }
      for (const n of N) { if (n === drag) continue; n.vx *= 0.8; n.vy *= 0.8;
        n.x = Math.max(12, Math.min(W - 12, n.x + n.vx)); n.y = Math.max(12, Math.min(H - 12, n.y + n.vy)); }
      x.clearRect(0, 0, W, H);
      x.strokeStyle = "#2A4260"; x.lineWidth = 1;
      for (const [a, b] of L) { x.beginPath(); x.moveTo(a.x, a.y); x.lineTo(b.x, b.y); x.stroke(); }
      for (const n of N) {
        const r = n.r + (n.root ? 2.5 * Math.sin(t / 10) : 0);
        x.shadowColor = n.color; x.shadowBlur = n === hover ? 18 : 8; x.fillStyle = n.color;
        x.beginPath(); x.arc(n.x, n.y, r, 0, 7); x.fill(); x.shadowBlur = 0;
        if (n.r > 5 || n === hover) { x.fillStyle = "#cbd5e1"; x.font = "11px IBM Plex Mono, monospace"; x.fillText(n.label, n.x + r + 4, n.y + 4); }
      }
      raf = requestAnimationFrame(tick);
    };
    tick();
    return () => { cancelAnimationFrame(raf); c.removeEventListener("pointerdown", down); window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); };
  }, [nodes, links]);
  return <canvas ref={ref} className="h-[440px] w-full touch-none rounded-md bg-ink-950" aria-label="Interactive attack surface graph" />;
}
