/* Snake Eyes charts: small, dependency-free SVG charts with tooltips, keyboard focus and legend toggles.
   Markup contract (see core/templates/core/partials/chart.html):
     <div class="chart" data-chart="chart-id-json"> ... </div> + <script type="application/json" id="chart-id-json">spec</script>
   spec = { type: "bar" | "hbar" | "line" | "donut", labels: [...], series: [{name, values:[...], color, colors?}], unit: "scans" } */
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const el = (name, attrs = {}, parent) => {
    const node = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (parent) parent.appendChild(node);
    return node;
  };
  const PALETTE = ["var(--cyan)", "#4c8dff", "var(--green)", "var(--amber)", "var(--red)", "#9b7bff"];
  const fmt = (n) => (Math.abs(n) >= 1000 ? n.toLocaleString("en-US") : String(n));

  function niceMax(max) {
    if (max <= 4) return 4;
    const pow = Math.pow(10, Math.floor(Math.log10(max)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * pow >= max) return m * pow;
    return max;
  }

  function tooltipFor(host) {
    let tip = host.querySelector(".chart-tip");
    if (!tip) {
      tip = document.createElement("div");
      tip.className = "chart-tip";
      tip.setAttribute("role", "status");
      tip.hidden = true;
      host.appendChild(tip);
    }
    const show = (html, x, y) => {
      tip.innerHTML = html;
      tip.hidden = false;
      const w = host.clientWidth;
      tip.style.left = Math.min(Math.max(x, 8), w - tip.offsetWidth - 8) + "px";
      tip.style.top = Math.max(y - tip.offsetHeight - 10, 0) + "px";
    };
    const hide = () => { tip.hidden = true; };
    return { show, hide };
  }

  function esc(text) {
    const d = document.createElement("div");
    d.textContent = String(text);
    return d.innerHTML;
  }

  function legend(host, spec, hidden, redraw) {
    const names = spec.type === "donut" ? spec.labels : spec.series.map((s) => s.name);
    if (names.length < 2 || (spec.type !== "donut" && spec.series.length < 2)) {
      if (spec.type !== "donut") return null;
    }
    const ul = document.createElement("ul");
    ul.className = "chart-legend";
    names.forEach((name, i) => {
      const colour = spec.type === "donut" ? (spec.series[0].colors || [])[i] || PALETTE[i % PALETTE.length]
        : spec.series[i].color || PALETTE[i % PALETTE.length];
      const li = document.createElement("li");
      const b = document.createElement("button");
      b.type = "button";
      b.className = "chart-legend-btn" + (hidden.has(i) ? " is-off" : "");
      b.setAttribute("aria-pressed", String(!hidden.has(i)));
      b.innerHTML = `<i style="background:${colour}"></i>${esc(name)}`;
      b.addEventListener("click", () => {
        if (hidden.has(i)) hidden.delete(i); else hidden.add(i);
        redraw();
      });
      li.appendChild(b);
      ul.appendChild(li);
    });
    return ul;
  }

  function drawAxes(svg, W, H, pad, max, ticks) {
    for (let i = 0; i <= ticks; i++) {
      const v = (max / ticks) * i;
      const y = pad.t + (H - pad.t - pad.b) * (1 - i / ticks);
      el("line", { x1: pad.l, x2: W - pad.r, y1: y, y2: y, class: "grid" }, svg);
      const t = el("text", { x: pad.l - 8, y: y + 4, class: "axis", "text-anchor": "end" }, svg);
      t.textContent = fmt(Math.round(v * 10) / 10);
    }
  }

  function xLabels(svg, labels, xAt, H, pad, every) {
    labels.forEach((label, i) => {
      if (i % every) return;
      const t = el("text", { x: xAt(i), y: H - pad.b + 18, class: "axis", "text-anchor": "middle" }, svg);
      t.textContent = label;
    });
  }

  function drawBar(host, svgBox, spec, hidden, tip) {
    const W = 640, H = 260, pad = { l: 42, r: 12, t: 12, b: 34 };
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart-svg", role: "img", "aria-label": spec.title || "Bar chart" }, svgBox);
    const visible = spec.series.map((s, i) => ({ s, i })).filter(({ i }) => !hidden.has(i));
    const max = niceMax(Math.max(1, ...visible.flatMap(({ s }) => s.values)));
    drawAxes(svg, W, H, pad, max, 4);
    const n = spec.labels.length, band = (W - pad.l - pad.r) / n;
    const group = Math.max(visible.length, 1), bw = Math.min(34, (band * 0.7) / group);
    const xAt = (i) => pad.l + band * i + band / 2;
    spec.labels.forEach((label, i) => {
      visible.forEach(({ s, i: si }, k) => {
        const v = s.values[i] || 0;
        const h = ((H - pad.t - pad.b) * v) / max;
        const x = xAt(i) - (bw * group) / 2 + k * bw;
        const bar = el("rect", { x, y: H - pad.b - h, width: bw - 2, height: Math.max(h, v ? 1 : 0), rx: 2, class: "bar", tabindex: 0,
          style: `fill:${s.color || PALETTE[si % PALETTE.length]}`, "aria-label": `${label}: ${s.name} ${v}` }, svg);
        const show = () => tip.show(`<b>${esc(label)}</b><br>${esc(s.name)}: ${fmt(v)} ${esc(spec.unit || "")}`, x + bw / 2, H - pad.b - h);
        bar.addEventListener("mouseenter", show); bar.addEventListener("focus", show);
        bar.addEventListener("mouseleave", tip.hide); bar.addEventListener("blur", tip.hide);
      });
    });
    xLabels(svg, spec.labels, xAt, H, pad, Math.ceil(n / 10));
  }

  function drawLine(host, svgBox, spec, hidden, tip) {
    const W = 640, H = 260, pad = { l: 42, r: 14, t: 12, b: 34 };
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart-svg", role: "img", "aria-label": spec.title || "Line chart" }, svgBox);
    const visible = spec.series.map((s, i) => ({ s, i })).filter(({ i }) => !hidden.has(i));
    const max = niceMax(Math.max(1, ...visible.flatMap(({ s }) => s.values)));
    drawAxes(svg, W, H, pad, max, 4);
    const n = spec.labels.length;
    const xAt = (i) => pad.l + (n === 1 ? (W - pad.l - pad.r) / 2 : ((W - pad.l - pad.r) * i) / (n - 1));
    const yAt = (v) => pad.t + (H - pad.t - pad.b) * (1 - v / max);
    visible.forEach(({ s, i: si }) => {
      const colour = s.color || PALETTE[si % PALETTE.length];
      const pts = s.values.map((v, i) => `${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`);
      if (n > 1) {
        el("polygon", { points: `${xAt(0)},${H - pad.b} ${pts.join(" ")} ${xAt(n - 1)},${H - pad.b}`, class: "area", style: `fill:${colour}` }, svg);
        el("polyline", { points: pts.join(" "), class: "line", style: `stroke:${colour}` }, svg);
      }
    });
    // One focusable column per x position so a single hover shows every series.
    const guide = el("line", { y1: pad.t, y2: H - pad.b, class: "guide", visibility: "hidden" }, svg);
    spec.labels.forEach((label, i) => {
      visible.forEach(({ s, i: si }) => {
        el("circle", { cx: xAt(i), cy: yAt(s.values[i] || 0), r: 3, class: "dot", style: `fill:${s.color || PALETTE[si % PALETTE.length]}` }, svg);
      });
      const colW = n === 1 ? W - pad.l - pad.r : (W - pad.l - pad.r) / (n - 1);
      const hit = el("rect", { x: xAt(i) - colW / 2, y: pad.t, width: colW, height: H - pad.t - pad.b, class: "hit", tabindex: 0,
        "aria-label": `${label}: ` + visible.map(({ s }) => `${s.name} ${s.values[i] || 0}`).join(", ") }, svg);
      const show = () => {
        guide.setAttribute("x1", xAt(i)); guide.setAttribute("x2", xAt(i)); guide.setAttribute("visibility", "visible");
        const top = Math.min(...visible.map(({ s }) => yAt(s.values[i] || 0)));
        tip.show(`<b>${esc(label)}</b>` + visible.map(({ s, i: si }) =>
          `<br><i class="sw" style="background:${s.color || PALETTE[si % PALETTE.length]}"></i>${esc(s.name)}: ${fmt(s.values[i] || 0)} ${esc(spec.unit || "")}`).join(""),
          (xAt(i) / W) * host.querySelector(".chart-svg").clientWidth, (top / H) * host.querySelector(".chart-svg").clientHeight);
      };
      const hideAll = () => { guide.setAttribute("visibility", "hidden"); tip.hide(); };
      hit.addEventListener("mouseenter", show); hit.addEventListener("focus", show);
      hit.addEventListener("mouseleave", hideAll); hit.addEventListener("blur", hideAll);
    });
    xLabels(svg, spec.labels, xAt, H, pad, Math.ceil(n / 8));
  }

  function drawHBar(host, svgBox, spec, hidden, tip) {
    const s = spec.series[0];
    const rows = spec.labels.map((label, i) => ({ label, v: s.values[i] || 0, i })).filter((r) => !hidden.has(r.i));
    const max = Math.max(1, ...rows.map((r) => r.v));
    const list = document.createElement("div");
    list.className = "hbars";
    rows.forEach((r) => {
      const colour = (s.colors || [])[r.i] || s.color || PALETTE[r.i % PALETTE.length];
      const row = document.createElement("div");
      row.className = "hbar-row"; row.tabIndex = 0;
      row.innerHTML = `<span class="hbar-label">${esc(r.label)}</span><span class="hbar-track"><span class="hbar-fill" style="width:${(r.v / max) * 100}%;background:${colour}"></span></span><span class="hbar-val">${fmt(r.v)}</span>`;
      row.setAttribute("aria-label", `${r.label}: ${r.v}`);
      const show = () => tip.show(`<b>${esc(r.label)}</b><br>${fmt(r.v)} ${esc(spec.unit || "")}`, 80, row.offsetTop + 8);
      row.addEventListener("mouseenter", show); row.addEventListener("focus", show);
      row.addEventListener("mouseleave", tip.hide); row.addEventListener("blur", tip.hide);
      list.appendChild(row);
    });
    svgBox.appendChild(list);
  }

  function drawDonut(host, svgBox, spec, hidden, tip) {
    const s = spec.series[0];
    const size = 220, cx = size / 2, cy = size / 2, R = 92, r = 58;
    const svg = el("svg", { viewBox: `0 0 ${size} ${size}`, class: "chart-svg donut", role: "img", "aria-label": spec.title || "Donut chart" }, svgBox);
    const items = spec.labels.map((label, i) => ({ label, v: s.values[i] || 0, i, colour: (s.colors || [])[i] || PALETTE[i % PALETTE.length] })).filter((x) => !hidden.has(x.i));
    const total = items.reduce((a, b) => a + b.v, 0);
    const center = el("text", { x: cx, y: cy - 2, class: "donut-total", "text-anchor": "middle" }, svg);
    center.textContent = fmt(total);
    const sub = el("text", { x: cx, y: cy + 18, class: "axis", "text-anchor": "middle" }, svg);
    sub.textContent = spec.center_label || spec.unit || "";
    if (!total) { el("circle", { cx, cy, r: (R + r) / 2, class: "donut-empty", "stroke-width": R - r }, svg); return; }
    let angle = -Math.PI / 2;
    items.forEach((it) => {
      if (!it.v) return;
      const frac = it.v / total, a2 = angle + frac * Math.PI * 2 - (items.filter((x) => x.v).length > 1 ? 0.012 : 0);
      const large = a2 - angle > Math.PI ? 1 : 0;
      const p = (rad, a) => [cx + rad * Math.cos(a), cy + rad * Math.sin(a)];
      let d;
      if (frac > 0.9999) {
        d = `M ${cx - R} ${cy} A ${R} ${R} 0 1 1 ${cx + R} ${cy} A ${R} ${R} 0 1 1 ${cx - R} ${cy} M ${cx - r} ${cy} A ${r} ${r} 0 1 0 ${cx + r} ${cy} A ${r} ${r} 0 1 0 ${cx - r} ${cy}`;
      } else {
        const [x1, y1] = p(R, angle), [x2, y2] = p(R, a2), [x3, y3] = p(r, a2), [x4, y4] = p(r, angle);
        d = `M ${x1} ${y1} A ${R} ${R} 0 ${large} 1 ${x2} ${y2} L ${x3} ${y3} A ${r} ${r} 0 ${large} 0 ${x4} ${y4} Z`;
      }
      const path = el("path", { d, class: "seg", "fill-rule": "evenodd", tabindex: 0, style: `fill:${it.colour}`,
        "aria-label": `${it.label}: ${it.v} (${Math.round(frac * 100)}%)` }, svg);
      const mid = angle + (a2 - angle) / 2;
      const show = () => tip.show(`<b>${esc(it.label)}</b><br>${fmt(it.v)} ${esc(spec.unit || "")} (${Math.round(frac * 100)}%)`,
        ((cx + R * Math.cos(mid)) / size) * svg.clientWidth, ((cy + R * Math.sin(mid)) / size) * svg.clientHeight);
      path.addEventListener("mouseenter", show); path.addEventListener("focus", show);
      path.addEventListener("mouseleave", tip.hide); path.addEventListener("blur", tip.hide);
      angle = a2 + (items.filter((x) => x.v).length > 1 ? 0.012 : 0);
    });
  }

  const DRAW = { bar: drawBar, line: drawLine, hbar: drawHBar, donut: drawDonut };

  function render(host) {
    const source = document.getElementById(host.dataset.chart);
    try {
      const spec = JSON.parse(source.textContent);
      const draw = DRAW[spec.type];
      if (!draw) throw new Error("unknown chart type");
      const hasData = spec.series.some((s) => s.values.some((v) => v > 0));
      host.innerHTML = "";
      if (!hasData) {
        host.innerHTML = `<div class="chart-empty"><strong>${esc(spec.empty || "No data yet")}</strong>Nothing has been recorded for this chart.</div>`;
        host.classList.add("is-ready");
        return;
      }
      const hidden = new Set();
      const stage = document.createElement("div");
      stage.className = "chart-stage";
      const paint = () => {
        stage.innerHTML = "";
        const tip = tooltipFor(host);
        draw(host, stage, spec, hidden, tip);
      };
      const lg = legend(host, spec, hidden, paint);
      host.appendChild(stage);
      if (lg) host.appendChild(lg);
      tooltipFor(host);
      paint();
      host.classList.add("is-ready");
    } catch (error) {
      host.innerHTML = '<div class="chart-empty is-error" role="alert"><strong>This chart could not be drawn</strong>The data is still available in the table below it.</div>';
      host.classList.add("is-ready");
    }
  }

  document.querySelectorAll("[data-chart]").forEach(render);
})();
