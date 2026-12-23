#!/usr/bin/env node
// Export a deck project to PDF (text and links stay live), and measure every text, box, table and line for export-deck.py,
// which writes them as native PowerPoint objects.
//   PLAYWRIGHT=<path to the playwright package> node scripts/export-deck.js <project dir> <out.pdf> <work dir>
// The work dir gets slides.json, icon pictures, and one picture of each slide to compare with. Reports slides whose content
// runs below the footer line or past an edge.
const fs = require('fs');
const path = require('path');
const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');

// The deck's icons, drawn on a 24 x 24 grid.
const ICONS = {
  Warning: '<path d="M12 3.5 21.5 20h-19z"/><path d="M12 10v4.5M12 17.2v.1"/>',
  Lock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>',
  Activity: '<path d="M2.5 12h4.5l3-8 4.5 16 3-8h4"/>',
  Home: '<path d="M3.5 11 12 3.5 20.5 11M6 9v11.5h12V9M10 20.5v-6h4v6"/>',
  Search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/>',
  Key: '<circle cx="7.5" cy="16" r="4"/><path d="m10.5 13 9-9M16 7.5l3 3"/>',
};

// Runs in the page: replaces the deck format's own elements with SVG.
function drawCustomElements(icons) {
  for (const e of document.querySelectorAll('x-icon')) {
    if (!icons[e.getAttribute('name')]) throw new Error('no drawing for icon ' + e.getAttribute('name'));
    e.style.display = 'block';
    e.innerHTML = `<svg data-icon="${e.getAttribute('name')}" width="100%" height="100%" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${icons[e.getAttribute('name')]}</svg>`;
  }
  for (const e of document.querySelectorAll('x-connector')) {
    const [x1, y1, x2, y2] = ['x1', 'y1', 'x2', 'y2'].map((k) => +e.getAttribute(k));
    const route = e.getAttribute('route') || 'straight';
    const turn = /^h (\d+)$/.exec(e.getAttribute('turn') || '');
    const bend = turn && x1 + (x2 - x1) * turn[1] / 100;
    const middle = { straight: [], hv: [[x2, y1]], vh: [[x1, y2]], elbow: [[bend, y1], [bend, y2]] }[route];
    if (!middle || (route === 'elbow' && !turn) || e.getAttribute('head') !== 'end') throw new Error('connector not supported: ' + e.outerHTML);
    const points = [[x1, y1], ...middle, [x2, y2]];
    const cs = getComputedStyle(e);
    const w = parseFloat(e.style.borderWidth);
    const [px, py] = points[points.length - 2];
    const a = Math.atan2(y2 - py, x2 - px);
    const at = (d, s) => `${x2 - d * Math.cos(a) + s * Math.sin(a)},${y2 - d * Math.sin(a) - s * Math.cos(a)}`;
    const shaft = [...points.slice(0, -1), [x2 - 3 * w * Math.cos(a), y2 - 3 * w * Math.sin(a)]];
    const dashed = e.style.borderStyle === 'dashed';
    e.style.cssText = 'position:absolute;left:0;top:0;width:1920px;height:1080px;color:' + cs.color;
    e.innerHTML = `<svg width="1920" height="1080" style="position:absolute;left:0;top:0"><polyline fill="none" stroke="currentColor" stroke-width="${w}" ${dashed ? `stroke-dasharray="${3 * w} ${2 * w}"` : ''} points="${shaft.map((p) => p.join()).join(' ')}"/><polygon fill="currentColor" points="${at(0, 0)} ${at(4 * w, 2 * w)} ${at(4 * w, -2 * w)}"/></svg>`;
    e.dataset.line = JSON.stringify({ points, width: w, dashed, color: cs.color });
  }
}

// Runs in the page: the objects of one slide, in painting order, in slide pixels.
function measure(section) {
  const o = section.getBoundingClientRect();
  const out = [];
  const rel = (r) => ({ x: r.left - o.left, y: r.top - o.top, w: r.width, h: r.height });
  const clear = (c) => c === 'transparent' || /, 0\)$/.test(c);
  const px = parseFloat;
  const atomic = (e) => ['inline-block', 'inline-flex'].includes(getComputedStyle(e).display);
  const inline = (e) => getComputedStyle(e).display.startsWith('inline') || e.tagName === 'BR';

  const style = (e, stop) => {
    const s = getComputedStyle(e);
    const run = { color: s.color, size: px(s.fontSize), bold: +s.fontWeight >= 600, italic: s.fontStyle === 'italic', font: s.fontFamily.split(',')[0].replace(/["']/g, ''), spacing: px(s.letterSpacing) || 0, upper: s.textTransform === 'uppercase' };
    for (let p = e; p && p !== stop; p = p.parentElement) {
      const b = getComputedStyle(p).backgroundColor;
      if (!clear(b) && !run.mark) run.mark = b;
      if (p.tagName === 'A') run.href = p.href;
    }
    return run;
  };
  // Text that may break inside a word (tokens, code) keeps the browser's line breaks: PowerPoint would break it elsewhere.
  const visualLines = (n) => {
    const rows = [];
    const g = document.createRange();
    for (let k = 0; k < n.length; k++) {
      let top = rows.length ? rows[rows.length - 1].top : null;
      if (n.data[k].trim()) {
        g.setStart(n, k);
        g.setEnd(n, k + 1);
        top = g.getBoundingClientRect().top;
      }
      const last = rows[rows.length - 1];
      if (!last || (last.top !== null && top > last.top + 10)) rows.push({ text: '', top });
      const row = rows[rows.length - 1];
      if (row.top === null) row.top = top;
      row.text += n.data[k].trim() ? n.data[k] : ' ';
    }
    return rows;
  };
  // Text of a block as segments: a new one starts at each separately placed piece (flex child, colour swatch).
  const segments = (block, inCell) => {
    const flex = getComputedStyle(block).display.includes('flex');
    const list = [];
    let cur = null;
    const open = () => { if (!cur) { cur = { runs: [], nodes: [] }; list.push(cur); } return cur; };
    const visit = (n) => {
      if (n.nodeType === 3) {
        const pre = getComputedStyle(n.parentElement).whiteSpace.startsWith('pre');
        const text = pre ? n.data : n.data.replace(/\s+/g, ' ');
        if (!text || (!pre && !text.trim() && !(cur && cur.runs.length))) return;
        const look = style(n.parentElement, block);
        const rows = getComputedStyle(n.parentElement).wordBreak === 'break-all' && !pre ? visualLines(n) : [{ text }];
        for (const row of rows) {
          const seg = open();
          if (row.top && seg.top && row.top > seg.top + 10) seg.runs.push({ text: '\n', ...look });
          seg.runs.push({ text: row.text, ...look });
          seg.top = row.top || seg.top;
        }
        cur.nodes.push(n);
      } else if (n.nodeType === 1) {
        if (n.tagName === 'BR') { open().runs.push({ text: '\n', ...style(n.parentElement, block) }); return; }
        if (!n.textContent && n.getBoundingClientRect().width > 1 && !clear(getComputedStyle(n).backgroundColor)) {
          if (inCell) open().runs.push({ text: '■ ', ...style(block, block), color: getComputedStyle(n).backgroundColor });
          else { cur = null; paint(n); }
          return;
        }
        if (inCell && !inline(n) && cur && cur.runs.length) cur.runs.push({ text: '\n', ...style(n, block) });
        for (const c of n.childNodes) visit(c);
      }
    };
    for (const c of block.childNodes) { if (flex) cur = null; visit(c); }
    for (const s of list) {
      if (s.runs.length && !s.runs[0].text.includes('\n')) s.runs[0].text = s.runs[0].text.replace(/^ +/, '');
      const z = s.runs[s.runs.length - 1];
      if (z) z.text = z.text.replace(/\s+$/, '');
      s.runs = s.runs.filter((r) => r.text);
    }
    return list.filter((s) => s.runs.length);
  };
  const linesOf = (nodes) => {
    const rows = [];
    let box = null;
    for (const n of nodes) {
      const range = document.createRange();
      range.selectNodeContents(n);
      for (const r of range.getClientRects()) {
        if (!r.width) continue;
        const mid = (r.top + r.bottom) / 2;
        if (!rows.some((y) => Math.abs(y - mid) < 10)) rows.push(mid);
        box = box ? { left: Math.min(box.left, r.left), top: Math.min(box.top, r.top), right: Math.max(box.right, r.right), bottom: Math.max(box.bottom, r.bottom) } : { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
      }
    }
    return { count: rows.length, box: box && { ...box, width: box.right - box.left, height: box.bottom - box.top } };
  };

  const paint = (e) => {
    const s = getComputedStyle(e);
    const b = ['Top', 'Right', 'Bottom', 'Left'].map((k) => ({ side: k, w: s[`border${k}Style`] === 'none' ? 0 : px(s[`border${k}Width`]), color: s[`border${k}Color`] }));
    const thin = Math.min(...b.map((x) => x.w));
    const accent = b.find((x) => x.w > thin + 0.5);
    if (clear(s.backgroundColor) && !b.some((x) => x.w)) return;
    out.push({ type: 'box', ...rel(e.getBoundingClientRect()), fill: clear(s.backgroundColor) ? null : s.backgroundColor, radius: px(s.borderTopRightRadius) || 0, square: s.borderTopLeftRadius === '0px', line: thin ? { w: thin, color: b.find((x) => x.w === thin).color } : null, accent: accent || null });
  };
  const arrow = (e) => {
    const s = getComputedStyle(e, '::after');
    if (s.content === 'none' || !px(s.borderTopWidth)) return;
    const r = rel(e.getBoundingClientRect());
    const left = px(s.borderRightWidth) > 0;
    const w = px(left ? s.borderRightWidth : s.borderLeftWidth);
    const h = px(s.borderTopWidth) + px(s.borderBottomWidth);
    out.push({ type: 'head', left, x: left ? r.x + px(s.left) : r.x + r.w - px(s.right) - w, y: r.y + px(s.top), w, h, color: left ? s.borderRightColor : s.borderLeftColor });
  };
  const text = (e) => {
    const s = getComputedStyle(e);
    const segs = segments(e);
    const whole = segs.length === 1 && !s.display.includes('flex') && !e.querySelector('.sw');
    for (const seg of segs) {
      const m = linesOf(seg.nodes);
      if (!m.box) continue;
      let r = rel(m.box);
      if (whole) {
        const c = rel(e.getBoundingClientRect());
        const p = (k) => px(s['padding' + k]) + (s[`border${k}Style`] === 'none' ? 0 : px(s[`border${k}Width`]));
        r = { x: c.x + p('Left'), y: c.y + p('Top'), w: c.w - p('Left') - p('Right'), h: c.h - p('Top') - p('Bottom') };
      }
      const lines = Math.max(m.count, 1);
      const size = px(s.fontSize);
      const lh = s.lineHeight === 'normal' ? (whole ? r.h / lines : r.h) : px(s.lineHeight);
      out.push({ type: 'text', ...r, runs: seg.runs, lines, fixed: s.wordBreak === 'break-all' || s.whiteSpace.startsWith('pre'), lineHeight: lh, size, align: whole ? s.textAlign : 'left', title: /^H[12]$/.test(e.tagName), bullet: s.display === 'list-item' && s.listStyleType !== 'none' });
    }
  };
  const table = (t) => {
    out.push({ type: 'table', ...rel(t.getBoundingClientRect()), rows: [...t.rows].map((row) => ({
      h: row.getBoundingClientRect().height,
      cells: [...row.cells].map((c) => {
        const s = getComputedStyle(c);
        const bg = [c, row, t].map((x) => getComputedStyle(x).backgroundColor).find((x) => !clear(x));
        const m = linesOf([...(function* walk(n) { for (const k of n.childNodes) { if (k.nodeType === 3 && k.data.trim()) yield k; else yield* walk(k); } })(c)]);
        const lh = s.lineHeight === 'normal' ? null : px(s.lineHeight);
        const inner = c.getBoundingClientRect().height - px(s.paddingTop) - px(s.paddingBottom);
        return { w: c.getBoundingClientRect().width, span: c.colSpan, runs: segments(c, true).flatMap((x) => x.runs), align: s.textAlign, valign: s.verticalAlign, fill: bg || null, size: px(s.fontSize), lines: m.count, lineHeight: lh || Math.min(inner / Math.max(m.count, 1), px(s.fontSize) * 1.32), pad: ['Left', 'Top', 'Right', 'Bottom'].map((k) => px(s['padding' + k])), top: s.borderTopStyle !== 'none' && px(s.borderTopWidth) ? { w: px(s.borderTopWidth), color: s.borderTopColor } : null, accent: s.borderLeftStyle !== 'none' && px(s.borderLeftWidth) ? { w: px(s.borderLeftWidth), color: s.borderLeftColor } : null };
      }),
    })) });
  };
  const svg = (e) => {
    const m = e.getScreenCTM();
    const at = (x, y) => [m.a * x + m.c * y + m.e - o.left, m.b * x + m.d * y + m.f - o.top];
    for (const k of e.children) {
      const s = getComputedStyle(k);
      if (k.tagName === 'line') out.push({ type: 'line', points: [at(+k.getAttribute('x1'), +k.getAttribute('y1')), at(+k.getAttribute('x2'), +k.getAttribute('y2'))], width: px(s.strokeWidth) * m.a, color: s.stroke });
      else if (k.tagName === 'polyline') out.push({ type: 'line', points: k.getAttribute('points').trim().split(/\s+/).map((p) => at(...p.split(',').map(Number))), width: px(s.strokeWidth) * m.a, color: s.stroke, name: e.getAttribute('aria-label') });
      else throw new Error('SVG element not supported: ' + k.tagName);
    }
  };
  const walk = (e) => {
    if (e.tagName === 'ASIDE') return;
    if (e.dataset.line) { const l = JSON.parse(e.dataset.line); out.push({ type: 'line', head: true, ...l }); return; }
    if (e.tagName === 'X-ICON') { out.push({ type: 'icon', ...rel(e.getBoundingClientRect()), name: e.getAttribute('name') }); return; }
    if (e.tagName === 'svg') { svg(e); return; }
    if (e.tagName === 'TABLE') { paint(e); table(e); return; }
    paint(e);
    arrow(e);
    const words = [...e.childNodes].some((n) => n.nodeType === 3 && n.data.trim());
    const kids = [...e.children];
    if (words || (kids.length && kids.every((k) => inline(k) && !atomic(k)) && e.textContent.trim())) text(e);
    else for (const k of kids) walk(k);
  };
  for (const k of section.children) walk(k);
  return { background: getComputedStyle(section).backgroundColor, items: out };
}

(async () => {
  const [, , project, pdf, work] = process.argv;
  const deck = JSON.parse(fs.readFileSync(path.join(project, 'deck.json'), 'utf8'));
  const slides = deck.order.map((id) => fs.readFileSync(path.join(project, 'slides', id + '.html'), 'utf8'));
  // The defaults of the slide format (claude.ai Slides), where the deck sets nothing itself.
  const base = `@page{size:1920px 1080px;margin:0}*{-webkit-print-color-adjust:exact}body{margin:0;font-size:32px}
section{position:relative;width:1920px;height:1080px;box-sizing:border-box;overflow:hidden;break-after:page}section:last-of-type{break-after:auto}
h1,h2,h3,p{margin:0}p,li,td,th{line-height:1.4}h1,h2,h3{font-weight:600;line-height:1.2}aside{display:none}table{border-collapse:collapse}td,th{padding:.35em .6em;vertical-align:top}a{color:#1F5F94}`;
  const page = `<!doctype html><html lang="en"><meta charset="utf-8"><title>${deck.title}</title>`
    + Object.values(deck.faces).map((f) => `<link rel="stylesheet" href="${f.href}">`).join('')
    + `<style>${base}\n${fs.readFileSync(path.join(project, 'deck.css'), 'utf8')}</style>${slides.join('')}`;
  const browser = await chromium.launch();
  const tab = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  await tab.setContent(page, { waitUntil: 'networkidle' });
  await tab.evaluate(() => document.fonts.ready);
  await tab.evaluate(drawCustomElements, ICONS);
  await tab.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true });

  fs.mkdirSync(work, { recursive: true });
  const info = [];
  for (const id of deck.order) {
    const s = await tab.$('#' + id);
    const data = await s.evaluate(measure);
    Object.assign(data, await s.evaluate((e) => {
      const o = e.getBoundingClientRect();
      const flow = [...e.children].filter((c) => c.tagName !== 'ASIDE' && getComputedStyle(c).position !== 'absolute');
      const all = [...e.querySelectorAll(':scope > :not(aside), :scope > :not(aside) *')].map((c) => c.getBoundingClientRect());
      return { id: e.id, title: (e.querySelector('h1,h2') || {}).textContent || e.id, notes: (e.querySelector('aside') || {}).textContent || '', bottom: Math.round(Math.max(0, ...flow.map((c) => c.getBoundingClientRect().bottom - o.top))), right: Math.round(Math.max(...all.map((r) => r.right - o.left))) };
    }));
    await s.screenshot({ path: path.join(work, id + '.png') });
    const icons = await s.$$('x-icon svg');
    const mine = data.items.filter((i) => i.type === 'icon');
    for (let n = 0; n < icons.length; n++) {
      mine[n].file = `icon-${id}-${n}.png`;
      const big = await browser.newPage({ viewport: { width: 192, height: 192 } });
      const color = await icons[n].evaluate((e) => getComputedStyle(e).color);
      await big.setContent(`<body style="margin:0;color:${color}">${(await icons[n].evaluate((e) => e.outerHTML)).replace('<svg ', '<svg style="display:block;width:192px;height:192px" ')}`);
      await big.screenshot({ path: path.join(work, mine[n].file), omitBackground: true });
      await big.close();
    }
    info.push(data);
  }
  fs.writeFileSync(path.join(work, 'slides.json'), JSON.stringify({ title: deck.title, slides: info }));
  await browser.close();
  const names = (f) => info.filter(f).map((s) => `${s.id} (${s.bottom}, ${s.right})`).join(', ') || 'none';
  console.log(`${info.length} slides; below the footer line: ${names((s) => s.bottom > 976)}; past the right margin: ${names((s) => s.right > 1793 && s.id !== 'architecture')}`);
})().catch((e) => { console.error(e); process.exit(1); });
