#!/usr/bin/env node
// Export a deck project to PDF (text and links stay live) and to pictures plus link areas and notes for export-deck.py (PPTX).
//   PLAYWRIGHT=<path to the playwright package> node scripts/export-deck.js <project dir> <out.pdf> <picture dir>
// Reports slides whose content runs below the footer line.
const fs = require('fs');
const path = require('path');
const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');

(async () => {
  const [, , project, pdf, pictures] = process.argv;
  const deck = JSON.parse(fs.readFileSync(path.join(project, 'deck.json'), 'utf8'));
  const slides = deck.order.map((id) => fs.readFileSync(path.join(project, 'slides', id + '.html'), 'utf8'));
  const base = `@page{size:1920px 1080px;margin:0}*{-webkit-print-color-adjust:exact}body{margin:0;font-size:32px}
section{position:relative;width:1920px;height:1080px;box-sizing:border-box;overflow:hidden;break-after:page}
h1,h2,h3,p{margin:0}h1,h2,h3{font-weight:600}aside{display:none}table{border-collapse:collapse}a{color:#1F5F94}`;
  const page = `<!doctype html><html lang="en"><meta charset="utf-8"><title>${deck.title}</title>`
    + Object.values(deck.faces).map((f) => `<link rel="stylesheet" href="${f.href}">`).join('')
    + `<style>${base}\n${fs.readFileSync(path.join(project, 'deck.css'), 'utf8')}</style>${slides.join('')}`;
  const browser = await chromium.launch();
  const tab = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  await tab.setContent(page, { waitUntil: 'networkidle' });
  await tab.evaluate(() => document.fonts.ready);
  await tab.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true });
  const info = await tab.$$eval('section', (all) => all.map((s) => {
    const o = s.getBoundingClientRect();
    const flow = [...s.children].filter((c) => c.tagName !== 'ASIDE' && getComputedStyle(c).position !== 'absolute');
    return {
      id: s.id,
      title: (s.querySelector('h1,h2') || {}).textContent || s.id,
      notes: (s.querySelector('aside') || {}).textContent || '',
      bottom: Math.round(Math.max(0, ...flow.map((c) => c.getBoundingClientRect().bottom - o.top))),
      links: [...s.querySelectorAll('a')].map((a) => { const r = a.getBoundingClientRect(); return { href: a.href, text: a.textContent, x: r.x - o.x, y: r.y - o.y, w: r.width, h: r.height }; }),
    };
  }));
  fs.mkdirSync(pictures, { recursive: true });
  for (const s of info) await (await tab.$('#' + s.id)).screenshot({ path: path.join(pictures, s.id + '.png') });
  fs.writeFileSync(path.join(pictures, 'slides.json'), JSON.stringify({ title: deck.title, slides: info }));
  await browser.close();
  console.log(`${info.length} slides; below the footer line: ${info.filter((s) => s.bottom > 984).map((s) => s.id).join(', ') || 'none'}`);
})().catch((e) => { console.error(e); process.exit(1); });
