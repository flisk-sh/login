import { ICON_SVG } from './icon.js';

// The look of every page here: the colours, the grid and the pixel letters are those of gel.flisk.si.
// The pixel letters are GEL's file, at one commit, so nothing is copied here. A browser loads them only on a page that uses them.
const CSS = `@font-face{font-family:Handjet;src:url(https://raw.githubusercontent.com/flisk-sh/gel/ad4ab189d0234542ebc16a4559298b046ad6f2b5/site/public/assets/handjet.woff2) format("woff2");font-weight:100 900;font-display:swap}
:root{color-scheme:light dark;--paper:light-dark(#fcfbf8,#10110f);--alt:light-dark(#f4f3ee,#161815);--card:light-dark(#fff,#1c1f1b);--ink:light-dark(#12130f,#f2f2ea);--dim:light-dark(#5b5e54,#a9aca0);--line:light-dark(#e3e1d8,#2b2e29);--edge:light-dark(#8d8f84,#6d7167);--dot:light-dark(#d9d6cb,#2c302a);--acc:light-dark(#166534,#6ee7a0);--warn:light-dark(#854d0e,#facc6b);--mono:"JetBrains Mono",ui-monospace,Menlo,monospace;--pad:clamp(20px,5.6vw,72px)}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%;scroll-padding-top:80px}
body{margin:0;background:var(--paper);color:var(--ink);font:400 16px/1.5 'Flisk Sans',system-ui,sans-serif;letter-spacing:normal;-webkit-font-smoothing:antialiased}
a{color:inherit;text-underline-offset:3px}:focus-visible{outline:2px solid var(--acc);outline-offset:3px}main:focus{outline:0}
.skip{position:absolute;left:-9999px;top:8px;z-index:99;padding:8px 14px;background:var(--ink);color:var(--paper);font-weight:600}.skip:focus{left:8px}
.hd{border-bottom:1px solid var(--line)}
.top{display:flex;align-items:center;justify-content:space-between;gap:4px 20px;flex-wrap:wrap;min-height:64px;max-width:1280px;margin:0 auto;padding:0 var(--pad);font-size:14px}
.brand{padding:12px 0;font-size:17px;font-weight:600;letter-spacing:-.02em;text-decoration:none}.top nav{display:flex;gap:22px}.top nav a{padding:12px 0;text-decoration:none;white-space:nowrap}.top nav a:hover{box-shadow:inset 0 -2px 0 var(--acc)}
h1{margin:0 0 20px;font-size:clamp(34px,4.2vw,46px);line-height:1.05;font-weight:400;letter-spacing:-.045em;text-wrap:balance}
.px{display:block;font-family:Handjet,sans-serif;font-weight:520;font-size:1.13em;line-height:.9;letter-spacing:-.02em;color:var(--acc);font-variation-settings:"ELSH" 2,"ELGR" 1}
h2{margin:0 0 12px;font-size:22px;line-height:1.2;font-weight:500;letter-spacing:-.025em}h3{margin:0;font-size:18px;line-height:1.3;font-weight:500;letter-spacing:-.02em}
p{margin:0 0 16px}small,.dim{color:var(--dim)}small{font-size:14px}b{font-weight:600}
code{font-family:var(--mono);font-size:.875em;font-variant-ligatures:none;overflow-wrap:anywhere}
form{margin:0}
button,.btn,.add{display:inline-flex;align-items:center;min-height:44px;padding:8px 18px;border:1px solid var(--edge);border-radius:11px;background:var(--card);color:var(--ink);font:inherit;font-weight:500;text-decoration:none;cursor:pointer}
button:hover,.btn:hover{border-color:var(--ink)}.main{background:var(--ink);border-color:var(--ink);color:var(--paper)}
main{background:radial-gradient(circle,var(--dot) 1.05px,transparent 1.35px) 6px 6px/21.6px 21.6px}
.col{max-width:46rem;margin:0 auto;padding:48px 24px 72px;background:var(--paper);border-inline:1px solid var(--line);min-height:60vh}
.wrap{display:grid;gap:40px 56px;max-width:1232px;margin:0 auto;padding:48px calc(var(--pad) - 24px) 72px;border-inline:1px solid var(--line)}.wrap>*{min-width:0}
.lede{margin:20px 0 24px;max-width:36ch;font-size:18px;color:var(--dim)}.big h1{margin:0;font-size:clamp(42px,4.2vw,52px);line-height:1;letter-spacing:-.05em}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 20px}.acts .btn,.acts button{min-height:52px;padding:10px 22px}
.card{margin:0 0 20px;padding:22px 24px;background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 18px 30px -26px #0009}.card>:last-child{margin-bottom:0}
.card ul{display:grid;grid-template-columns:repeat(auto-fill,minmax(8rem,1fr));column-gap:28px;margin:0 0 20px;padding:0;list-style:none}.card li{border-top:1px solid var(--line)}.card li a{display:block;padding:11px 0;text-decoration:none}.card li a:hover{text-decoration:underline}
.wide{max-width:64rem}.scroll{margin:0 0 20px;padding:6px 24px;overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:14px}table{border-collapse:collapse;width:100%}th,td{padding:12px 20px 12px 0;text-align:left;border-top:1px solid var(--line)}thead th{border:0;font-size:14px;font-weight:500;color:var(--dim);white-space:nowrap}tbody th{font-weight:500}td{color:var(--dim)}
.pick{max-width:30rem}.pick h1{margin-bottom:8px}.pick ul{margin:24px 0;padding:0 12px;list-style:none;background:var(--card);border:1px solid var(--line);border-radius:14px}.pick li{display:flex;align-items:center;gap:8px;padding:8px 0}.pick li+li{border-top:1px solid var(--line)}.pick li[hidden]{display:none}.pick form.use{flex:1;min-width:0}.pick .use button{display:flex;gap:12px;width:100%;padding:8px;border:0;background:none;text-align:left}.pick .use button:hover{background:var(--alt)}.use img{flex:none;border-radius:50%;background:var(--line)}.use span{min-width:0;overflow-wrap:anywhere}.use small{display:block;font-weight:400}.pick .out,.pick .all{padding:8px;border:0;background:none;font-size:14px;font-weight:400;text-decoration:underline;text-underline-offset:3px}.pick .add{justify-content:center;width:100%;min-height:52px}.pick input[type=search]{width:100%;min-height:52px;margin-top:16px;padding:10px 16px;border:1px solid var(--edge);border-radius:11px;background:var(--card);color:var(--ink);font:inherit}
@media(min-width:900px){.wrap{grid-template-columns:minmax(0,21rem) minmax(0,1fr)}}
@media(max-width:639px){.wrap,.col{border-inline:0;padding-inline:20px}.card{padding-inline:18px}.top nav{gap:18px}}`;

// The tab icon travels inline so the Worker needs no static assets; /favicon.ico answers with the same drawing for the
// browsers and crawlers that ask for it by name.
const ICON = `data:image/svg+xml,${ICON_SVG.replace(/</g, '%3C').replace(/>/g, '%3E').replace(/#/g, '%23').replace(/"/g, '%22')}`;
/** The start of every page. The page that only posts the token on uses it alone, without the bar and footer. */
export const HEAD = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="Flisk Login signs you in to every Flisk site with GitHub, and sends you back. Your account page is account.flisk.si."><link rel="icon" href="${ICON}"><link rel="stylesheet" href="https://flisk.si/assets/fonts/flisk-sans.css?v=1"><style>${CSS}</style>`;
const SHARED = '<meta name="theme-color" content="#fcfbf8" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#10110f" media="(prefers-color-scheme: dark)"><script src="https://flisk.si/assets/bar.js" defer></script><script src="https://flisk.si/assets/footer.js" defer></script>';
/** A whole page: the head to start from, its title, its body, and the class of <main> ("col" is one column of text). */
export const page = (head, title, body, main = 'col') => `${head}<title>${title}</title>${SHARED}</head><body><a class="skip" href="#main">Skip to content</a><header class="hd"><div class="top"><a class="brand" href="/">Flisk Login</a><nav aria-label="Flisk Login"><a href="/sites">All sites</a><a href="https://account.flisk.si/">Your account</a><a href="https://github.com/flisk-sh/login">GitHub</a></nav></div></header><main id="main" tabindex="-1" class="${main}">${body}</main></body></html>`;
