/**
 * Web Proxy for Node.js / Render (Cloudflare Workers 版からの移植)
 *
 * デプロイ (Render):
 *   New → Web Service → GitHub のリポジトリを選択
 *   Build Command: npm install / Start Command: npm start
 *   Environment に AUTH (値: user:pass) を追加して Deploy
 *
 * 環境変数:
 *   AUTH           必須。"user:pass" の Basic 認証。未設定だとプロキシは動かず設定案内を表示します
 *                  (誰でも使えるオープンプロキシ化と、Cloudflare 利用規約違反を防ぐため)
 *   ALLOW          任意。閲覧を許可するドメインのカンマ区切り。 ".github.com" でサブドメイン含む
 *   SEARCH         任意。検索ワードを入力したときの検索エンジン: yahoo(Yahoo! JAPAN・既定) / duckduckgo / bing / google / https://…?q= 形式のURL
 *                  (google は Cloudflare の IP だと CAPTCHA を出されて使えないことが多いため、既定にしていません)
 *   TITLE          任意。全ページ共通のタブのタイトル (既定 "Web Proxy")
 *   ICON           任意。全ページ共通のアイコン。https:// の画像URL か data: URI (既定は内蔵ロゴ)
 *   ALLOW_PRIVATE  任意。"1" でプライベート宛を許可 (ローカルテスト専用)
 *   OPEN           任意。"1" で AUTH なしを許可 (非推奨)
 *
 * できること:
 *   - プロキシの外へ出る移動は、警告して確認 (プロキシ経由 / 外に出る / キャンセル)
 *   - タイトルとアイコンは、サイト側の書き換えにも負けず常に固定
 *   - 上端のナビバー (戻る・進む・再読み込み・ホーム・URL欄・隠す)
 *   - Cookie の中継 (プロキシ自身のオリジンに HttpOnly で保存)
 *   - HTML / CSS 内のリンク・画像・srcset・フォーム送信先・CSS url() をプロキシ経由に書き換え
 *   - リダイレクト追従(Location 書き換え)、POST、GET フォーム、Range (動画のシーク)
 *   - 画像・動画・ファイルなどは書き換えずストリーム転送
 *   - fetch / XMLHttpRequest を書き換える小さな補助スクリプトを HTML に挿入
 *
 * できないこと:
 *   - JavaScript による location への代入 (絶対URLへの直接遷移はプロキシの外に出ます)
 *   - WebSocket、Service Worker、複雑な SPA の完全対応
 */

import http from "node:http";
import dns from "node:dns/promises";
import { Readable } from "node:stream";

const MAX_BODY = 12 * 1024 * 1024;   // HTML/CSS を書き換える上限 (超えたら書き換えずにそのまま流す)
const HEADER_TIMEOUT = 30000;        // 上流が応答を始めるまでの待ち時間。始まった後の転送は時間制限なし
const MAX_REQ = 5 * 1024 * 1024;
const ENGINES = {
  google: "https://www.google.com/search?hl=ja&q=",
  yahoo: "https://search.yahoo.co.jp/search?p=",
  duckduckgo: "https://html.duckduckgo.com/html/?q=",
  bing: "https://www.bing.com/search?q=",
};
const searchPrefix = (env) => {
  const v = (env.SEARCH || "").trim();
  if (/^https:\/\//i.test(v)) return v;
  return ENGINES[v.toLowerCase()] || ENGINES.yahoo;
};
const SKIP = ["#", "javascript:", "data:", "mailto:", "tel:", "about:", "blob:"];
const NULL_BODY = new Set([101, 204, 205, 304]);

// ------------------------------------------------------------ タイトル/ロゴの統一
// どのサイトを開いても、タブのタイトルとアイコンはこの値に固定されます。
// 環境変数 TITLE / ICON で変更できます (ICON は https:// の画像URL か data: URI)。
const DEFAULT_TITLE = "Web Proxy";
const DEFAULT_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#2f5bea"/>' +
  '<circle cx="32" cy="32" r="16" fill="none" stroke="#fff" stroke-width="4"/>' +
  '<path d="M16 32h32M32 16c8 8 8 24 0 32M32 16c-8 8-8 24 0 32" fill="none" stroke="#fff" stroke-width="3"/></svg>';
const DEFAULT_ICON = "data:image/svg+xml," + encodeURIComponent(DEFAULT_SVG);
const BRAND = { title: DEFAULT_TITLE, icon: DEFAULT_ICON };
const setBrand = (env) => {
  BRAND.title = (env.TITLE || "").trim() || DEFAULT_TITLE;
  const i = (env.ICON || "").trim();
  BRAND.icon = /^(https:\/\/|data:image\/)/i.test(i) ? i : DEFAULT_ICON;
};
const escAttr = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ページ側のタイトル・アイコン・共有用メタ情報
const TITLE_TAG = /<title[\s>][\s\S]*?<\/title\s*>/gi;
const ICON_LINK = /<link\b[^>]*\brel\s*=\s*["']?[^"'>]*\b(?:icon|apple-touch-icon(?:-precomposed)?|mask-icon|manifest)\b[^>]*>/gi;
const BRAND_META = /<meta\b[^>]*\b(?:property|name)\s*=\s*["']?(?:og:|twitter:|application-name|apple-mobile-web-app-title)[^>]*>/gi;
const DROP_RESP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
  "transfer-encoding", "upgrade", "set-cookie", "set-cookie2", "content-length", "content-encoding",
  "content-security-policy", "content-security-policy-report-only", "x-frame-options",
  "strict-transport-security", "location", "content-type", "report-to", "nel",
  "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
]);

// ------------------------------------------------------------ URL 符号化
const ASCII = /^[\x00-\x7f]*$/;
const enc = (u) => {
  let b;
  if (ASCII.test(u)) b = btoa(u);
  else {
    const bytes = new TextEncoder().encode(u);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
    b = btoa(bin);
  }
  return b.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const dec = (t) => {
  t = t.replace(/-/g, "+").replace(/_/g, "/");
  t += "=".repeat((4 - (t.length % 4)) % 4);
  return new TextDecoder().decode(Uint8Array.from(atob(t), (c) => c.charCodeAt(0)));
};

const unesc = (s) =>
  s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e) => {
    e = e.toLowerCase();
    if (e === "amp") return "&";
    if (e === "lt") return "<";
    if (e === "gt") return ">";
    if (e === "quot") return '"';
    if (e === "apos") return "'";
    const n = e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return Number.isFinite(n) ? String.fromCodePoint(n) : m;
  });

let baseKey = null, baseObj = null;
let memoBase = null, memo = new Map();
function prox(value, base) {
  if (value.indexOf("&") !== -1) value = unesc(value);
  value = value.trim();
  if (!value) return null;
  const c = value.charCodeAt(0);
  // 先頭が # / j(avascript) / d(ata) / m(ailto) / t(el) / a(bout) / b(lob) のときだけ、SKIP を調べる
  if (c === 35 || ((c | 32) >= 97 && SKIP.some((p) => value.slice(0, p.length).toLowerCase() === p))) return null;
  if (memoBase !== base) { memoBase = base; memo = new Map(); }
  const hit = memo.get(value);
  if (hit !== undefined) return hit;
  let out = null;
  try {
    if (baseKey !== base) { baseObj = new URL(base); baseKey = base; }
    const u = new URL(value, baseObj);
    if (u.protocol === "http:" || u.protocol === "https:") {
      const frag = u.hash;
      u.hash = "";
      out = "/p/" + enc(u.href) + frag;
    }
  } catch { out = null; }
  if (memo.size < 50000) memo.set(value, out);
  return out;
}

// ------------------------------------------------------------ 書き換え
const ATTR = /(\b(?:href|src|action|poster)\s*=\s*)(?:"([^"]*)"|'([^']*)')/gi;
const SRCSET = /(\bsrcset\s*=\s*)(?:"([^"]*)"|'([^']*)')/gi;
const STRIP = /\s(?:integrity|crossorigin|nonce)\s*=\s*(?:"[^"]*"|'[^']*')/gi;
const CSP_META = /<meta[^>]+http-equiv\s*=\s*["']?content-security-policy[^>]*>/gi;
const REFRESH = /(content\s*=\s*["']\s*\d+\s*;\s*url=)([^"']+)/gi;
const BASE_TAG_ALL = /<base\s[^>]*?>/gi;
const BASE_TAG = /<base\s[^>]*?>/i;
const BASE_HREF = /href\s*=\s*["']([^"']+)/i;
const STYLE_BLOCK = /(<style[^>]*>)(.*?)(<\/style>)/gis;
const CSS_URL = /url\(\s*(["']?)(.*?)\1\s*\)/gis;
const CSS_IMPORT = /@import\s+(["'])(.*?)\1/gi;

function rewriteCss(text, base) {
  return text
    .replace(CSS_URL, (m, q, v) => { const p = prox(v, base); return p ? `url(${q}${p}${q})` : m; })
    .replace(CSS_IMPORT, (m, q, v) => { const p = prox(v, base); return p ? `@import ${q}${p}${q}` : m; });
}

// ブラウザ側で動く補助 (fetch/XHR の書き換え、タイトル固定、上端のナビバー)
function shimFn(B, T, I) {
  var host = null, lastDE = document.documentElement, onDocReplaced = null;
  function b64(s) { return btoa(unescape(encodeURIComponent(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
  function unb64(t) { t = t.replace(/-/g, "+").replace(/_/g, "/"); while (t.length % 4) t += "="; return decodeURIComponent(escape(atob(t))); }
  function e(u) {
    try {
      if (typeof u !== "string") return u;
      if (u.indexOf("/p/") === 0) {
        try { if (/^https?:\/\//.test(unb64(u.slice(3).split(/[?#]/)[0]))) return u; } catch (x) {}
      }
      var a = new URL(u, B);
      if (a.origin === location.origin && a.pathname.indexOf("/p/") === 0) return u;
      if (a.protocol !== "http:" && a.protocol !== "https:") return u;
      var h = a.hash; a.hash = "";
      return "/p/" + b64(a.href) + h;
    } catch (x) { return u; }
  }
  function cur() {
    try {
      var m = /^\/p\/([\w\-]+)/.exec(location.pathname);
      if (!m) return B;
      var u = new URL(unb64(m[1]));
      if (location.search) u.search = location.search;
      u.hash = location.hash;
      return u.href;
    } catch (x) { return B; }
  }
  // タイトルとアイコンを常に固定値へ戻す (サイトが head を消す・書き換える・後から差し込む場合も含む)
  function brand() {
    try {
      var de = document.documentElement;
      if (!de) return;
      var hd = document.head || de.insertBefore(document.createElement("head"), de.firstChild);
      var t = hd.querySelector(":scope > title");
      if (!t) { t = document.createElement("title"); hd.insertBefore(t, hd.firstChild); }
      if (t.textContent !== T) t.textContent = T;
      var ls = document.querySelectorAll('link[rel*="icon"],link[rel="manifest"],link[rel="mask-icon"]');
      var mine = null;
      for (var i = 0; i < ls.length; i++) {
        if (!mine && ls[i].hasAttribute("data-wp") && ls[i].getAttribute("href") === I && ls[i].getAttribute("rel") === "icon") mine = ls[i];
        else ls[i].remove();
      }
      if (!mine) {
        var l = document.createElement("link");
        l.setAttribute("rel", "icon"); l.setAttribute("data-wp", ""); l.setAttribute("href", I);
        hd.appendChild(l);
      }
    } catch (x) {}
  }
  try {
    Object.defineProperty(document, "title", { configurable: true, get: function () { return T; }, set: function () {} });
    brand();
    new MutationObserver(function () {
      brand();
      if (document.documentElement !== lastDE) {
        // document.open()/write() でページが丸ごと書き換わると、リスナーが全て消える。バーを作り直す
        lastDE = document.documentElement;
        if (onDocReplaced) onDocReplaced();
      } else if (host && !host.isConnected && document.documentElement) document.documentElement.appendChild(host);
    }).observe(document, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["href", "rel"] });
    setInterval(brand, 1000);
    window.addEventListener("pageshow", brand);
  } catch (x) {}
  var f = window.fetch;
  if (f) window.fetch = function (i, o) {
    if (typeof i === "string") i = e(i);
    else if (i && i.url) i = new Request(e(i.url), i);
    return f.call(this, i, o);
  };
  var x = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) { arguments[1] = e(u); return x.apply(this, arguments); };
  var wo = window.open;
  if (wo) window.open = function (u) { if (typeof u === "string") arguments[0] = e(u); return wo.apply(this, arguments); };

  // 上端のナビバー (iframe の中では出さない)
  try {
    if (window.top !== window.self) return;
    var H = 40, collapsed = false, root, input, allowExit = false, showExitImpl = null;
    try { collapsed = localStorage.getItem("wp_bar") === "0"; } catch (x) {}
    var apply = function () {
      var el = document.documentElement;
      if (collapsed) el.style.removeProperty("margin-top"); else el.style.setProperty("margin-top", H + "px", "important");
      root.querySelector("#w").className = collapsed ? "collapsed" : "";
    };
    var go = function () {
      var v = input.value.trim();
      if (v) location.href = "/go?url=" + encodeURIComponent(v);
    };
    var build = function () {
      host = document.createElement("div");
      host.setAttribute("data-wp", "");
      root = host.attachShadow({ mode: "open" });
      root.innerHTML = `<style>
:host{all:initial}*{box-sizing:border-box}
#bar{position:fixed;top:0;left:0;right:0;height:${H}px;display:flex;gap:6px;align-items:center;padding:5px 8px;background:#f1f3f6;border-bottom:1px solid #cfd5de;color:#1c2330;font:14px system-ui,-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;z-index:2147483647}
button{height:30px;min-width:32px;padding:0 8px;border:0;border-radius:6px;background:transparent;color:inherit;font:inherit;cursor:pointer}
button:hover{background:rgba(127,127,127,.22)}
input{flex:1;min-width:0;height:30px;padding:0 12px;border:1px solid #cfd5de;border-radius:15px;background:#fff;color:#1c2330;font:inherit}
input:focus{outline:2px solid #2f5bea;border-color:transparent}
#tab{display:none;position:fixed;top:0;left:50%;transform:translateX(-50%);width:48px;height:16px;padding:0;border-radius:0 0 8px 8px;background:#2f5bea;color:#fff;font-size:10px;line-height:16px;z-index:2147483647}
.collapsed #bar{display:none}.collapsed #tab{display:block}
#ex{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:16px;background:rgba(0,0,0,.45);z-index:2147483647}
#ex[hidden]{display:none}
#card{width:100%;max-width:460px;padding:18px 20px;border-radius:12px;background:#fff;color:#1c2330;box-shadow:0 10px 40px rgba(0,0,0,.3);font:14px/1.6 system-ui,-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif}
#card b{font-size:16px}#card p{margin:8px 0}
#exu{padding:6px 8px;border-radius:6px;background:rgba(127,127,127,.15);font:12px ui-monospace,monospace;word-break:break-all}
#acts{display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end;margin-top:12px}
#acts button{height:32px;padding:0 14px;border:1px solid #cfd5de}
#exp{background:#2f5bea!important;border-color:#2f5bea!important;color:#fff!important}
@media(prefers-color-scheme:dark){#bar{background:#1b2029;border-color:#2b3340;color:#e6e9ef}input{background:#12151b;color:#e6e9ef;border-color:#2b3340}#card{background:#1b2029;color:#e6e9ef}#acts button{border-color:#2b3340}}
</style><div id="w"><div id="bar"><button id="b" title="戻る" aria-label="戻る">←</button><button id="f" title="進む" aria-label="進む">→</button><button id="r" title="再読み込み" aria-label="再読み込み">⟳</button><button id="h" title="ホーム" aria-label="ホーム">⌂</button><input id="u" type="text" autocomplete="off" spellcheck="false" aria-label="URL または検索ワード" placeholder="URL か検索ワード"><button id="g">開く</button><button id="c" title="バーを隠す" aria-label="バーを隠す">▲</button></div><button id="tab" title="バーを表示" aria-label="バーを表示">▼</button><div id="ex" hidden role="alertdialog" aria-label="プロキシの外へ移動"><div id="card"><b>プロキシの外に出ようとしています</b><p id="exu"></p><p>この先はプロキシを通りません。あなたの接続元が相手のサイトに直接見えます。</p><div id="acts"><button id="exc">キャンセル</button><button id="exo">外に出る</button><button id="exp">プロキシ経由で開く</button></div></div></div></div>`;
      input = root.querySelector("#u");
      input.value = cur();
      input.addEventListener("focus", function () { input.select(); });
      input.addEventListener("keydown", function (ev) {
        ev.stopPropagation();
        if (ev.key === "Enter") go();
        else if (ev.key === "Escape") { input.value = cur(); input.blur(); }
      });
      input.addEventListener("keyup", function (ev) { ev.stopPropagation(); });
      input.addEventListener("keypress", function (ev) { ev.stopPropagation(); });
      root.querySelector("#b").addEventListener("click", function () { history.back(); });
      root.querySelector("#f").addEventListener("click", function () { history.forward(); });
      root.querySelector("#r").addEventListener("click", function () { location.reload(); });
      root.querySelector("#h").addEventListener("click", function () { location.href = "/"; });
      root.querySelector("#g").addEventListener("click", go);
      var toggle = function () {
        collapsed = !collapsed;
        try { localStorage.setItem("wp_bar", collapsed ? "0" : "1"); } catch (x) {}
        apply();
      };
      root.querySelector("#c").addEventListener("click", toggle);
      root.querySelector("#tab").addEventListener("click", toggle);
      var ex = root.querySelector("#ex"), pending = "";
      var closeEx = function () { ex.hidden = true; pending = ""; };
      root.querySelector("#exc").addEventListener("click", closeEx);
      root.querySelector("#exp").addEventListener("click", function () { var d = pending; closeEx(); location.href = "/go?url=" + encodeURIComponent(d); });
      root.querySelector("#exo").addEventListener("click", function () { var d = pending; closeEx(); allowExit = true; location.href = d; });
      ex.addEventListener("keydown", function (ev) { ev.stopPropagation(); if (ev.key === "Escape") closeEx(); });
      showExitImpl = function (d) { pending = d; root.querySelector("#exu").textContent = d; ex.hidden = false; root.querySelector("#exc").focus(); };
    };
    var mount = function () {
      if (!host) build();
      if (!host.isConnected) document.documentElement.appendChild(host);
      apply();
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
    else mount();

    // プロキシの外へ出る移動は、確認してから行う
    var showExit = function (d) {
      if (!host) build();
      if (!host.isConnected) document.documentElement.appendChild(host);
      showExitImpl(d);
    };
    var hasNav = !!(window.navigation && window.navigation.addEventListener);
    var onClick = function (ev) {
      try {
        var a = ev.target && ev.target.closest && ev.target.closest("a[href]");
        if (!a) return;
        var d = new URL(a.href);
        if ((d.protocol === "http:" || d.protocol === "https:") && d.origin !== location.origin) { ev.preventDefault(); showExit(d.href); }
      } catch (x) {}
    };
    if (hasNav) {
      window.navigation.addEventListener("navigate", function (ev) {
        try {
          if (allowExit || !ev.cancelable || ev.navigationType === "traverse") return;
          var d = new URL(ev.destination.url);
          if (d.origin === location.origin || (d.protocol !== "http:" && d.protocol !== "https:")) return;
          ev.preventDefault();
          showExit(d.href);
        } catch (x) {}
      });
    } else document.addEventListener("click", onClick, true);
    onDocReplaced = function () {
      try { window.addEventListener("pageshow", brand); } catch (x) {}
      try {
        host = null;
        build();
        mount();
        if (!hasNav) document.addEventListener("click", onClick, true);
      } catch (x) {}
    };
  } catch (x) {}
}

function rewriteHtml(text, base) {
  const m = BASE_TAG.exec(text);
  if (m) {
    const h = BASE_HREF.exec(m[0]);
    if (h) { try { base = new URL(unesc(h[1]), base).href; } catch {} }
    text = text.replace(BASE_TAG_ALL, "");
  }
  text = text
    .replace(TITLE_TAG, "")
    .replace(ICON_LINK, "")
    .replace(BRAND_META, "")
    .replace(CSP_META, "")
    .replace(STRIP, "")
    .replace(SRCSET, (m0, pre, v1, v2) => {
      const q = v1 !== undefined ? '"' : "'", v = v1 !== undefined ? v1 : v2;
      const parts = v.split(",").map((it) => it.trim().split(/\s+/)).filter((b) => b[0])
        .map((b) => [prox(b[0], base) || b[0], ...b.slice(1)].join(" "));
      return pre + q + parts.join(", ") + q;
    })
    .replace(ATTR, (m0, pre, v1, v2) => {
      const q = v1 !== undefined ? '"' : "'", p = prox(v1 !== undefined ? v1 : v2, base);
      return p ? pre + q + p + q : m0;
    })
    .replace(REFRESH, (m0, pre, v) => pre + (prox(v, base) || v))
    .replace(STYLE_BLOCK, (m0, a, css, b) => a + rewriteCss(css, base) + b);

  const brand = `<title>${escAttr(BRAND.title)}</title><link rel="icon" data-wp href="${escAttr(BRAND.icon)}">`;
  const shim = `<script>(${shimFn.toString()})(${JSON.stringify(base).replace(/</g, "\\u003c")},${JSON.stringify(BRAND.title).replace(/</g, "\\u003c")},${JSON.stringify(BRAND.icon).replace(/</g, "\\u003c")});</script>`;
  const inject = brand + shim;
  const head = /<head(?:\s[^>]*)?>/i.exec(text);
  return head ? text.slice(0, head.index + head[0].length) + inject + text.slice(head.index + head[0].length) : inject + text;
}

function charsetOf(ctype, buf) {
  let m = /charset\s*=\s*["']?([\w\-]+)/i.exec(ctype || "");
  if (!m) {
    const head = new TextDecoder("latin1").decode(buf.slice(0, 4096));
    m = /<meta[^>]+charset\s*=\s*["']?([\w\-]+)/i.exec(head);
  }
  return m ? m[1] : "utf-8";
}

function decode(buf, label) {
  try { return new TextDecoder(label).decode(buf); }
  catch { return new TextDecoder("utf-8").decode(buf); }
}

// ------------------------------------------------------------ Cookie
// 上流サイトの Cookie は、プロキシ自身のオリジンに "wp.<ドメイン>.<名前>" の名前で保存します
// (HttpOnly なのでページ内の JavaScript からは読めません)。
const CK = "wp.";

function cookieHeaderFor(request, host) {
  const raw = request.headers.get("Cookie");
  if (!raw) return "";
  const out = [];
  for (const part of raw.split(";")) {
    const c = part.trim();
    if (!c.startsWith(CK)) continue;
    const eq = c.indexOf("=");
    if (eq < 0) continue;
    const [h, n] = c.slice(CK.length, eq).split(".");
    if (!h || !n) continue;
    try {
      const domain = dec(h);
      if (host === domain || host.endsWith("." + domain)) out.push(dec(n) + "=" + dec(c.slice(eq + 1)));
    } catch {}
  }
  return out.join("; ");
}

function rewriteSetCookies(resp, target, isHttps) {
  const raw = resp.headers.get("set-cookie");
  const list = typeof resp.headers.getSetCookie === "function" ? resp.headers.getSetCookie() : raw ? [raw] : [];
  const res = [];
  for (const sc of list) {
    const parts = sc.split(";").map((x) => x.trim());
    const eq = parts[0].indexOf("=");
    if (eq <= 0) continue;
    const name = parts[0].slice(0, eq), value = parts[0].slice(eq + 1);
    let domain = target.hostname.toLowerCase(), maxAge = null;
    for (const a of parts.slice(1)) {
      const i = a.indexOf("=");
      const k = (i < 0 ? a : a.slice(0, i)).toLowerCase(), v = i < 0 ? "" : a.slice(i + 1);
      if (k === "domain" && v) {
        const d = v.replace(/^\./, "").toLowerCase();
        if (d.includes(".") && (domain === d || domain.endsWith("." + d))) domain = d;
      } else if (k === "max-age") {
        const n = parseInt(v, 10);
        if (Number.isFinite(n)) maxAge = n;
      } else if (k === "expires" && maxAge === null) {
        const t = Date.parse(v);
        if (!Number.isNaN(t)) maxAge = Math.round((t - Date.now()) / 1000);
      }
    }
    const key = CK + enc(domain) + "." + enc(name), val = enc(value);
    if (key.length + val.length > 3800) continue;
    let c = `${key}=${val}; Path=/; HttpOnly; SameSite=Lax`;
    if (isHttps) c += "; Secure";
    if (maxAge !== null) c += `; Max-Age=${Math.max(0, Math.min(maxAge, 31536000))}`;
    res.push(c);
  }
  return res;
}

// ------------------------------------------------------------ 防御
function blockedHost(host, env) {
  if (env.ALLOW_PRIVATE === "1") return false;
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || /\.(localhost|local|internal|lan|home|corp)$/.test(h)) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
    const [a, b] = h.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  if (h.includes(":")) {
    return h === "::" || h === "::1" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h) || h.startsWith("::ffff:");
  }
  return false;
}

async function resolvesToBlocked(host, env) {
  if (env.ALLOW_PRIVATE === "1") return false;
  if (/^[\d.]+$/.test(host) || host.includes(":")) return false; // IPリテラルは blockedHost で検査済み
  try {
    const list = await dns.lookup(host, { all: true });
    return list.some((a) => blockedHost(a.address, env));
  } catch { return false; }
}

function hostAllowed(host, env) {
  const rules = (env.ALLOW || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!rules.length) return true;
  host = host.toLowerCase();
  return rules.some((r) => host === r || (r.startsWith(".") && (host === r.slice(1) || host.endsWith(r))));
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function authorized(request, auth) {
  const v = request.headers.get("Authorization") || "";
  if (!/^basic /i.test(v)) return false;
  try {
    const bytes = Uint8Array.from(atob(v.slice(6).trim()), (c) => c.charCodeAt(0));
    return safeEqual(new TextDecoder().decode(bytes), auth);
  } catch { return false; }
}

// ------------------------------------------------------------ ページ
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const INDEX = `<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>__TITLE__</title><link rel="icon" href="__ICON__">
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#1c2330;--card:#fff;--line:#d9dde4;--acc:#2f5bea;--mute:#8a93a3}
@media(prefers-color-scheme:dark){:root{--bg:#12151b;--fg:#e6e9ef;--card:#1b2029;--line:#2b3340;--acc:#6e8dff}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);
font:16px/1.6 system-ui,-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;padding:16px}
main{width:100%;max-width:560px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px}
h1{margin:0 0 4px;font-size:22px}p.sub{margin:0 0 20px;color:var(--mute);font-size:14px}
form{display:flex;gap:8px}input[type=text]{flex:1;min-width:0;padding:11px 12px;font-size:16px;border:1px solid var(--line);
border-radius:8px;background:transparent;color:inherit}input[type=text]:focus{outline:2px solid var(--acc);border-color:transparent}
button{padding:11px 18px;border:0;border-radius:8px;background:var(--acc);color:#fff;font-size:16px;cursor:pointer}
ul{margin:20px 0 0;padding-left:18px;color:var(--mute);font-size:13px}.err{color:#d6453d;margin:0 0 12px;font-size:14px}
code{background:var(--bg);padding:2px 6px;border-radius:4px;font-size:13px}
</style></head><body><main>__BODY__</main></body></html>`;

const FORM = `<h1>Web Proxy</h1><p class="sub">URL か検索ワードを入力してください</p>__ERR__
<form action="/go" method="get"><input type="text" name="url" placeholder="example.com" autofocus autocomplete="off">
<button type="submit">開く</button></form>
<ul><li>ページ上端のバーで、戻る・進む・URL入力ができます</li>
<li>全サイトが同じ場所を共有するため、重要なアカウントへのログインは避けてください</li>
<li>JavaScript の多いサイトは表示が崩れることがあります</li>
<li>社内・ローカルネットワーク宛は拒否されます</li></ul>`;

const page = (status, body, extra = {}) =>
  new Response(INDEX.replace("__TITLE__", () => escAttr(BRAND.title)).replace("__ICON__", () => escAttr(BRAND.icon)).replace("__BODY__", () => body), {
    status, headers: { "Content-Type": "text/html; charset=utf-8", "X-Robots-Tag": "noindex", ...extra },
  });
const formPage = (status, err = "") =>
  page(status, FORM.replace("__ERR__", err ? `<p class="err"><b>${esc(err[0])}</b><br>${esc(err[1])}</p>` : ""));

const SETUP = `<h1>設定が必要です</h1><p class="sub">このプロキシは認証なしでは動きません</p>
<p>環境変数 <code>AUTH</code> に <code>ユーザー名:パスワード</code> を設定して、もう一度開いてください。</p>
<ul><li>Render のダッシュボード: サービス → Environment → AUTH を追加して保存</li></ul>`;

// ------------------------------------------------------------ ハンドラ
const worker = {
  async fetch(request, env) {
    try { return await handle(request, env || {}); }
    catch (e) { return formPage(502, ["取得に失敗しました", (e && e.message) || String(e)]); }
  },
};

async function handle(request, env) {
  const url = new URL(request.url);
  setBrand(env);

  if (!env.AUTH && env.OPEN !== "1") return page(503, SETUP);
  if (env.AUTH && !authorized(request, env.AUTH)) {
    return new Response("認証が必要です", {
      status: 401,
      headers: { "WWW-Authenticate": 'Basic realm="webproxy"', "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (url.pathname === "/") return formPage(200);
  if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });

  if (url.pathname === "/go") {
    const raw = (url.searchParams.get("url") || "").trim();
    if (!raw) return formPage(200);
    let target;
    if (/^[a-z][a-z0-9+.\-]*:\/\//i.test(raw)) target = raw;
    else if (!/\s/.test(raw) && raw.includes(".")) target = "https://" + raw;
    else target = searchPrefix(env) + encodeURIComponent(raw);
    let u;
    try { u = new URL(target); } catch { return formPage(400, ["URL が不正です", "入力を確認してください"]); }
    if (u.protocol !== "http:" && u.protocol !== "https:") return formPage(400, ["URL が不正です", "http / https のみ対応しています"]);
    return new Response(null, { status: 302, headers: { Location: "/p/" + enc(u.href) } });
  }

  if (url.pathname.startsWith("/p/")) return proxy(request, env, url);
  // JavaScript が作った "/foo" のようなルート相対URLは、リクエスト元ページの本来のURLを基準に解決し直す
  const ref = request.headers.get("Referer");
  if (ref) {
    try {
      const r = new URL(ref);
      if (r.origin === url.origin && r.pathname.startsWith("/p/")) {
        const t = new URL(url.pathname + url.search, new URL(dec(r.pathname.slice(3))));
        if (t.protocol === "http:" || t.protocol === "https:") {
          const keep = request.method !== "GET" && request.method !== "HEAD";
          return new Response(null, { status: keep ? 307 : 302, headers: { Location: "/p/" + enc(t.href) } });
        }
      }
    } catch {}
  }
  return formPage(404, ["見つかりません", "ページが存在しません"]);
}

async function proxy(request, env, url) {
  const method = request.method;
  if (!["GET", "HEAD", "POST"].includes(method)) return formPage(405, ["未対応のメソッドです", method]);

  let target;
  try {
    target = new URL(dec(url.pathname.slice(3)));
    if (target.protocol !== "http:" && target.protocol !== "https:") throw 0;
  } catch { return formPage(400, ["URL が不正です", "リンクが壊れています"]); }

  if (method === "GET" && url.search) target.search = url.search; // GET フォーム: クエリ差し替え

  if (target.hostname === url.hostname) return formPage(403, ["アクセスできません", "このプロキシ自身へは接続できません"]);
  if (blockedHost(target.hostname, env)) return formPage(403, ["アクセスできません", "内部ネットワーク宛のアクセスは拒否されました"]);
  if (!hostAllowed(target.hostname, env)) return formPage(403, ["アクセスできません", "このドメインは許可されていません"]);
  if (await resolvesToBlocked(target.hostname, env)) return formPage(403, ["アクセスできません", "内部ネットワーク宛のアクセスは拒否されました"]);

  const headers = new Headers();
  headers.set("User-Agent", request.headers.get("User-Agent") || "Mozilla/5.0");
  headers.set("Accept", request.headers.get("Accept") || "*/*");
  headers.set("Accept-Language", request.headers.get("Accept-Language") || "en");
  // ブラウザ自身が送ってきたクライアント情報は、そのまま上流へ渡す
  for (const h of ["Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform", "Upgrade-Insecure-Requests"]) {
    const v = request.headers.get(h);
    if (v) headers.set(h, v);
  }
  // 条件付きリクエスト / Range はそのまま上流へ (キャッシュ再利用・動画のシークに必要)
  for (const h of ["Range", "If-Range", "If-None-Match", "If-Modified-Since"]) {
    const v = request.headers.get(h);
    if (v) headers.set(h, v);
  }
  const ck = cookieHeaderFor(request, target.hostname);
  if (ck) headers.set("Cookie", ck);

  let body;
  if (method === "POST") {
    if (Number(request.headers.get("Content-Length") || 0) > MAX_REQ) return formPage(413, ["送信データが大きすぎます", ""]);
    body = await request.arrayBuffer();
    if (body.byteLength > MAX_REQ) return formPage(413, ["送信データが大きすぎます", ""]);
    headers.set("Content-Type", request.headers.get("Content-Type") || "application/x-www-form-urlencoded");
    headers.set("Origin", target.origin);
    headers.set("Referer", target.origin + "/");
  }

  // タイムアウトは「応答の開始まで」だけに掛ける。本文の転送中は切らない (大きなファイル・動画向け)。
  // 一時的な失敗 (接続エラー・502/503/504) は GET/HEAD のみ 1 回やり直す。
  let resp;
  for (let attempt = 0; ; attempt++) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), HEADER_TIMEOUT);
    try {
      resp = await fetch(target.href, {
        method: method === "HEAD" ? "GET" : method, headers, body,
        redirect: "manual", signal: ac.signal,
      });
      clearTimeout(timer);
      if (attempt === 0 && method !== "POST" && (resp.status === 502 || resp.status === 503 || resp.status === 504)) {
        try { await resp.body?.cancel(); } catch {}
        continue;
      }
      break;
    } catch (e) {
      clearTimeout(timer);
      if (attempt === 0 && method !== "POST") continue;
      const msg = e && e.name === "AbortError" ? "上流サイトの応答が遅すぎます (" + HEADER_TIMEOUT / 1000 + "秒)" : (e && e.message) || String(e);
      return formPage(502, ["取得に失敗しました", msg]);
    }
  }

  const out = new Headers();
  for (const [k, v] of resp.headers) if (!DROP_RESP.has(k.toLowerCase())) out.set(k, v);
  out.set("X-Robots-Tag", "noindex");
  out.set("Referrer-Policy", "same-origin");
  for (const c of rewriteSetCookies(resp, target, new URL(request.url).protocol === "https:")) out.append("Set-Cookie", c);

  const loc = resp.headers.get("Location");
  if (loc) out.set("Location", prox(loc, target.href) || loc);

  const ctype = resp.headers.get("Content-Type") || "";
  const ctl = ctype.split(";")[0].trim().toLowerCase();

  if (ctl === "text/html" || ctl === "application/xhtml+xml" || ctl === "text/css") {
    if (Number(resp.headers.get("Content-Length") || 0) > MAX_BODY) {
      // 書き換えるには大きすぎる: そのまま流す (リンクは書き換わらないが、少なくとも読み込める)
      if (ctype) out.set("Content-Type", ctype);
      return new Response(method === "HEAD" || NULL_BODY.has(resp.status) ? null : resp.body, { status: resp.status, headers: out });
    }
    const buf = await resp.arrayBuffer();
    if (buf.byteLength > MAX_BODY) return formPage(502, ["ページが大きすぎて書き換えられません", ""]);
    let text = decode(buf, charsetOf(ctype, buf));
    text = ctl === "text/css" ? rewriteCss(text, target.href) : rewriteHtml(text, target.href);
    out.set("Content-Type", `${ctl}; charset=utf-8`);
    out.delete("ETag"); out.delete("Last-Modified"); // 書き換え後の本文はプロキシ側の版に依存するため、上流の検証子は付けない
    return new Response(method === "HEAD" || NULL_BODY.has(resp.status) ? null : text, { status: resp.status, headers: out });
  }

  if (ctype) out.set("Content-Type", ctype);
  return new Response(method === "HEAD" || NULL_BODY.has(resp.status) ? null : resp.body, { status: resp.status, headers: out });
}

// ------------------------------------------------------------ Node.js サーバー
const SKIP_REQ = new Set(["connection", "keep-alive", "transfer-encoding", "upgrade"]);

const server = http.createServer(async (req, res) => {
  try {
    if (req.url === "/healthz") { res.writeHead(200, { "Content-Type": "text/plain" }); return res.end("ok"); }

    const proto = String(req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
    const host = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost").split(",")[0].trim();
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (SKIP_REQ.has(k) || v === undefined) continue;
      if (Array.isArray(v)) v.forEach((x) => headers.append(k, x)); else headers.set(k, v);
    }
    const hasBody = req.method !== "GET" && req.method !== "HEAD";
    const request = new Request(`${proto}://${host}${req.url}`, {
      method: req.method, headers,
      body: hasBody ? Readable.toWeb(req) : undefined,
      duplex: "half",
    });

    const response = await worker.fetch(request, process.env);

    res.statusCode = response.status;
    const cookies = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : [];
    for (const [k, v] of response.headers) if (k.toLowerCase() !== "set-cookie") res.setHeader(k, v);
    if (cookies.length) res.setHeader("Set-Cookie", cookies);

    if (!response.body) return res.end();
    const stream = Readable.fromWeb(response.body);
    stream.on("error", () => res.destroy());
    res.on("close", () => stream.destroy());
    stream.pipe(res);
  } catch (e) {
    if (!res.headersSent) res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Internal Server Error");
  }
});

const PORT = Number(process.env.PORT) || 10000;
server.listen(PORT, "0.0.0.0", () => console.log("webproxy listening on " + PORT));
