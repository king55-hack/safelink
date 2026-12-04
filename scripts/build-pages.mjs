// Makes public/en/, public/ja/ and public/ne/ from public/index.html, so search engines and link previews
// see each language in the HTML itself. Run `npm run build` after editing index.html (a test checks this).
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SITE = "https://safelink.rajanrimal.com.np";
const LABEL = { en: "English", ja: "Japanese", ne: "Nepali" };
const LOCALE = { en: "en_US", ja: "ja_JP", ne: "ne_NP" };

function between(src, from, to) {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  if (a < 0 || b < 0) throw new Error("build-pages: marker not found: " + from);
  return src.slice(a, b);
}

const unescapeHtml = (s) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
const escapeText = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const escapeAttr = (s) => escapeText(s).replace(/"/g, "&quot;");

export function buildPages() {
  const source = readFileSync(ROOT + "public/index.html", "utf8").replace(/\r\n/g, "\n");
  const dictCode = between(source, "const NE_BUILTIN", "const PATTERNS=");
  const metaCode = between(source, "const PAGE_META=", "function applyPageMeta");
  const guideCode = between(source, "const GUIDES=", "function showGuideCard");
  const { BUILTIN, PAGE_META, GUIDES } = new Function(
    dictCode + metaCode + guideCode + "return {BUILTIN:{en:{},ne:NE_BUILTIN,ja:JA_BUILTIN},PAGE_META,GUIDES};",
  )();

  const pages = {};
  for (const lang of Object.keys(LABEL)) {
    const dict = BUILTIN[lang], meta = PAGE_META[lang], url = `${SITE}/${lang}/`;
    const cut = source.indexOf("<script src=");
    let html = source.slice(0, cut);

    // visible text and placeholders; the English original stays in data-en so the page can switch language
    html = html.replace(/<([a-z0-9]+)\b([^<>]*?\sdata-i18n(?![-\w])[^<>]*)>([^<]*)<\/\1>/g, (all, tag, attrs, text) => {
      const en = unescapeHtml(text);
      if (!en.trim() || !dict[en]) return all;
      return `<${tag}${attrs} data-en="${escapeAttr(en)}">${escapeText(dict[en])}</${tag}>`;
    });
    html = html.replace(/<(input|textarea)\b[^<>]*\sdata-i18n-ph[^<>]*>/g, (tag) => {
      const m = /\splaceholder="([^"]*)"/.exec(tag);
      const en = m && unescapeHtml(m[1]);
      if (!en || !dict[en]) return tag;
      return tag.replace(m[0], () => ` placeholder="${escapeAttr(dict[en])}" data-en-ph="${escapeAttr(en)}"`);
    });

    const set = (re, value) => {
      if (!re.test(html)) throw new Error(`build-pages: ${re} not found`);
      html = html.replace(re, (_, a, b) => a + value + b);
    };
    set(/(<html lang=")[^"]*(")/, lang);
    set(/(<title>)[^<]*(<\/title>)/, escapeText(meta.t));
    for (const name of ["description", "twitter:description"]) set(new RegExp(`(<meta name="${name}" content=")[^"]*(")`), escapeAttr(meta.d));
    set(/(<meta property="og:description" content=")[^"]*(")/, escapeAttr(meta.d));
    set(/(<meta property="og:title" content=")[^"]*(")/, escapeAttr(meta.t));
    set(/(<meta name="twitter:title" content=")[^"]*(")/, escapeAttr(meta.t));
    set(/(<link rel="canonical" href=")[^"]*(")/, url);
    set(/(<meta property="og:url" content=")[^"]*(">)/, url);
    html = html.replace('<meta property="og:url"', `<meta property="og:locale" content="${LOCALE[lang]}">\n<meta property="og:url"`);
    set(/(<span id="langLabel">)[^<]*(<\/span>)/, LABEL[lang]);
    if (GUIDES[lang]) {
      const card = `<a class="guide-card" id="guideCard" href="/${lang}/sms-scam" lang="${lang}">${escapeText(GUIDES[lang])}</a>`;
      html = html.replace(/<a class="guide-card" id="guideCard"[^>]*><\/a>/, () => card);
    }

    const note = "<!DOCTYPE html>\n<!-- Generated from public/index.html by scripts/build-pages.mjs. Do not edit. -->\n";
    pages[`public/${lang}/index.html`] = html.replace("<!DOCTYPE html>\n", note) + source.slice(cut);
  }
  return pages;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const [file, html] of Object.entries(buildPages())) {
    mkdirSync(ROOT + file.replace(/\/[^/]+$/, ""), { recursive: true });
    writeFileSync(ROOT + file, html);
    console.log("wrote " + file);
  }
}
