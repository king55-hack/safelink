import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8").replace(/\r\n/g, "\n");

test("language pages are up to date (run: npm run build)", async () => {
  const { buildPages } = await import(new URL("../scripts/build-pages.mjs", import.meta.url).href);
  for (const [file, html] of Object.entries(buildPages() as Record<string, string>)) assert.equal(read(file), html, file);
});

test("each language page declares its own language, address, description and alternates", () => {
  for (const lang of ["en", "ja", "ne"]) {
    const html = read(`public/${lang}/index.html`);
    assert.ok(html.includes(`<html lang="${lang}"`));
    assert.ok(html.includes(`<link rel="canonical" href="https://safelink.rajanrimal.com.np/${lang}/">`));
    for (const alt of ["en", "ja", "ne", "x-default"]) assert.ok(html.includes(`hreflang="${alt}"`));
  }
  assert.match(read("public/ja/index.html"), /<meta name="description" content="リンク/);
  assert.match(read("public/ne/index.html"), /<h1 data-i18n data-en="Check if a link is safe before you click\.">[^<]*[ऀ-ॿ]/);
});
