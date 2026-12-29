import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("teardown catalog lists the four Phase 1.1 architecture dossiers", () => {
  const catalog = JSON.parse(readFileSync("docs/teardowns/catalog.json", "utf8"));
  assert.equal(catalog.schema, "reapk.teardown-catalog/1.0");
  assert.equal(catalog.apps.length, 4);
  const ids = catalog.apps.map((app) => app.id).sort();
  assert.deepEqual(ids, [
    "chatgpt-1.2026.356",
    "spotify-android-tv-9.2.8.2972",
    "spotify-mobile-9.2.14.22",
    "youtube-android-tv-8.08.300",
  ]);
  for (const app of catalog.apps) {
    assert.ok(app.form_factor === "mobile" || app.form_factor === "tv");
    assert.match(app.release_date, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(Array.isArray(app.lessons) && app.lessons.length > 0);
    const note = readFileSync(app.teardown, "utf8");
    assert.equal(note.includes("\u2014"), false);
  }
});

test("Architecture Explorer is a standalone page with search, filters, and dossiers", () => {
  const html = readFileSync("docs/explorer/index.html", "utf8");
  const js = readFileSync("docs/explorer/catalog.js", "utf8");
  assert.match(html, /Architecture Explorer/);
  assert.match(html, /id="search"/);
  assert.match(html, /data-form="mobile"/);
  assert.match(html, /data-form="tv"/);
  assert.match(html, /IBM Plex Sans/);
  assert.match(html, /#f6f5f2/);
  assert.match(html, /#161614/);
  assert.equal(html.includes("\u2014"), false);
  assert.match(js, /window\.REAPK_TEARDOWN_CATALOG/);
  assert.match(js, /libchrobalt\.so/);
  assert.match(js, /valdimodule/);
});
