import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

function walk(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist" || name === ".git") continue;
    const path = join(dir, name);
    const st = statSync(path);
    if (st.isDirectory()) walk(path, acc);
    else if (name.endsWith(".md")) acc.push(path);
  }
  return acc;
}

test("public docs contain no em-dash characters", () => {
  const files = ["README.md", "skills/reapk/SKILL.md", ...walk("skills"), ...walk(".")].filter(
    (v, i, arr) => arr.indexOf(v) === i,
  );
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    assert.equal(text.includes("\u2014"), false, `${file} contains an em-dash`);
  }
});

test("SKILL.md is between 4000 and 8000 bytes and pins versions", () => {
  const text = readFileSync("skills/reapk/SKILL.md", "utf8");
  const bytes = Buffer.byteLength(text, "utf8");
  assert.ok(bytes >= 4000 && bytes <= 8000, `SKILL.md is ${bytes} bytes`);
  assert.match(text, /^---\nname: reapk\n/m);
  assert.match(text, /reapk\.evidence\/2\.0/);
  assert.match(text, /limitations\[\]/);
});
