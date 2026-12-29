import test from "node:test";
import assert from "node:assert/strict";
import { canonicalize, hashCanonical } from "../packages/contract/dist/index.js";

test("RFC 8785 sorts object keys and is deterministic", () => {
  const a = { b: 1, a: 2, nested: { z: true, m: [3, 2] } };
  const b = { nested: { m: [3, 2], z: true }, a: 2, b: 1 };
  assert.equal(canonicalize(a), canonicalize(b));
  assert.equal(canonicalize(a), '{"a":2,"b":1,"nested":{"m":[3,2],"z":true}}');
  assert.equal(hashCanonical(a), hashCanonical(b));
});

test("RFC 8785 serializes numbers with ECMAScript rules", () => {
  assert.equal(canonicalize({ n: 1e-7 }), '{"n":1e-7}');
  assert.equal(canonicalize({ n: 1e21 }), '{"n":1e+21}');
  assert.equal(canonicalize({ n: -0 }), '{"n":0}');
});

test("RFC 8785 rejects non-finite numbers", () => {
  assert.throws(() => canonicalize({ n: Number.NaN }));
  assert.throws(() => canonicalize({ n: Infinity }));
});
