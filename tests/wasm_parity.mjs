import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import * as cmdrvl from "../pkg-node/cmdrvl_web.js";

const info = JSON.parse(cmdrvl.engine_info());
assert.equal(info.package, "@cmdrvl/web");
assert.equal(info.wasm_clean, true);
console.log("[PASS] engine_info:", info);

// 1. SHA-256 & BLAKE3 hashing
const docText = "As of September 30, 2026, cash totaled US$41.2 million and the notes were in default.";
const docBytes = new TextEncoder().encode(docText);
const sha = cmdrvl.sha256_hex(docBytes);
const b3 = cmdrvl.blake3_hex(docBytes);
assert.equal(sha.length, 64);
assert.equal(b3.length, 64);
console.log("[PASS] sha256 + blake3:", sha.slice(0, 16) + "…", b3.slice(0, 16) + "…");

// 2. verify_ground_json with lock.v0
const lockJson = JSON.stringify({
  version: "lock.v0",
  members: [{ path: "q3.txt", bytes_hash: `sha256:${sha}` }],
});
const claims = [
  JSON.stringify({
    claim_id: "c1",
    source: "q3",
    quote: "cash totaled US$41.2 million",
    value: 41.2,
    scale: "millions",
    unit: "USD",
  }),
  JSON.stringify({
    claim_id: "c2",
    source: "q3",
    quote: "the notes were in default",
  }),
].join("\n");

const groundRep = JSON.parse(
  cmdrvl.verify_ground_json(claims, "q3", "q3.txt", docBytes, lockJson)
);
assert.equal(groundRep.outcome, "PASS");
assert.equal(groundRep.summary.failed_rules, 0);
console.log("[PASS] verify_ground_json (with lock.v0):", groundRep.summary);

// 3. Tamper detection (1-byte flip must fail lock verification)
const tampered = new Uint8Array(docBytes);
tampered[0] ^= 0xff;
assert.throws(() => {
  cmdrvl.verify_ground_json(claims, "q3", "q3.txt", tampered, lockJson);
}, /drifted/i);
console.log("[PASS] 1-byte tamper rejected with lock drift error");

// 4. redline_compare
const oldBytes = new TextEncoder().encode("Order for 1,152 servers totaling $533.9 million.");
const newBytes = new TextEncoder().encode("Order for 512 servers totaling $255.5 million.");
const diffRep = JSON.parse(cmdrvl.redline_compare(oldBytes, newBytes, "whitespace", true));
assert.equal(diffRep.outcome, "CHANGES_FOUND");
assert.ok(diffRep.summary.semantic_hunks >= 1);
console.log("[PASS] redline_compare:", diffRep.summary);

for (const [source, claim, outcome] of [
  ["The company was profitable.", { quote: "profita" }, "FAIL"],
  ["Cash totaled US$41.2 million.", { quote: "1.2 million", value: 1.2, scale: "millions" }, "FAIL"],
  ["Cash totaled US$41.2 million in 2026.", { quote: "Cash totaled US$41.2 million in 2026.", value: 2026, scale: "millions", unit: "USD" }, "FAIL"],
  ["Cash totaled US$41.2 million.", { quote: "Cash totaled US$41.2 million.", value: 41.2, scale: "millions", unit: "EUR" }, "FAIL"],
  ["Cash totaled $41.2 million.", { quote: "Cash totaled $41.2 million.", value: 41.2, scale: "millions", unit: "USD" }, "FAIL"],
  ["Cash totaled US$41.2 million.", { quote: "Cash totaled US$41.2 million.", value: 41.2, scale: "millions", unit: "USD" }, "PASS"],
]) {
  const request = JSON.stringify({ claim_id: "test", source: "q3", ...claim });
  const bytes = new TextEncoder().encode(source);
  const single = cmdrvl.verify_ground_json(request, "q3", "q3.txt", bytes);
  const multi = cmdrvl.verify_ground_multi_json(request, JSON.stringify([{ name: "q3", path: "q3.txt", text: source }]));
  assert.equal(JSON.parse(single).outcome, outcome);
  assert.equal(single, multi);
}
console.log("[PASS] tight grounding on single and multiple source adapters");

assert.ok(info.tools.includes("pack"), "full artifact must include Pack");
const entries = [{ path: "series.csv", text: "period,value\n2026-12,41.2\n" }];
const memberList = JSON.stringify(entries);
const created = "2026-12-04T00:00:00Z";
const tar = cmdrvl.pack_seal_tar(memberList, created, "example");
assert.deepEqual(tar, cmdrvl.pack_seal_tar(memberList, created, "example"));
const size = Number.parseInt(new TextDecoder().decode(tar.slice(124, 135)), 8);
const manifest = tar.slice(512, 512 + size);
const id = JSON.parse(new TextDecoder().decode(manifest)).pack_id;
const tarReport = cmdrvl.pack_verify_tar(tar);
assert.equal(JSON.parse(tarReport).outcome, "OK");
assert.equal(cmdrvl.pack_verify_manifest(manifest, memberList), tarReport);
assert.equal(JSON.parse(cmdrvl.pack_verify_manifest(manifest, memberList, id)).checks.expected_id, true);
const wrong = "sha256:" + "0".repeat(64);
assert.equal(JSON.parse(cmdrvl.pack_verify_manifest(manifest, memberList, wrong)).invalid[0].code, "EXPECTED_ID_MISMATCH");
const tamperedEntries = JSON.stringify([{ ...entries[0], text: "changed" }]);
for (const [input, code] of [
  [tamperedEntries, "HASH_MISMATCH"],
  ["[]", "MISSING_MEMBER"],
  [JSON.stringify([...entries, { path: "extra", text: "extra" }]), "EXTRA_MEMBER"],
]) {
  assert.equal(JSON.parse(cmdrvl.pack_verify_manifest(manifest, input)).invalid[0].code, code);
}
assert.match(cmdrvl.pack_render(manifest, memberList, "md"), /# Pack audit dossier/);
assert.match(cmdrvl.pack_render(manifest, memberList, "html"), /<table>/);
const brief = JSON.parse(cmdrvl.pack_brief(manifest, memberList, JSON.stringify({ training: true })));
assert.equal(brief.version, "pack.brief.v0");
assert.equal(brief.verified, true);
assert.match(brief.markdown, /2026-12 \| 41.2/);
assert.ok(!brief.markdown.includes(id));
const badPack = error => JSON.parse(String(error)).refusal.code === "E_BAD_PACK";
assert.throws(() => cmdrvl.pack_render(manifest, tamperedEntries, "md"), badPack);
assert.throws(() => cmdrvl.pack_brief(manifest, tamperedEntries), badPack);
console.log("[PASS] actual WASM Pack seal, verify, render, brief and integrity refusals");

for (const [directory, expectedTools] of [
  ["pkg-minimal", ["sha256", "blake3"]],
  ["pkg-slim", ["verify-ground", "redline", "pack", "sha256", "blake3"]],
  ["pkg", ["verify-ground", "redline", "pack", "sha256", "blake3"]],
]) {
  const base = new URL("../" + directory + "/", import.meta.url);
  const browser = await import(new URL("cmdrvl_web.js", base));
  const bytes = await readFile(new URL("cmdrvl_web_bg.wasm", base));
  browser.initSync({ module: bytes });
  const build = JSON.parse(browser.engine_info());
  assert.deepEqual(build.tools, expectedTools);
  assert.equal(typeof browser.verify_ground_json === "function", expectedTools.includes("verify-ground"));
  assert.equal(typeof browser.redline_compare === "function", expectedTools.includes("redline"));
  assert.equal(typeof browser.pack_verify_tar === "function", expectedTools.includes("pack"));
  assert.equal(build.features.includes("full"), directory === "pkg");
}
console.log("[PASS] minimal, slim, and full WASM advertise their actual exports");
