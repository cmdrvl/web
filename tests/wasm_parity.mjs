import assert from "node:assert/strict";
import * as cmdrvl from "../pkg-node/cmdrvl_web.js";

const info = JSON.parse(cmdrvl.engine_info());
assert.equal(info.package, "@cmdrvl/web");
assert.equal(info.wasm_clean, true);
console.log("[PASS] engine_info:", info);

// 1. SHA-256 & BLAKE3 hashing
const docText = "As of September 30, 2026, cash totaled $41.2 million and the notes were in default.";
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
    quote: "cash totaled $41.2 million",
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
