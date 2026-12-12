import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as cmdrvl from "../pkg-node/cmdrvl_web.js";
import * as optIn from "../pkg-opt-in/cmdrvl_web.js";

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

const bytes = text => new TextEncoder().encode(text);
const notes = "id,balance,origin\na,100000000,x\nb,150000000,x\nc,60000000,y\n";
const coverageSpec = JSON.stringify({
  schema_version: 1,
  spec_id: "example.notes",
  claim_type: "exact_sum",
  columns: { key: "id", weight: "balance", origin: "origin" },
  thresholds: { universe: { complete_min: 0.995, partial_min: 0.6, over_coverage_max: 1.005 } },
});
const covered = cmdrvl.coverage_evaluate_json(bytes(notes), coverageSpec, undefined, '{"declared_total":"450000000"}');
const coverageReport = JSON.parse(covered);
assert.equal(coverageReport.version, "coverage.report.v0");
assert.equal(coverageReport.outcome, "PARTIAL");
assert.equal(coverageReport.metrics.universe.mass_coverage_ratio, 0.688889);
assert.equal(coverageReport.metrics.universe.unexplained_gap, "140000000");
assert.equal(coverageReport.metrics.sample_adequacy.n_indep, 2);
assert.equal(coverageReport.metrics.sample_adequacy.n_eff, 2.66205);
assert.equal(Object.keys(coverageReport.policy_signals).length, 6);
const roster = JSON.stringify([{ name: "sec", text: "id\na\nb\nc\n" }]);
const completeRoster = cmdrvl.coverage_evaluate_json(bytes(notes), coverageSpec, roster);
assert.equal(JSON.parse(completeRoster).outcome, "ADEQUATE");
assert.equal(JSON.parse(completeRoster).metrics.universe.entity_coverage_ratio, 1);
assert.equal(JSON.parse(cmdrvl.coverage_evaluate_json(bytes(notes), coverageSpec, undefined, '{"declared_total":"300000000"}')).policy_signals.universe_band, "OVER_COVERAGE");
for (const [input, options, code] of [
  [bytes(notes), '{"key":"missing"}', "E_MISSING_COLUMN"],
  [bytes(notes + "a,100000000,x\n"), undefined, "E_DUPLICATE_KEY"],
]) {
  const report = JSON.parse(cmdrvl.coverage_evaluate_json(input, coverageSpec, undefined, options));
  assert.equal(report.outcome, "REFUSAL");
  assert.equal(report.refusal.code, code);
  assert.equal(report.metrics, null);
}
const unknown = JSON.parse(cmdrvl.coverage_evaluate_json(bytes(notes), coverageSpec, undefined, '{"allow_unknown_universe":true}'));
assert.equal(unknown.outcome, "ADEQUATE");
assert.equal(unknown.policy_signals.universe_band, "UNKNOWN_UNIVERSE");

if (process.env.COVERAGE_BIN) {
  const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-web-parity-"));
  await Promise.all([
    writeFile(join(cwd, "observed.csv"), notes),
    writeFile(join(cwd, "sec.csv"), "id\na\nb\nc\n"),
    writeFile(join(cwd, "spec.json"), coverageSpec),
  ]);
  for (const [flags, expected, status] of [
    [["--declared-total", "450000000"], covered, 1],
    [["--universe", "sec=sec.csv"], completeRoster, 0],
    [["--key", "missing"], cmdrvl.coverage_evaluate_json(bytes(notes), coverageSpec, undefined, '{"key":"missing"}'), 2],
  ]) {
    const native = spawnSync(process.env.COVERAGE_BIN,
      ["observed.csv", "--spec", "spec.json", "--json", "--no-witness", ...flags],
      { cwd, encoding: "utf8" });
    if (native.error) throw native.error;
    assert.equal(native.status, status, native.stderr + native.stdout);
    assert.equal(native.stdout, expected + "\n");
  }
  console.log("[PASS] Coverage WASM reports match released CLI bytes and exit semantics");
}

const profileData = bytes("loan_id,balance,rate\nA,10,0.05\nB,20,0.07\n");
const inspected = cmdrvl.profile_inspect_bytes(profileData, false);
assert.ok(!inspected.includes("loan_id"));
assert.ok(JSON.parse(cmdrvl.profile_inspect_bytes(profileData, true)).columns.some(column => column.name === "loan_id"));
const exportBytes = bytes("Monthly export\nloan_id,balance\nA,10\nB,20\n");
const sliced = JSON.parse(cmdrvl.profile_slice_bytes(exportBytes, 1, true));
assert.equal(sliced.slice_csv, "loan_id,balance\nA,10\nB,20\n");
assert.equal(sliced.rows.output_data_rows, 2);
assert.equal(JSON.parse(cmdrvl.profile_slice_bytes(exportBytes, 1, false)).slice_csv, undefined);
const draft = JSON.parse(cmdrvl.profile_draft_bytes(profileData));
assert.equal(draft.status, "draft");
assert.deepEqual(draft.include_columns, ["loan_id", "balance", "rate"]);
const frozen = JSON.stringify({
  ...draft,
  status: "frozen",
  profile_id: "csv.loan_tape.core.v0",
  profile_version: 0,
  profile_family: "csv.loan_tape.core",
  profile_sha256: "sha256:" + "0123456789abcdef".repeat(4),
  hashing: { algorithm: "sha256" },
  key: ["loan_id"],
});
const evolved = JSON.parse(cmdrvl.profile_evolve_json(frozen, bytes("loan_id,balance,issuer\nA,10,Example\n")));
assert.equal(evolved.status, "draft");
assert.deepEqual(evolved.include_columns, ["loan_id", "balance", "issuer"]);
assert.throws(() => cmdrvl.profile_evolve_json(JSON.stringify(draft), profileData),
  error => JSON.parse(String(error)).code === "E_INVALID_SCHEMA");
console.log("[PASS] real WASM Coverage and Profile evaluations with planted negatives");

const before = "loan_id,region,balance,rate\nL1,East,1000.5,0.05\nL2,West,2000,0.06\nL3,North,300.25,0.04\n";
const after = "loan_id,region,balance,rate\nL1,East,1000.5,0.05\nL2,West,2150,0.06\nL3,North,300.25,0.045\n";
const diffCases = [
  {tool: "shape", old: before, next: after, options: {key_columns: ["loan_id"], explicit: true},
    flags: ["--key", "loan_id", "--explicit"], status: 0, outcome: "COMPATIBLE"},
  {tool: "shape", old: before, next: "a,b,c\n1,2,3\n", options: {},
    flags: [], status: 1, outcome: "INCOMPATIBLE"},
  {tool: "shape", old: "", next: "", options: {}, flags: [], status: 2, outcome: "REFUSAL"},
  {tool: "rvl", old: before, next: after, options: {key: "loan_id", threshold: "0.99999", tolerance: "0.004999999999999999999"},
    flags: ["--key", "loan_id", "--threshold", "0.99999", "--tolerance", "0.004999999999999999999"],
    status: 1, outcome: "REAL_CHANGE", check: report => assert.equal(report.contributors.length, 2)},
  {tool: "rvl", old: before, next: after, options: {key: "loan_id", threshold: "0.99999", tolerance: "0.005"},
    flags: ["--key", "loan_id", "--threshold", "0.99999", "--tolerance", "0.005"],
    status: 1, outcome: "REAL_CHANGE", check: report => assert.equal(report.contributors.length, 1)},
  {tool: "rvl", old: before, next: after, options: {key: "missing"},
    flags: ["--key", "missing"], status: 2, outcome: "REFUSAL"},
];
const currencyOld = 'id,amount,status\nA,"$1,000.00",open\nB,($25.00),closed\n';
const currencyNew = 'id,amount,status\nA,"$1,100.00",closed\nB,($50.00),closed\n';
diffCases.push(
  {tool: "rvl", old: currencyOld, next: currencyNew, options: {key: "id", explicit: true, exhaustive: true},
    flags: ["--key", "id", "--explicit", "--exhaustive"], status: 1, outcome: "REAL_CHANGE",
    check: report => assert.deepEqual(report.contributors.map(({delta, share}) => [delta, share]), [[100, 0.8], [-25, 0.2]])},
  {tool: "rvl", old: currencyOld, next: currencyNew, options: {key: "id", explicit: true, non_numeric: true},
    flags: ["--key", "id", "--explicit", "--non-numeric"], status: 1, outcome: "REAL_CHANGE",
    check: report => assert.equal(report.non_numeric.categorical_transitions[0].count, 1)},
);
for (const {tool, old, next, options, flags, status, outcome, check} of diffCases) {
  const evaluate = tool === "shape" ? cmdrvl.shape_evaluate : cmdrvl.rvl_compare;
  const output = evaluate(bytes(old), bytes(next), JSON.stringify(options));
  const report = JSON.parse(output);
  assert.equal(report.version, tool + ".v0");
  assert.equal(report.outcome, outcome, output);
  if (check) check(report);
  if (status === 2) assert.match(report.refusal.code, /^E_/);
  const binary = process.env[tool.toUpperCase() + "_BIN"];
  if (binary) {
    const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-web-diff-"));
    await Promise.all([writeFile(join(cwd, "old.csv"), old), writeFile(join(cwd, "new.csv"), next)]);
    const native = spawnSync(binary, ["old.csv", "new.csv", "--json", "--no-witness", ...flags], {
      cwd, encoding: "utf8", env: {...process.env, RVL_REDACTION_KEY: undefined},
    });
    if (native.error) throw native.error;
    assert.equal(native.status, status, native.stderr + native.stdout);
    assert.deepEqual(report, JSON.parse(native.stdout));
    if (tool === "rvl") assert.equal(output + "\n", native.stdout);
  }
}
const composites = bytes("trust,note,balance\na,1,100\na,2,200\n");
const compositeShape = JSON.parse(cmdrvl.shape_evaluate(composites, composites, JSON.stringify({
  key_columns: ["trust", "note"], min_coverage: 1, explicit: true,
})));
assert.equal(compositeShape.outcome, "COMPATIBLE");
assert.equal(compositeShape.checks.key_viability.coverage, 1);
const keyFailure = JSON.parse(cmdrvl.shape_evaluate(composites, composites, '{"key_columns":["trust"]}'));
assert.equal(keyFailure.checks.key_viability.status, "fail");
const small = bytes("id,value\na,1\nb,1\n");
const larger = bytes("id,value\na,4\nb,2\n");
for (const [threshold, count] of [["0.75", 1], ["0.75000000000000000001", 2]]) {
  const output = cmdrvl.rvl_compare(small, larger, JSON.stringify({key:"id", threshold, tolerance:"0"}));
  assert.equal(JSON.parse(output).contributors.length, count);
}
assert.throws(() => cmdrvl.rvl_compare(small, larger, '{"tolerance":0.005}'),
  error => JSON.parse(String(error)).refusal.code === "E_BAD_OPTIONS");
assert.throws(() => cmdrvl.rvl_compare(small, larger, '{"threshold":"1.01"}'),
  error => JSON.parse(String(error)).refusal.code === "E_BAD_OPTIONS");
console.log("[PASS] Shape and RVL WASM structural gates, exact thresholds and tolerance, and typed refusals");

const native = (variable, args, cwd) => {
  const result = spawnSync(process.env[variable], args, { cwd, encoding: "utf8" });
  if (result.error) throw result.error;
  return result;
};

// Benchmark: exact numbers beyond f64, wrong values, missing rows, refusals.
const benchCsv = "id,part,amount\nA,01,9007199254740993\n";
const benchGold = (entity, expected) =>
  JSON.stringify({ entity, field: "amount", expected, compare_as: "number" });
const benchCases = [
  [benchGold("A|01", "9007199254740993"), "PASS", 0],
  [benchGold("A|01", "9007199254740992"), "FAIL", 1],
  [benchGold("Z|01", "3"), "FAIL", 1],
  ['{"entity":', "REFUSAL", 2],
];
const benchOptions = JSON.stringify({ key: ["id", "part"] });
const benchReports = benchCases.map(([gold]) =>
  JSON.parse(cmdrvl.benchmark_evaluate_json(bytes(benchCsv), bytes(gold), benchOptions)));
benchCases.forEach(([, outcome], index) => assert.equal(benchReports[index].outcome, outcome));
assert.notDeepEqual(benchReports[1].summary, benchReports[2].summary, "missing rows must not look like wrong values");
assert.equal(benchReports[3].refusal.code, "E_BAD_ASSERTIONS");
assert.equal(JSON.parse(cmdrvl.benchmark_evaluate_json(bytes(benchCsv), bytes(benchCases[0][0]), '{"key":"nope"}')).refusal.code, "E_KEY_NOT_FOUND");
assert.throws(() => cmdrvl.benchmark_evaluate_json(bytes(benchCsv), bytes(""), '{"key":"id","lockfiles":[]}'),
  error => JSON.parse(String(error)).refusal.code === "E_PROFILE_INVALID");
if (process.env.BENCHMARK_BIN) {
  const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-web-benchmark-"));
  await writeFile(join(cwd, "candidate.csv"), benchCsv);
  for (const [index, [gold, , status]] of benchCases.entries()) {
    await writeFile(join(cwd, "gold.jsonl"), gold);
    const run = native("BENCHMARK_BIN",
      ["candidate.csv", "--assertions", "gold.jsonl", "--key", "id,part", "--no-witness", "--json"], cwd);
    assert.equal(run.status, status, run.stderr + run.stdout);
    const expected = JSON.parse(run.stdout);
    if (status === 2) assert.equal(benchReports[index].refusal.code, expected.refusal.code);
    else assert.deepEqual(benchReports[index], expected);
  }
  console.log("[PASS] Benchmark WASM reports match the released CLI and exit semantics");
}

// Decoding: released fixture, and two agreeing claims from one origin do not corroborate.
const fixture = name => readFile(new URL("./fixtures/decoding/" + name, import.meta.url));
const decodingPolicy = await fixture("legacy.decode.v0.json");
const decodingClaims = await fixture("mixed_source.jsonl");
const converged = cmdrvl.decoding_converge_json(decodingClaims, decodingPolicy);
assert.equal(converged + "\n", String(await fixture("mixed_source.convergence.json")));
const scopedClaim = (id, origin) => JSON.stringify({
  event: "claim.v0", claim_id: "sha256:" + String(id).padStart(64, "0"),
  source: { kind: "parser_extraction", scanner: "web-fixture",
    artifact_id: "sha256:" + String(id + 100).padStart(64, "0"), locator: { kind: "fixture", value: String(id) } },
  subject: { kind: "fund", id: "test-fund" }, property_type: "numeric_scalar",
  value: { kind: "numeric_scalar", value: 100, scale: "dollars" }, confidence: 0.9,
  context: { accession: "filing-a", document: "document-a", amendment: "original", asof: "2026-03-31",
    currency: "USD", unit: "dollars", scope: "consolidated", grain: "position:row-1" },
  ancestry: { status: "known", origin_source_ids: [origin] },
});
const decodingTotals = claims => JSON.parse(cmdrvl.decoding_converge_json(bytes(claims.join("\n")), decodingPolicy)).totals;
assert.equal(decodingTotals([scopedClaim(1, "issuer-filing"), scopedClaim(2, "independent-document")]).converged, 1);
const sharedOrigin = decodingTotals([scopedClaim(1, "filing-a"), scopedClaim(2, "filing-a")]);
assert.equal(sharedOrigin.converged, 0);
assert.equal(sharedOrigin.escalated, 1);
assert.throws(() => cmdrvl.decoding_converge_json(bytes('{"event":"nope"}'), decodingPolicy),
  error => JSON.parse(String(error)).code === "E_CLAIM_INVALID");
assert.throws(() => cmdrvl.decoding_converge_json(bytes(""), bytes("{}")),
  error => JSON.parse(String(error)).code === "E_POLICY_INVALID");
if (process.env.DECODING_BIN) {
  const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-web-decoding-"));
  const sharedClaims = [scopedClaim(1, "filing-a"), scopedClaim(2, "filing-a")].join("\n") + "\n";
  for (const [claims, expected] of [
    [decodingClaims, converged],
    [sharedClaims, cmdrvl.decoding_converge_json(bytes(sharedClaims), decodingPolicy)],
  ]) {
    await Promise.all([writeFile(join(cwd, "claims.jsonl"), claims), writeFile(join(cwd, "policy.json"), decodingPolicy)]);
    const run = native("DECODING_BIN", ["archaeology", "claims.jsonl", "--policy", "policy.json",
      "--convergence", "convergence.json", "--json"], cwd);
    assert.equal(run.status, 1, run.stderr);
    assert.equal(await readFile(join(cwd, "convergence.json"), "utf8"), expected + "\n");
  }
  console.log("[PASS] Decoding WASM convergence matches released CLI bytes");
}

// Lock: deterministic creation, drift, missing, closed-set extras, tampered lock_hash.
const lockMembers = JSON.stringify([{ path: "member.txt", text: "original" }]);
const lockCreated = "2026-12-09T09:30:00Z";
const lockVerify = (lock, members, options) => JSON.parse(cmdrvl.lock_verify_json(lock, members, options));
const lockReason = (lock, members, options) => lockVerify(lock, members, options).members.failures[0]?.reason;
for (const algorithm of ["sha256", "blake3"]) {
  const options = JSON.stringify({ created: lockCreated, algorithm });
  const created = cmdrvl.lock_create_json(lockMembers, options);
  assert.equal(created, cmdrvl.lock_create_json(lockMembers, options));
  const digest = algorithm === "sha256" ? cmdrvl.sha256_hex(bytes("original")) : cmdrvl.blake3_hex(bytes("original"));
  assert.equal(JSON.parse(created).members[0].bytes_hash, `${algorithm}:${digest}`);
  assert.equal(lockVerify(created, lockMembers).outcome, "VERIFY_OK");
  assert.equal(lockReason(created, JSON.stringify([{ path: "member.txt", text: "ORIGINAL" }])), "HASH_MISMATCH");
  assert.equal(lockReason(created, JSON.stringify([{ path: "member.txt", text: "original!" }])), "SIZE_MISMATCH");
  assert.equal(lockReason(created, "[]"), "MISSING");
  const withExtra = JSON.stringify([{ path: "member.txt", text: "original" }, { path: "extra", text: "x" }]);
  assert.equal(lockVerify(created, withExtra).outcome, "VERIFY_OK");
  assert.equal(lockReason(created, withExtra, '{"closed_set":true}'), "EXTRA_MEMBER");
  assert.equal(lockVerify(created.replace(lockCreated, "2026-12-08T09:30:00Z"), lockMembers).outcome, "VERIFY_FAILED");
  if (process.env.LOCK_BIN) {
    const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-web-lock-"));
    await writeFile(join(cwd, "input.jsonl"), JSON.stringify({
      version: "hash.v0", path: "member.txt", bytes_hash: `${algorithm}:${digest}`, size: 8 }));
    const run = native("LOCK_BIN", ["input.jsonl", "--created", lockCreated, "--no-witness"], cwd);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout, created);
    await writeFile(join(cwd, "lock.json"), created);
    for (const [text, status] of [["original", 0], ["ORIGINAL", 1], ["original!", 1]]) {
      await writeFile(join(cwd, "member.txt"), text);
      const verified = native("LOCK_BIN", ["verify", "lock.json", "--root", ".", "--json", "--no-witness"], cwd);
      assert.equal(verified.status, status, verified.stderr);
      assert.equal(verified.stdout, cmdrvl.lock_verify_json(created, JSON.stringify([{ path: "member.txt", text }])));
    }
  }
}
assert.equal(lockVerify("not JSON", lockMembers).refusal.code, "E_BAD_LOCKFILE");
for (const created of ["", "2026-12-09T09:30:00-05:00"]) {
  assert.throws(() => cmdrvl.lock_create_json(lockMembers, JSON.stringify({ created })),
    error => JSON.parse(String(error)).outcome === "REFUSAL");
}
if (process.env.LOCK_BIN) console.log("[PASS] Lock WASM create and verify match released CLI bytes");
console.log("[PASS] real WASM Benchmark, Decoding and Lock with planted negatives");

// Assess (opt-in `assess` feature): every decision band, typed refusals, byte parity with the released CLI.
const assessFixtures = new URL("./fixtures/assess/", import.meta.url);
const assessFile = name => readFile(new URL(name, assessFixtures), "utf8");
const assessPolicy = await readFile(new URL("loan_tape_monthly_v1.yaml", assessFixtures));
const [shapeOk, shapePartial, rvlChange, verifyPass, verifyFail] = await Promise.all(
  ["shape_compatible.json", "shape_incompatible_partial.json", "rvl_real_change.json", "verify_pass.json", "verify_fail.json"].map(assessFile));
const rvlOther = JSON.stringify({ tool: "rvl", version: "rvl.v0", outcome: "REFUSAL", refusal: { code: "E_OTHER" } });
const constraints = JSON.stringify({ tool: "verify", version: "verify.constraint.v1" });
const assessExit = report => report.refusal ? 2 : { PROCEED: 0, PROCEED_WITH_RISK: 0, ESCALATE: 1, BLOCK: 3 }[report.decision_band];
const assessCases = [
  ["PROCEED", [["shape.json", shapeOk], ["rvl.json", rvlChange], ["verify.json", verifyPass]]],
  ["PROCEED_WITH_RISK", [["shape.json", shapePartial], ["rvl.json", rvlChange], ["verify.json", verifyPass]]],
  ["ESCALATE", [["shape.json", shapeOk], ["rvl.json", rvlChange], ["verify.json", verifyFail]]],
  ["BLOCK", [["shape.json", shapeOk], ["rvl.json", rvlOther], ["verify.json", verifyPass]]],
  ["E_INCOMPLETE_BASIS", [["shape.json", shapeOk]]],
  ["E_DUPLICATE_TOOL", [["a.json", shapeOk], ["b.json", shapeOk]]],
  ["E_BAD_ARTIFACT", [["shape.json", shapeOk], ["rvl.json", rvlChange], ["constraints.json", constraints]]],
];
const assessOutputs = assessCases.map(([expected, items]) => {
  const output = optIn.assess_evaluate_json(JSON.stringify(items.map(([path, text]) => ({ path, text }))), assessPolicy);
  const report = JSON.parse(output);
  assert.equal(report.refusal ? report.refusal.code : report.decision_band, expected, output);
  return output;
});
const badPolicy = JSON.parse(optIn.assess_evaluate_json('[{"path":"a.json","text":"{}"}]', bytes("rules: ["), "mine.yaml"));
assert.equal(badPolicy.refusal.code, "E_BAD_POLICY");
assert.match(badPolicy.refusal.message, /path `mine\.yaml`/);
assert.equal(JSON.parse(optIn.assess_evaluate_json("[]", assessPolicy)).refusal.code, "E_BAD_ARTIFACT");
assert.deepEqual(Object.keys(JSON.parse(assessOutputs[6]).refusal.detail), ["artifact", "expected_version", "received_version"]);
if (process.env.ASSESS_BIN) {
  for (const [index, [expected, items]] of assessCases.entries()) {
    const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-assess-"));
    for (const [path, text] of items) await writeFile(join(cwd, path), text);
    await writeFile(join(cwd, "policy.yaml"), assessPolicy);
    const run = spawnSync(process.env.ASSESS_BIN,
      [...items.map(([path]) => path), "--policy", "policy.yaml", "--json", "--no-witness"],
      { cwd, encoding: "utf8", env: { ...process.env, HOME: cwd, EPISTEMIC_WITNESS: join(cwd, "witness.jsonl") } });
    if (run.error) throw run.error;
    assert.equal(run.stdout, assessOutputs[index], `${expected}: ${run.stderr}`);
    assert.equal(run.status, assessExit(JSON.parse(run.stdout)), expected);
  }
  console.log("[PASS] Assess WASM decisions and refusals match released CLI bytes and exit codes");
}
console.log("[PASS] real WASM Assess across all four bands and typed refusals");

// Canon (opt-in `canon` feature): normalize, exact snapshot lookup, zero-retention sidecars.
assert.deepEqual(JSON.parse(optIn.engine_info()).tools, ["assess", "canon", "sha256", "blake3"]);
const canonFixtures = new URL("./fixtures/canon/", import.meta.url);
const canonSnapshot = await readFile(new URL("cusip-isin.snapshot.json", canonFixtures), "utf8");
const canonCsv = await readFile(new URL("partial.csv", canonFixtures), "utf8");
const canonValues = canonCsv.trim().split("\n").slice(1).map(line => line.split(",")[0]);
const canonRefusal = error => JSON.parse(String(error)).refusal.code;
const normalized = JSON.parse(optIn.canon_normalize_json(JSON.stringify({ items: [
  { namespace: "cusip", value: " 037833100 " },
  { namespace: "cusip", value: "037833101" },
] })));
assert.equal(normalized.items[0].canonical, "037833100");
assert.equal(normalized.items[1].valid, false);
assert.equal(normalized.items[1].rejection, "check_digit");
const canonLookup = JSON.parse(optIn.canon_lookup_json(JSON.stringify({ values: canonValues }), canonSnapshot));
assert.deepEqual(canonLookup.summary, { total: 3, resolved: 2, unresolved: 1 });
assert.deepEqual(canonLookup.unresolved.map(row => row.input), ["UNKNOWN99"]);
assert.throws(() => optIn.canon_lookup_json('{"values":[]}', canonSnapshot), error => canonRefusal(error) === "empty_input");
assert.throws(() => optIn.canon_lookup_json('{"values":["x"]}', "{}"), error => canonRefusal(error) === "invalid_snapshot");
const sidecarKeys = JSON.stringify({
  registry: canonLookup.registry,
  resolved: canonLookup.mappings.map(row => ({ namespace: "cusip", value: row.input, canonical_id: row.canonical_id, canonical_type: row.canonical_type })),
  unmatched: canonLookup.unresolved.map(row => ({ namespace: "cusip", value: row.input })),
});
const docDigest = "blake3:" + optIn.blake3_hex(bytes(canonCsv));
const ordinalSidecar = optIn.canon_extract_sidecar_json(docDigest, "holdings-tape.v1", sidecarKeys);
assert.ok(!ordinalSidecar.includes("UNKNOWN99"));
assert.ok([...JSON.parse(ordinalSidecar).resolved, ...JSON.parse(ordinalSidecar).unmatched].every(row => !("value" in row)));
assert.equal(JSON.parse(ordinalSidecar).redaction.mode, "ordinal");
assert.deepEqual(JSON.parse(ordinalSidecar).resolved.map(row => row.canonical_id), ["US0378331005", "US5949181045"]);
const hmacKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const hmacSidecar = optIn.canon_extract_sidecar_json(docDigest, "holdings-tape.v1", sidecarKeys,
  JSON.stringify({ mode: "hmac", key_hex: hmacKey, key_id: "k1" }));
assert.ok(!hmacSidecar.includes("UNKNOWN99") && !hmacSidecar.includes(hmacKey));
assert.ok(JSON.parse(hmacSidecar).unmatched.every(row => row.token.length === 64 && !("value" in row)));
assert.throws(() => optIn.canon_extract_sidecar_json("tape.csv", "t.v1", sidecarKeys),
  error => canonRefusal(error) === "invalid_doc_digest");
if (process.env.CANON_BIN) {
  const cwd = await mkdtemp(join(tmpdir(), "cmdrvl-canon-"));
  await mkdir(join(cwd, "registry"));
  for (const name of ["registry.json", "cusip-to-isin.json", "cusip-to-ticker.json"]) {
    await writeFile(join(cwd, "registry", name), await readFile(new URL("registry/" + name, canonFixtures)));
  }
  await writeFile(join(cwd, "partial.csv"), canonCsv);
  await writeFile(join(cwd, "header_only.csv"), "cusip,balance\n");
  const exported = native("CANON_BIN", ["registry", "export", "--format", "lookup-snapshot",
    "--registry", "registry", "--out", "snapshot.json", "--emit", "json"], cwd);
  assert.equal(exported.status, 0, exported.stderr + exported.stdout);
  const nativeSnapshot = await readFile(join(cwd, "snapshot.json"), "utf8");
  assert.deepEqual(JSON.parse(nativeSnapshot), JSON.parse(canonSnapshot));
  const cli = native("CANON_BIN", ["partial.csv", "--registry", "registry", "--column", "cusip",
    "--explicit", "--plain-json-values"], cwd);
  assert.equal(cli.status, 1, cli.stderr + cli.stdout);
  const cliReport = JSON.parse(cli.stdout);
  const wasmReport = JSON.parse(optIn.canon_lookup_json(JSON.stringify({ values: canonValues }), nativeSnapshot));
  assert.deepEqual(wasmReport.summary, cliReport.summary);
  assert.deepEqual(wasmReport.mappings, cliReport.mappings);
  assert.deepEqual(wasmReport.unresolved, cliReport.unresolved);
  assert.equal(wasmReport.registry.id, cliReport.registry.id);
  assert.equal(wasmReport.registry.version, cliReport.registry.version);
  const empty = native("CANON_BIN", ["header_only.csv", "--registry", "registry", "--column", "cusip",
    "--explicit", "--plain-json-values"], cwd);
  assert.equal(empty.status, 2, empty.stderr + empty.stdout);
  const emptyRefusal = JSON.parse(empty.stdout).refusal;
  assert.equal(emptyRefusal.code, "E_EMPTY_INPUT");
  assert.throws(() => optIn.canon_lookup_json('{"values":[]}', nativeSnapshot),
    error => JSON.parse(String(error)).refusal.message === emptyRefusal.message);
  console.log("[PASS] Canon WASM lookup matches the released CLI's snapshot export and lookup");
}
console.log("[PASS] real WASM Canon normalize, lookup and zero-retention sidecars with planted negatives");

for (const [directory, expectedTools] of [
  ["pkg-minimal", ["sha256", "blake3"]],
  ["pkg-slim", ["verify-ground", "redline", "pack", "sha256", "blake3"]],
  ["pkg", ["verify-ground", "redline", "pack", "coverage", "profile", "shape", "rvl", "benchmark", "decoding", "lock", "sha256", "blake3"]],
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
  assert.equal(typeof browser.coverage_evaluate_json === "function", expectedTools.includes("coverage"));
  assert.equal(typeof browser.profile_inspect_bytes === "function", expectedTools.includes("profile"));
  assert.equal(typeof browser.shape_evaluate === "function", expectedTools.includes("shape"));
  assert.equal(typeof browser.rvl_compare === "function", expectedTools.includes("rvl"));
  assert.equal(typeof browser.benchmark_evaluate_json === "function", expectedTools.includes("benchmark"));
  assert.equal(typeof browser.decoding_converge_json === "function", expectedTools.includes("decoding"));
  assert.equal(typeof browser.lock_create_json === "function", expectedTools.includes("lock"));
  assert.equal(typeof browser.assess_evaluate_json === "function", expectedTools.includes("assess"));
  assert.equal(typeof browser.canon_lookup_json === "function", expectedTools.includes("canon"));
  assert.equal(build.features.includes("full"), directory === "pkg");
}
console.log("[PASS] minimal, slim, and full WASM advertise their actual exports");
