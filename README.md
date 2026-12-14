# @cmdrvl/web

**Deterministic Rust verification in any browser tab. Zero server, zero file uploads, shared Rust core with the CLI.**

`@cmdrvl/web` brings [CMD+RVL](https://github.com/cmdrvl)'s Rust verification engines (`verify ground`, `redline`, `pack`, `coverage`, `profile`, `SHA-256`, `BLAKE3`) directly into static websites, interactive research, internal tools, and **Claude Artifacts** via serial `wasm32-unknown-unknown` WebAssembly.

> **Try it offline right now:** Browse all 14 pure data & evidence tool demos with copy-ready Claude Artifact prompts — including live compiled Rust WASM on `redline`, `verify`, `hash`, `pack`, `lock`, `coverage`, and `profile` — plus the full 17-tool CLI directory at **[cmdrvl.com/tools/](https://cmdrvl.com/tools/)**. Zero server, zero uploads, works with Wi-Fi off.

---

## What You Can Build With Web Mode

- **Claude Artifacts and user-built AI apps backed by approved verification:** Let analysts or LLMs generate custom React views, deal trackers, or Claude Artifacts for every task while routing every quote check, numeric scale check, hash, and redline through one auditable, `#![forbid(unsafe_code)]`, zero-network Rust binary instead of LLM-written validation logic.
- **Self-verifying research, SEC notes, and memos:** Pair a static webpage or embedded evidence bundle with `@cmdrvl/web`'s verification functions so readers can check cited quotes, numeric scales, and `lock.v0` source hashes locally in their browser—even with Wi-Fi turned off.
- **Confidential document redlining with zero server uploads:** Drop two private contracts, loan amendments, or filing drafts into a browser tab and immediately separate real numeric and clause changes from CSS/reformatting noise without sending a single byte to an API or LLM.
- **Zero-IT-friction internal tools that run anywhere:** Host as plain static files on GitHub Pages, S3, Cloudflare Pages, Vercel, or localhost. Runs on locked-down corporate laptops, Desktop Safari, and iPhone Safari with no backend, no install, and no special server headers.
- **Crowdsource your company brain without centralizing files *(roadmap)*:** With `profile` in the `@cmdrvl/web` bundles and `canon` and `assess` as opt-in builds, and as `fingerprint` finishes wiring in, browser tools can capture canonical key mappings and policy decisions today, and structural document templates next, via explicit, opt-in metadata sidecars while raw files never leave the user's tab.

---

## Why Run CMD+RVL in the Browser?

Most browser verification tools either upload files to a backend API or reimplement fragile checking logic in JavaScript. `@cmdrvl/web` avoids both:

| Capability | What it gives you |
|---|---|
| **Zero-upload privacy** | Sensitive filings, contracts, and exports stay in browser memory. Turn off Wi-Fi and verification still passes. |
| **Shared Rust core with the CLI** | Compiles `#![forbid(unsafe_code)]` [`verify-engine`](https://github.com/cmdrvl/verify) and [`redline`](https://github.com/cmdrvl/redline) (`default-features = false`) directly. One codebase, one `verify.report.v1` / `redline.report.v1` JSON schema, zero filesystem/clock/network dependencies. (Note: `lock.v0` verification is optional in the browser API for ad-hoc drag-and-drop checks, whereas CLI `verify ground` requires `--lock`.) |
| **Zero-header deployment anywhere** | Serial `wasm32-unknown-unknown` with no threads or `SharedArrayBuffer`. Requires no COOP/COEP headers; runs on GitHub Pages, Cloudflare Pages, Vercel, S3, Desktop Safari, and iPhone Safari. |
| **Reader-verified publishing** | Embed an evidence bundle alongside an article or report so readers verify every quote span, numeric scale, and `lock.v0` hash locally, or drop their own copy of the source document to prove nothing was altered. |
| **Approved-kernel pattern for AI-generated UIs** | Audit the verification engine once and let users or LLMs generate disposable UIs on top of it. |

---

## Web (WASM) vs. CLI: Which Should You Use?

Both run the same Rust engines. Choose based on where your files live and who is driving the workflow:

| Need | Use `@cmdrvl/web` (Browser WASM) | Use [CMD+RVL CLI](https://github.com/cmdrvl) |
|---|---|---|
| Interactive web apps, static docs, Claude Artifacts, zero-install review | **Best fit** | Requires local binary install |
| Drag-and-drop verification for non-technical users on locked-down machines | **Best fit** | Requires terminal access |
| Multi-file pipelines, 100 MB+ datasets, CI gates, offline `pack` sealing | Serial single-tab memory limits | **Best fit** (`brew install cmdrvl/tap/...`) |
| AI coding agents working over local repos (`veil`, `airlock`, `twinning`) | Browser sandbox has no local FS/sockets | **Best fit** |

---

## Quick Example

Install the typed ESM package from the GitHub release.

```bash
npm install https://github.com/cmdrvl/web/releases/download/v0.5.1/cmdrvl-web-0.5.1.tgz
```

```js
import init, {
  verify_ground_json,
  redline_compare,
  sha256_hex,
} from "@cmdrvl/web";

await init();

// 1. Verify verbatim quotes, numeric scales, and lock.v0 byte integrity
const docBytes = new TextEncoder().encode(
  "As of September 30, 2026, cash totaled US$41.2 million and the notes were in default."
);
const lockJson = JSON.stringify({
  version: "lock.v0",
  members: [{ path: "q3.txt", bytes_hash: `sha256:${sha256_hex(docBytes)}` }],
});
const claims = [
  {
    claim_id: "cash_sep30",
    source: "q3",
    quote: "cash totaled US$41.2 million",
    value: 41.2,
    scale: "millions",
    unit: "USD",
  },
  {
    claim_id: "default_status",
    source: "q3",
    quote: "the notes were in default",
  },
]
  .map((c) => JSON.stringify(c))
  .join("\n");

const report = JSON.parse(
  verify_ground_json(claims, "q3", "q3.txt", docBytes, lockJson)
);
console.log(report.outcome); // "PASS"
// Changing even 1 byte in docBytes throws a deterministic lock drift error.

// 2. Semantic prose/HTML redline with exact original [start, end) byte spans
const oldBytes = new TextEncoder().encode(
  "Order for 1,152 servers totaling $533.9 million."
);
const newBytes = new TextEncoder().encode(
  "Order for 512 servers totaling $255.5 million."
);
const diff = JSON.parse(redline_compare(oldBytes, newBytes, "whitespace", true));
console.log(diff.outcome); // "CHANGES_FOUND"
console.log(diff.summary.semantic_hunks); // >= 1 (separates numeric/text edits from formatting noise)
```

---

## Grounding: claims, sources and locks

`verify_ground_json` and `verify_ground_multi_json` read the same claims as the
`verify ground` CLI. The machine-readable form is
[`verify.claims.v1.schema.json`](https://github.com/cmdrvl/verify/blob/b2b2630e0a372bf2d339e72a98f8e998acaae1a3/schemas/verify.claims.v1.schema.json),
at the `verify` commit this release is built from.

### Claims (`claimsJsonl`)

One JSON object per line. Blank lines are ignored.

| Field | Required | Meaning |
|---|---|---|
| `claim_id` | yes | Names the claim in the report. Unique within the call. |
| `source` | yes | The `sourceName` argument, or the `name` of a `sourcesJson` entry. |
| `quote` | yes | Text the document shows, as whole words and whole numbers. Without `byte_span` it must occur exactly once. |
| `byte_span` | no | `{ "start": N, "end": M }`, a half-open range of **bytes** in the source. These are not JavaScript string indices, which differ after any non-ASCII character. |
| `value` | with `scale` | The claimed number, as a JSON number (not a string). A numeric quote must hold exactly one number. |
| `scale` | with `value` | `units`, `thousands`, `millions`, `billions`, `trillions`, `percent` or `bps`, or an alias listed in the schema. |
| `unit` | no | Only with `value` and `scale`: for example `USD`, `$` or `percent`. The document must state it on the number; a bare `$` does not establish `USD`. |
| `sign_convention` | no | `strict` (default) or `accounting_parens`, which reads `(12)` as -12. Quote both parentheses. |
| `allow_spaced_minus` | no | `true` accepts a minus sign separated from its number by a space. |

### Sources and locks

`sourcesJson` is an array. Each entry needs `name`, `path`, and one of `text`
or `bytes_base64`:

```json
[{ "name": "q3", "path": "q3.txt", "text": "Cash totaled US$41.2 million." }]
```

`lockJson` is optional here (the CLI requires a lock). Its members are matched
to a source by `path` (or its file name), not by `name`:
`{ "version": "lock.v0", "members": [{ "path": "q3.txt", "bytes_hash": "sha256:..." }] }`.

### Failed claims and thrown errors

A claim the document does not support is a report with `outcome: "FAIL"`. A
problem with the call **throws a string and produces no report**, so no claim in
the batch is judged: invalid or empty claims, a repeated `claim_id`, an unknown
`source`, a quote that occurs more than once without `byte_span`, a `byte_span`
outside the document, a lock that does not cover a source, or bytes that differ
from the lock.

### CSV sources

Sources are read as text, not parsed as CSV. In `revenue,1200,3400` the comma
reads as a digit separator, so neither `1200` nor `3400` can be grounded, even
with `byte_span`; the claim fails with `E_QUOTE_NOT_FOUND`. Numbers separated by
a comma and a space, by tabs, or written as quoted cells (`"1,200","3,400"`) are
read separately. A `PASS` against a reformatted copy shows that the number is in
the copy, not in the original file: keep both files and record how one was made
from the other.

---

## Exported API

All WASM functions use a coarse bytes-in / JSON-out protocol to minimize JS-WASM boundary overhead:

| Function | Signature | What it returns |
|---|---|---|
| `verify_ground_json` | `(claimsJsonl, sourceName, sourcePath, sourceBytes, lockJson?)` | Standard `verify.report.v1` JSON checking quote spans, numeric values and scales, and optional `lock.v0` SHA-256/BLAKE3 hashes against raw document bytes. |
| `verify_ground_multi_json` | `(claimsJsonl, sourcesJson, lockJson?)` | Same `verify.report.v1` check across multiple named sources (`{ name, path, text \| bytes_base64 }[]`) in a single JS-to-WASM call. |
| `redline_compare` | `(oldBytes, newBytes, mode, explicit)` | Standard `redline.report.v1` JSON diffing raw text or HTML (`auto` \| `raw` \| `whitespace` \| `html-text`), reporting exact original `[start, end)` byte spans and separating `numeric_changed`, `clause_added`, `clause_removed`, `text_modified`, and `formatting_only`. Set `explicit = false` for redacted zero-retention output. |
| `sha256_hex` | `(bytes)` | Lowercase hex SHA-256 digest of raw `Uint8Array` bytes. |
| `blake3_hex` | `(bytes)` | Lowercase hex BLAKE3 digest of raw `Uint8Array` bytes. |
| `engine_info` | `()` | JSON metadata reporting package name, crate version, compiled tools and Cargo features. |
| `pack_verify_tar` | `(tarBytes)` | Native `pack.verify.v0` report for an archive. |
| `pack_verify_manifest` | `(manifestBytes, membersJson, expectedId?)` | Native verification report for a manifest and its complete set of loose files, with an optional trusted ID. |
| `pack_seal_tar` | `(membersJson, createdRfc3339, note?)` | Deterministic, uncompressed Pack tar bytes. |
| `pack_render` | `(manifestBytes, membersJson, format)` | Verified redacted audit dossier in `md` or `html`. |
| `pack_brief` | `(manifestBytes, membersJson, optionsJson?)` | `pack.brief.v0` JSON containing verified Markdown, with optional `training`, `max_rows`, and `max_chars`. |
| `coverage_evaluate_json` | `(tableBytes, specYamlOrJson, universesJson?, optionsJson?)` | Native `coverage.report.v0` JSON, including refusals, exact mass, roster coverage and sample adequacy. |
| `profile_inspect_bytes` | `(tableBytes, explicit, source?)` | Profile schema and column statistics. With `explicit = false`, names and examples remain redacted. |
| `profile_slice_bytes` | `(tableBytes, preambleSkip, explicit, source?)` | Profile slice metadata. With `explicit = true`, includes the sliced text in `slice_csv`. |
| `profile_draft_bytes` | `(tableBytes, source?)` | A draft Profile JSON document containing the table's column names. |
| `profile_evolve_json` | `(frozenProfileYamlOrJson, csvBytes)` | A draft Profile JSON document evolved against the new CSV headers. |
| `shape_evaluate` | `(oldBytes, newBytes, optionsJson?)` | Native `shape.v0` structural comparison with schema, type, and key checks. |
| `rvl_compare` | `(oldBytes, newBytes, optionsJson?)` | Native `rvl.v0` numeric Pareto or non-numeric comparison. |
| `benchmark_evaluate_json` | `(candidateBytes, goldBytes, optionsJson)` | Native `benchmark.v0` score of a CSV or JSONL candidate against gold assertion JSONL, with accuracy and coverage reported separately. |
| `decoding_converge_json` | `(claimsBytes, policyBytes)` | Native `convergence.v0` report for `claim.v0` JSONL under a caller-supplied JSON policy. Claims sharing one known origin do not corroborate each other. |
| `lock_create_json` | `(membersJson, optionsJson)` | Deterministic, self-hashed `lock.v0` JSON for the supplied members. |
| `lock_verify_json` | `(lockJson, membersJson, optionsJson?)` | Native `lock verify --json` report: `VERIFY_OK` or `VERIFY_FAILED` with `MISSING`, `SIZE_MISMATCH`, `HASH_MISMATCH` or `EXTRA_MEMBER` failures, or a refusal. |
| `assess_evaluate_json` | `(artifactsJson, policyBytes, policyPath?)` | Native `assess.v0` decision (`PROCEED`, `PROCEED_WITH_RISK`, `ESCALATE`, `BLOCK`) or refusal for an evidence bundle under a policy, byte-identical to `assess ... --json`. |
| `canon_normalize_json` | `(requestJson)` | Checks and canonicalizes CIK, LEI, CUSIP, ISIN and ticker keys, and normalizes names. A failed check digit is reported, never repaired. |
| `canon_lookup_json` | `(requestJson, snapshotJson)` | Exact lookup against a registry snapshot from `canon registry export --format lookup-snapshot`, with the CLI's mappings, unresolved rows and summary. |
| `canon_extract_sidecar_json` | `(docDigest, fingerprintId, keysJson, redactionJson?)` | A `canon.key_observation_sidecar.v1`: which keys a document carried and what they resolved to, without the document. |

Benchmark options require `key` (a column name, comma-separated names, or an
ordered array). Optional fields are `format` (`csv` or `jsonl`, inferred from
`candidate_label`, default `csv`), `candidate_label` (default
`candidate.csv`), `assertion_label` (default `gold.jsonl`) and `explicit`
(default false, which keeps entity keys and values ordinal-redacted). Input
refusals are `REFUSAL` reports carrying the native code. Unknown options throw
`E_PROFILE_INVALID`. Lockfile checks need the CLI.

Decoding takes the same JSON policy file as `decoding archaeology --policy`.
Invalid claims or policies throw `{ code, message }` with `E_CLAIM_INVALID` or
`E_POLICY_INVALID`.

Lock members use the same `{ path, text | bytes_base64 }` list as Pack.
`lock_create_json` requires `created`, a UTC RFC 3339 timestamp, so output
never depends on a clock. It also accepts `algorithm` (`sha256` default, or
`blake3`), `dataset_id`, `as_of` and `note`. `lock_verify_json` accepts
`{ "closed_set": true }` to report supplied files the lock does not declare.
Creation refusals throw the native refusal JSON.

Assess exists only in a build with the `assess` feature. Each artifact is
`{ path, text, role? }`: `path` is its name in `epistemic_basis`, `text` its
exact JSON, and `role` binds it like `--bind ROLE=PATH` (list positional
artifacts first). `policyBytes` is the policy YAML; its SHA-256 is the policy
hash. `policyPath` (default `policy.yaml`) names it in parse refusals.
Refusals are returned as `assess.v0` reports, not thrown. The CLI's exit code
follows the band: 0 for `PROCEED` and `PROCEED_WITH_RISK`, 1 `ESCALATE`, 3
`BLOCK`, 2 refusal. Policy lookup by id and the witness ledger stay CLI-only.

Canon functions exist only in a build with the `canon` feature. Canon lookup takes `{ "values": [...] }` or `{ "rows": [...], "column" }`.
A sidecar's `docDigest` is `blake3:<hex>` or `sha256:<hex>` of the document
bytes, never a file name. With no `redactionJson` the sidecar is `ordinal`:
it writes canonical ids, namespaces, counts and ordinals, and no key value or
unsalted digest. `{ "mode": "hmac", "key_hex", "key_id" }` writes
HMAC-SHA256 tokens under your key (at least 16 bytes), so the same key links
across documents only for holders of that key. `{ "mode": "plain" }` writes
key values and must be asked for by name. Refusals throw
`{ outcome: "refusal", refusal: { code, message } }`.

Shape and RVL accept CSV and TSV bytes. For Shape, `key_columns` takes an
ordered array and `min_coverage` takes a ratio from 0 to 1. For RVL, `key`
names one column and `key_mode` is `exact` or `overlap`. Pass `threshold`
and `tolerance` as decimal strings to preserve exact boundary decisions.
RVL also accepts `non_numeric`, `exhaustive`, `audit_fields`, and
`max_audit_changes`. Both accept `old_name`, `new_name`, `explicit`
(defaults to false), and an optional ASCII `delimiter` byte. Input refusals
are JSON reports. Invalid options throw a JSON string with `E_BAD_OPTIONS`.

Coverage accepts CSV and TSV bytes, with `source` selecting the label and
format (defaults to `observed.csv`). A roster is `{ name, source?, text }` or
`{ name, source?, bytes_base64 }`. Its source defaults to `<name>.csv`.
Use identical labels and input bytes for byte-for-byte native CLI comparisons.
The optional JSON overrides are `source`, `declared_total` (an exact decimal
string), `key` (a name or ordered array), `value`, `weight`, `origin`,
`stratify_by`, `canon_status`, and `allow_unknown_universe`. Changing
`allow_unknown_universe` requires an existing `thresholds.universe` section
and the report hashes the effective spec.

Profile inspect, slice, and draft accept CSV and TSV. Supply a source label
ending in `.tsv` for tab-delimited bytes. Profile refusals throw a JSON string
with the upstream error code. Draft and evolve explicitly produce column
names for local editing.

Pack member lists are JSON arrays with `path` and exactly one of `text` or standard
`bytes_base64` per file. Supply the actual available file set so missing and
undeclared files can be detected. Use native `pack.v0` manifests, including for
loose files fetched by a website. The verify APIs return Pack’s report outcomes.
Invalid binding arguments and render, brief, or seal refusals throw a JSON refusal string.

For browser sandboxes that block WebAssembly fetches, download
`cmdrvl-web.inline.js` from the release or import `@cmdrvl/web/inline` from the
installed package. Call `initInline()` before using its exports. It initializes
from embedded bytes and works with `connect-src 'none'` when Wasm compilation
is permitted by the sandbox.

---

## Architecture

```text
  Browser Page / Internal Tool / Claude Artifact
       |
       |  raw Uint8Array bytes + JSONL/JSON inputs (coarse boundary)
       v
  +----------------------------------------------------------+
  |  @cmdrvl/web (serial wasm32-unknown-unknown, safe Rust)  |
  |    verify-engine  (quote spans, numeric scale, lock.v0)  |
  |    redline        (HTML/prose semantic byte-span diff)   |
  |    sha2 / blake3  (client-side byte identity)            |
  |                                                          |
  |  Zero filesystem · Zero clock · Zero network             |
  +----------------------------------------------------------+
       |
       |  verify.report.v1 / redline.report.v1 JSON
       v
  Inline badges, source-excerpt drawers, or offline receipts
```

---

## Live Today vs. Roadmap

| Status | Modules |
|---|---|
| **Live today** | Grounding, redline, SHA-256, BLAKE3, Pack, Coverage, Profile, Shape, RVL, Benchmark, Decoding, and Lock in the GitHub release bundles. Canon and Assess as opt-in `canon` and `assess` build features. |
| **In progress** | Verify tabular rules, client-side boundary scanning, Fingerprint template extraction, and npm-registry distribution. |

---

## Build & Test Locally

```bash
rustup target add wasm32-unknown-unknown
cargo test
wasm-pack build --target web --release --out-dir pkg -- --locked --no-default-features --features wasm,full
```

Native `cargo test` exercises the exact same core functions (`verify_ground_single`, `verify_ground_multi`, `redline_compare_core`, `sha256_hex_core`, `blake3_hex_core`) compiled into the `.wasm` binary.

Hashing and `engine_info` are always available. Default features add
`verify-ground` and `redline`. Add `pack`, `coverage`, or `profile` for those
bindings, `benchmark`, `decoding` or `lock` for those engines, or `full` for all
of those. `canon` and `assess` are opt-in and not part of `full` or the release
bundles, which each would push past their size budget: build them with
`--features wasm,canon,assess`, or add them to `full` for a custom bundle. `wasm` enables JavaScript
bindings independently. A hashing-only build uses `--no-default-features --features wasm`.
Use `@cmdrvl/web/slim` for grounding, redline, hashing and Pack. Its WASM
retains the 352 KiB gzipped budget. The default import and `/inline` include
Coverage, Profile, Shape, RVL, Benchmark, Decoding, and Lock, with a
1,856 KiB gzipped budget. Use
`tabular-diff` with `wasm` for a custom build containing both comparison engines.

---

## Interactive Browser Demos & Claude Artifact Prompts

Try 14 pure data and evidence tools offline in your browser at **[cmdrvl.com/tools/](https://cmdrvl.com/tools/)**. Each page includes a 4-step interactive walkthrough and a copy-ready Claude Artifact prompt:

| Tool | Interactive demo & Artifact prompt | `@cmdrvl/web` WASM status |
|---|---|---|
| **[redline](https://github.com/cmdrvl/redline)** | [cmdrvl.com/tools/redline/](https://cmdrvl.com/tools/redline/) | **Live Rust WASM on site** (`redline_compare`) |
| **[verify](https://github.com/cmdrvl/verify)** | [cmdrvl.com/tools/verify/](https://cmdrvl.com/tools/verify/) | **Live Rust WASM on site** (`verify_ground_json`, `verify_ground_multi_json`) |
| **[hashbytes (`hash`)](https://github.com/cmdrvl/hash)** | [cmdrvl.com/tools/hash/](https://cmdrvl.com/tools/hash/) | **Live Rust WASM on site** (`sha256_hex`, `blake3_hex`) |
| **[pack](https://github.com/cmdrvl/pack)** | [cmdrvl.com/tools/pack/](https://cmdrvl.com/tools/pack/) | **Live Rust WASM on site** (`pack_seal_tar`, `pack_verify_manifest`, `pack_brief`) |
| **[lock](https://github.com/cmdrvl/lock)** | [cmdrvl.com/tools/lock/](https://cmdrvl.com/tools/lock/) | **Live Rust WASM SHA-256 on site** (`sha256_hex` + `lock.v0`); native Lock in the package (`lock_create_json`, `lock_verify_json`) |
| **[coverage](https://github.com/cmdrvl/coverage)** | [cmdrvl.com/tools/coverage/](https://cmdrvl.com/tools/coverage/) | **Live Rust WASM on site** (`coverage_evaluate_json`) |
| **[rvl](https://github.com/cmdrvl/rvl)** | [cmdrvl.com/tools/rvl/](https://cmdrvl.com/tools/rvl/) | Available in the package (`rvl_compare`) |
| **[shape](https://github.com/cmdrvl/shape)** | [cmdrvl.com/tools/shape/](https://cmdrvl.com/tools/shape/) | Available in the package (`shape_evaluate`) |
| **[profile](https://github.com/cmdrvl/profile)** | [cmdrvl.com/tools/profile/](https://cmdrvl.com/tools/profile/) | **Live Rust WASM on site** (`profile_inspect_bytes`, `profile_slice_bytes`, `profile_draft_bytes`, `profile_evolve_json`) |
| **[fingerprint](https://github.com/cmdrvl/fingerprint)** | [cmdrvl.com/tools/fingerprint/](https://cmdrvl.com/tools/fingerprint/) | Browser walkthrough + Artifact prompt (`fingerprint` WASM in progress) |
| **[canon](https://github.com/cmdrvl/canon)** | [cmdrvl.com/tools/canon/](https://cmdrvl.com/tools/canon/) | Opt-in `canon` build feature (`canon_normalize_json`, `canon_lookup_json`, `canon_extract_sidecar_json`); not in the release bundles |
| **[benchmark](https://github.com/cmdrvl/benchmark)** | [cmdrvl.com/tools/benchmark/](https://cmdrvl.com/tools/benchmark/) | Available in the package (`benchmark_evaluate_json`) |
| **[assess](https://github.com/cmdrvl/assess)** | [cmdrvl.com/tools/assess/](https://cmdrvl.com/tools/assess/) | Opt-in `assess` build feature (`assess_evaluate_json`); not in the release bundles |
| **[decoding](https://github.com/cmdrvl/decoding)** | [cmdrvl.com/tools/decoding/](https://cmdrvl.com/tools/decoding/) | Available in the package (`decoding_converge_json`) |

Local OS and workstation boundary tools ([`veil`](https://cmdrvl.com/tools/veil/), [`airlock`](https://cmdrvl.com/tools/airlock/), [`vacuum`](https://cmdrvl.com/tools/vacuum/), and [`twinning`](https://cmdrvl.com/tools/twinning/)) stay native CLI tools — they have interactive browser simulators/guides on `cmdrvl.com/tools/`, not `@cmdrvl/web` WASM or Claude Artifact prompts.

---

## Claude Artifact Prompt

See [`examples/claude-artifact-prompt.md`](./examples/claude-artifact-prompt.md) for a copy-paste prompt that builds an interactive Grammarly-style inline SEC/financial verifier Artifact backed by this engine's verification contract. For the full CMD+RVL toolchain guide and CLI usage, see the [Agent Operator Guide (`AGENT_PROMPT.md`)](https://github.com/cmdrvl/.github/blob/main/profile/AGENT_PROMPT.md).

---

## Honest Limitations

- **Single-threaded in browser memory:** Serial WASM avoids COOP/COEP deployment friction, but very large files (100 MB+ datasets or multi-gigabyte directories) belong on the native [CMD+RVL CLI](https://github.com/cmdrvl).
- **Grounded numbers and named units:** Keep the quote tight around the claimed amount. A bare `$` does not establish a named currency such as `USD`. The browser package uses the [verify 0.10.2](https://github.com/cmdrvl/verify/releases/tag/v0.10.2) grounding engine.
- **No filesystem or network access by design:** Callers pass `Uint8Array` bytes from `<input type="file">`, drag-and-drop, or embedded JSON; the WASM module never makes network requests or reads disk paths.
- **Distribution:** Download the package tarball or inline module from [GitHub Releases](https://github.com/cmdrvl/web/releases). GitHub publishes SHA-256 checksums with a build attestation.

---
## Live Examples & Hosted Companions

- **Interactive essay (try turning off Wi-Fi):** [AI Needs More Structure](https://cmdrvl.com/blog/ai-needs-more-structure/) embeds `@cmdrvl/web` directly in the article to test three-scope policy gates, Digital Realty's 1,000x iXBRL `scale="0"` redline, and six-month memo + SVG chart tamper detection offline.
- **Live browser-verified spine pack:** [SEC Form ABS-15G Issuance Filings](https://cmdrvl.com/stats/abs-15g-issuance-filings/) verifies all 92 November 2026 filings and signed `chart.svg` locally in WASM alongside replayable `compute.js`.
- **Hosted data & MCP servers:** `@cmdrvl/web` handles offline browser verification; when a workflow also needs upstream SEC filings, warehouse tables, or provider lineage, pair it with free [**Receipts MCP**](https://cmdrvl.com/tools/receipts/), keyed [**EDGAR**](https://cmdrvl.com/tools/edgar/) / [**Evidence**](https://cmdrvl.com/tools/evidence/) / [**Data**](https://cmdrvl.com/tools/data/) MCPs ([full catalog](https://cmdrvl.com/mcp-servers/)), or the [**x402 Evidence Pack API**](https://cmdrvl.com/x402/).

---

## License

MIT
