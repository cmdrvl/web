# @cmdrvl/web

Browser WebAssembly bindings for **CMD+RVL** deterministic document verification (`verify ground`, `redline`, `SHA-256`, `BLAKE3`) — designed for static websites, interactive financial research posts, and **Claude Artifacts**.

- **Zero server / zero upload:** Every quote span, numeric scale check, `lock.v0` hash check, and prose/HTML `redline` diff executes locally in the reader's browser tab.
- **Same Rust code as the CLI:** Wraps [`cmdrvl/verify`](https://github.com/cmdrvl/verify) (`verify-engine`) and [`cmdrvl/redline`](https://github.com/cmdrvl/redline) (`default-features = false`) directly — zero filesystem, clock, or network dependencies.
- **Serial `wasm32-unknown-unknown`:** No `SharedArrayBuffer` or COOP/COEP headers required; works on Cloudflare Pages, Vercel, GitHub Pages, Desktop Safari, and iPhone Safari.

## Exported Functions

| Function | Purpose |
|---|---|
| `verify_ground_json(claimsJsonl, sourceName, sourcePath, sourceBytes, lockJson?)` | Verify quotes, byte spans, numeric scales/units, and optional `lock.v0` SHA-256/BLAKE3 hashes against raw document bytes. Returns standard `verify.report.v1` JSON. |
| `verify_ground_multi_json(claimsJsonl, sourcesJson, lockJson?)` | Ground claims across multiple documents in a single coarse JS→WASM call. |
| `redline_compare(oldBytes, newBytes, mode, explicit)` | Deterministic diff (`auto` \| `raw` \| `whitespace` \| `html-text`) reporting exact original byte spans and semantic vs. formatting hunks (`redline.report.v1`). |
| `sha256_hex(bytes)` / `blake3_hex(bytes)` | Fast client-side hashing for drag-and-drop independent source checks. |
| `engine_info()` | Runtime introspection JSON. |

## Build Locally

```bash
rustup target add wasm32-unknown-unknown
cargo test
wasm-pack build --target web --release --out-dir pkg -- --features wasm
```

## Browser Quickstart

```js
import init, {
  verify_ground_json,
  redline_compare,
  sha256_hex,
} from "./pkg/cmdrvl_web.js";

await init();

const docBytes = new TextEncoder().encode(
  "As of September 30, 2026, cash totaled $41.2 million."
);
const claims = JSON.stringify({
  claim_id: "cash_sep30",
  source: "q3",
  quote: "cash totaled $41.2 million",
  value: 41.2,
  scale: "millions",
  unit: "USD",
});

const report = JSON.parse(
  verify_ground_json(claims, "q3", "q3.txt", docBytes, null)
);
console.log(report.outcome); // "PASS"
```

## Claude Artifact Prompt

See [`examples/claude-artifact-prompt.md`](./examples/claude-artifact-prompt.md) for a ready-to-paste prompt that builds an interactive Grammarly-style inline SEC verifier Artifact.

## License

MIT
