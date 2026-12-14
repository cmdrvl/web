#![forbid(unsafe_code)]

//! Browser WebAssembly and portable Rust bindings for CMD+RVL deterministic
//! document verification (`verify ground`, `redline`, `SHA-256`, `BLAKE3`).
//!
//! One code path serves native tests and `wasm32-unknown-unknown` with zero
//! filesystem, clock, or network dependencies.

use sha2::{Digest, Sha256};
#[cfg(feature = "verify-ground")]
use verify_engine::grounding::{self, GroundingDocument};
#[cfg(feature = "verify-ground")]
use {serde::Deserialize, std::collections::BTreeMap};

#[cfg(feature = "assess")]
pub mod assess_api;
#[cfg(feature = "benchmark")]
pub mod benchmark_api;
#[cfg(feature = "canon")]
pub mod canon_api;
#[cfg(feature = "coverage")]
pub mod coverage_api;
#[cfg(feature = "decoding")]
pub mod decoding_api;
#[cfg(feature = "lock")]
pub mod lock_api;
#[cfg(feature = "pack")]
pub mod pack_api;
#[cfg(feature = "profile")]
pub mod profile_api;
#[cfg(feature = "tabular-diff")]
pub mod tabular_diff;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[cfg(feature = "verify-ground")]
#[derive(Debug, Deserialize)]
pub struct SourceEntry {
    pub name: String,
    pub path: String,
    /// Provide either plain UTF-8 `text` or `bytes_base64`.
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub bytes_base64: Option<String>,
}

/// Compute lowercase hex SHA-256 over raw bytes.
pub fn sha256_hex_core(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute lowercase hex BLAKE3 over raw bytes.
pub fn blake3_hex_core(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[cfg(any(
    feature = "verify-ground",
    feature = "pack",
    feature = "coverage",
    feature = "lock"
))]
fn decode_file_bytes(encoded: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let mut bytes = Vec::new();
    base64::Engine::decode_vec(
        &base64::engine::general_purpose::STANDARD,
        encoded,
        &mut bytes,
    )?;
    Ok(bytes)
}

/// Ground JSONL claims against one in-memory document (plus optional `lock.v0` JSON).
#[cfg(feature = "verify-ground")]
pub fn verify_ground_single(
    claims_jsonl: &str,
    source_name: &str,
    source_path: &str,
    source_bytes: &[u8],
    lock_json: Option<&str>,
) -> Result<String, String> {
    let claims = grounding::parse_claims_jsonl(claims_jsonl.as_bytes())
        .map_err(|e| format!("parse_claims_jsonl: {e}"))?;
    let mut docs = BTreeMap::new();
    docs.insert(
        source_name.to_owned(),
        GroundingDocument::new(source_path, source_bytes.to_vec()),
    );
    let claims_hash = format!("sha256:{}", sha256_hex_core(claims_jsonl.as_bytes()));
    let lock_results = match lock_json {
        Some(lock_str) if !lock_str.trim().is_empty() => {
            let locks = vec![("lock.json".to_owned(), lock_str.as_bytes().to_vec())];
            Some(grounding::verify_locks(&locks, &docs).map_err(|e| format!("verify_locks: {e}"))?)
        }
        _ => None,
    };
    let report = grounding::evaluate(&claims, &docs, &claims_hash, lock_results.as_ref())
        .map_err(|e| format!("evaluate: {e}"))?;
    serde_json::to_string(&report).map_err(|e| format!("serialize_report: {e}"))
}

/// Ground JSONL claims across multiple in-memory documents in one coarse call.
#[cfg(feature = "verify-ground")]
pub fn verify_ground_multi(
    claims_jsonl: &str,
    sources_json: &str,
    lock_json: Option<&str>,
) -> Result<String, String> {
    let claims = grounding::parse_claims_jsonl(claims_jsonl.as_bytes())
        .map_err(|e| format!("parse_claims_jsonl: {e}"))?;
    let entries: Vec<SourceEntry> =
        serde_json::from_str(sources_json).map_err(|e| format!("parse_sources: {e}"))?;
    let mut docs = BTreeMap::new();
    for entry in entries {
        let bytes = if let Some(b64) = entry.bytes_base64 {
            decode_file_bytes(&b64).map_err(|e| format!("decode_base64({}): {e}", entry.name))?
        } else if let Some(txt) = entry.text {
            txt.into_bytes()
        } else {
            return Err(format!(
                "source '{}' must provide either 'text' or 'bytes_base64'",
                entry.name
            ));
        };
        docs.insert(entry.name, GroundingDocument::new(entry.path, bytes));
    }
    let claims_hash = format!("sha256:{}", sha256_hex_core(claims_jsonl.as_bytes()));
    let lock_results = match lock_json {
        Some(lock_str) if !lock_str.trim().is_empty() => {
            let locks = vec![("lock.json".to_owned(), lock_str.as_bytes().to_vec())];
            Some(grounding::verify_locks(&locks, &docs).map_err(|e| format!("verify_locks: {e}"))?)
        }
        _ => None,
    };
    let report = grounding::evaluate(&claims, &docs, &claims_hash, lock_results.as_ref())
        .map_err(|e| format!("evaluate: {e}"))?;
    serde_json::to_string(&report).map_err(|e| format!("serialize_report: {e}"))
}

/// Deterministic prose/HTML diff reporting exact original byte spans via `redline`.
#[cfg(feature = "redline")]
pub fn redline_compare_core(
    old_bytes: &[u8],
    new_bytes: &[u8],
    mode: &str,
    explicit: bool,
) -> Result<String, String> {
    let mode_choice =
        redline::ModeChoice::parse(mode).map_err(|r| format!("redline mode error: {r:?}"))?;
    let opts = redline::Options {
        mode: mode_choice,
        explicit,
    };
    let old_input = redline::Input {
        bytes: old_bytes,
        path: Some("old"),
    };
    let new_input = redline::Input {
        bytes: new_bytes,
        path: Some("new"),
    };
    let report = redline::compare(old_input, new_input, &opts)
        .map_err(|r| format!("redline refusal: {r:?}"))?;
    serde_json::to_string(&report).map_err(|e| format!("serialize_redline: {e}"))
}

/// Introspection payload describing the compiled engine and capabilities.
pub fn engine_info_core() -> String {
    let tools = [
        #[cfg(feature = "verify-ground")]
        "verify-ground",
        #[cfg(feature = "redline")]
        "redline",
        #[cfg(feature = "pack")]
        "pack",
        #[cfg(feature = "coverage")]
        "coverage",
        #[cfg(feature = "profile")]
        "profile",
        #[cfg(feature = "tabular-diff")]
        "shape",
        #[cfg(feature = "tabular-diff")]
        "rvl",
        #[cfg(feature = "benchmark")]
        "benchmark",
        #[cfg(feature = "decoding")]
        "decoding",
        #[cfg(feature = "lock")]
        "lock",
        #[cfg(feature = "assess")]
        "assess",
        #[cfg(feature = "canon")]
        "canon",
        "sha256",
        "blake3",
    ];
    let features = [
        "core-hash",
        #[cfg(feature = "verify-ground")]
        "verify-ground",
        #[cfg(feature = "redline")]
        "redline",
        #[cfg(feature = "pack")]
        "pack",
        #[cfg(feature = "coverage")]
        "coverage",
        #[cfg(feature = "profile")]
        "profile",
        #[cfg(feature = "tabular-diff")]
        "tabular-diff",
        #[cfg(feature = "benchmark")]
        "benchmark",
        #[cfg(feature = "decoding")]
        "decoding",
        #[cfg(feature = "lock")]
        "lock",
        #[cfg(feature = "assess")]
        "assess",
        #[cfg(feature = "canon")]
        "canon",
        #[cfg(feature = "full")]
        "full",
        #[cfg(feature = "wasm")]
        "wasm",
    ];
    serde_json::json!({
        "package": "@cmdrvl/web",
        "crate": "cmdrvl-web",
        "version": env!("CARGO_PKG_VERSION"),
        "tools": tools,
        "features": features,
        "wasm_clean": true
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// WASM Bindings (coarse bytes-in / JSON-out protocol)
// ---------------------------------------------------------------------------

#[cfg(feature = "wasm")]
#[wasm_bindgen(start)]
pub fn init_wasm() {
    console_error_panic_hook::set_once();
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn engine_info() -> String {
    engine_info_core()
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn sha256_hex(bytes: &[u8]) -> String {
    sha256_hex_core(bytes)
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3_hex_core(bytes)
}

/// Check claims against one source document. Returns `verify.report.v1` JSON.
///
/// `claims_jsonl` holds one JSON object per line. Required: `claim_id` (unique),
/// `source` (equal to `source_name`) and `quote`. Optional: `byte_span`
/// (`{"start":N,"end":M}`, byte offsets), `value` with `scale` (`units`,
/// `thousands`, `millions`, `billions`, `trillions`, `percent`, `bps`), `unit`,
/// `sign_convention` (`strict` or `accounting_parens`), `allow_spaced_minus`.
///
/// An unsupported claim is `outcome: "FAIL"`. A bad call (such as an ambiguous
/// quote or lock drift) throws a string and judges no claim.
///
/// Sources are read as text, not CSV: `1200,3400` reads as one number.
/// Full field reference: the README section "Grounding: claims, sources and locks".
#[cfg(all(feature = "wasm", feature = "verify-ground"))]
#[wasm_bindgen]
pub fn verify_ground_json(
    claims_jsonl: &str,
    source_name: &str,
    source_path: &str,
    source_bytes: &[u8],
    lock_json: Option<String>,
) -> Result<String, JsValue> {
    verify_ground_single(
        claims_jsonl,
        source_name,
        source_path,
        source_bytes,
        lock_json.as_deref(),
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Check claims against several named source documents. Returns `verify.report.v1` JSON.
///
/// `sources_json` is an array of `{ "name", "path", "text" | "bytes_base64" }`.
/// A claim's `source` is an entry's `name`; `lock_json` members match its `path`.
/// Claim fields and error behaviour are those of `verify_ground_json`.
#[cfg(all(feature = "wasm", feature = "verify-ground"))]
#[wasm_bindgen]
pub fn verify_ground_multi_json(
    claims_jsonl: &str,
    sources_json: &str,
    lock_json: Option<String>,
) -> Result<String, JsValue> {
    verify_ground_multi(claims_jsonl, sources_json, lock_json.as_deref())
        .map_err(|e| JsValue::from_str(&e))
}

#[cfg(all(feature = "wasm", feature = "redline"))]
#[wasm_bindgen]
pub fn redline_compare(
    old_bytes: &[u8],
    new_bytes: &[u8],
    mode: &str,
    explicit: bool,
) -> Result<String, JsValue> {
    redline_compare_core(old_bytes, new_bytes, mode, explicit).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "verify-ground")]
    #[test]
    fn grounds_exact_quote_and_numeric_claim() {
        let doc =
            b"As of September 30, 2026, cash totaled US$41.2 million and the notes were in default.";
        let claims = r#"{"claim_id":"c1","source":"q3","quote":"cash totaled US$41.2 million","value":41.2,"scale":"millions","unit":"USD"}
{"claim_id":"c2","source":"q3","quote":"the notes were in default"}"#;
        let out = verify_ground_single(claims, "q3", "q3.txt", doc, None).expect("grounding ok");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["outcome"], "PASS");
        assert_eq!(parsed["summary"]["failed_rules"], 0);
    }

    #[cfg(feature = "verify-ground")]
    #[test]
    fn detects_lock_drift_on_tampered_bytes() {
        let doc = b"The notes are not convertible.";
        let hash = sha256_hex_core(doc);
        let lock = serde_json::json!({
            "version": "lock.v0",
            "members": [{ "path": "q3.txt", "bytes_hash": format!("sha256:{hash}") }]
        })
        .to_string();
        let claims = r#"{"claim_id":"c1","source":"q3","quote":"The notes are not convertible."}"#;
        assert!(verify_ground_single(claims, "q3", "q3.txt", doc, Some(&lock)).is_ok());

        let tampered = b"The notes are now convertible.";
        let err = verify_ground_single(claims, "q3", "q3.txt", tampered, Some(&lock))
            .expect_err("tampered bytes must fail lock verification");
        assert!(err.contains("drifted"), "unexpected error: {err}");
    }

    #[cfg(feature = "redline")]
    #[test]
    fn redlines_prose_change_with_exact_spans() {
        let old = b"Order for 1,152 servers totaling $533.9 million.";
        let new = b"Order for 512 servers totaling $255.5 million.";
        let out = redline_compare_core(old, new, "whitespace", true).expect("redline ok");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["outcome"], "CHANGES_FOUND");
        assert!(parsed["summary"]["semantic_hunks"].as_u64().unwrap_or(0) >= 1);
    }

    #[cfg(feature = "verify-ground")]
    #[test]
    fn grounding_rejects_partial_tokens_unbound_amounts_and_wrong_units() {
        let cases = [
            (
                "The company was profitable.",
                serde_json::json!({"quote":"profita"}),
                "FAIL",
            ),
            (
                "Cash totaled $41.2 million.",
                serde_json::json!({"quote":"1.2 million","value":1.2,"scale":"millions"}),
                "FAIL",
            ),
            (
                "Cash totaled $41.2 million in 2026.",
                serde_json::json!({"quote":"Cash totaled $41.2 million in 2026.","value":2026,"scale":"millions","unit":"USD"}),
                "FAIL",
            ),
            (
                "Cash totaled US$41.2 million.",
                serde_json::json!({"quote":"Cash totaled US$41.2 million.","value":41.2,"scale":"millions","unit":"EUR"}),
                "FAIL",
            ),
            (
                "Cash totaled $41.2 million.",
                serde_json::json!({"quote":"Cash totaled $41.2 million.","value":41.2,"scale":"millions","unit":"USD"}),
                "FAIL",
            ),
            (
                "Cash totaled US$41.2 million.",
                serde_json::json!({"quote":"Cash totaled US$41.2 million.","value":41.2,"scale":"millions","unit":"USD"}),
                "PASS",
            ),
        ];
        for (source, mut claim, expected) in cases {
            claim["source"] = "filing".into();
            claim["claim_id"] = "c1".into();
            let report = verify_ground_single(
                &claim.to_string(),
                "filing",
                "filing.txt",
                source.as_bytes(),
                None,
            )
            .unwrap();
            let report: serde_json::Value = serde_json::from_str(&report).unwrap();
            assert_eq!(report["outcome"], expected, "{source}: {claim}");
        }
    }

    #[test]
    fn hash_tools_are_available_without_optional_engines() {
        assert_eq!(
            sha256_hex_core(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
