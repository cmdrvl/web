#![forbid(unsafe_code)]

//! Browser WebAssembly and portable Rust bindings for CMD+RVL deterministic
//! document verification (`verify ground`, `redline`, `SHA-256`, `BLAKE3`).
//!
//! One code path serves native tests and `wasm32-unknown-unknown` with zero
//! filesystem, clock, or network dependencies.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use verify_engine::grounding::{self, GroundingDocument};

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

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

/// Ground JSONL claims against one in-memory document (plus optional `lock.v0` JSON).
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
            Some(
                grounding::verify_locks(&locks, &docs)
                    .map_err(|e| format!("verify_locks: {e}"))?,
            )
        }
        _ => None,
    };
    let report = grounding::evaluate(&claims, &docs, &claims_hash, lock_results.as_ref())
        .map_err(|e| format!("evaluate: {e}"))?;
    serde_json::to_string(&report).map_err(|e| format!("serialize_report: {e}"))
}

/// Ground JSONL claims across multiple in-memory documents in one coarse call.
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
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| format!("decode_base64({}): {e}", entry.name))?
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
            Some(
                grounding::verify_locks(&locks, &docs)
                    .map_err(|e| format!("verify_locks: {e}"))?,
            )
        }
        _ => None,
    };
    let report = grounding::evaluate(&claims, &docs, &claims_hash, lock_results.as_ref())
        .map_err(|e| format!("evaluate: {e}"))?;
    serde_json::to_string(&report).map_err(|e| format!("serialize_report: {e}"))
}

/// Deterministic prose/HTML diff reporting exact original byte spans via `redline`.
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
    serde_json::json!({
        "package": "@cmdrvl/web",
        "crate": "cmdrvl-web",
        "version": env!("CARGO_PKG_VERSION"),
        "tools": ["verify-ground", "redline", "sha256", "blake3"],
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

#[cfg(feature = "wasm")]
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

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_ground_multi_json(
    claims_jsonl: &str,
    sources_json: &str,
    lock_json: Option<String>,
) -> Result<String, JsValue> {
    verify_ground_multi(claims_jsonl, sources_json, lock_json.as_deref())
        .map_err(|e| JsValue::from_str(&e))
}

#[cfg(feature = "wasm")]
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

    #[test]
    fn grounds_exact_quote_and_numeric_claim() {
        let doc = b"As of September 30, 2026, cash totaled $41.2 million and the notes were in default.";
        let claims = r#"{"claim_id":"c1","source":"q3","quote":"cash totaled $41.2 million","value":41.2,"scale":"millions","unit":"USD"}
{"claim_id":"c2","source":"q3","quote":"the notes were in default"}"#;
        let out = verify_ground_single(claims, "q3", "q3.txt", doc, None).expect("grounding ok");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["outcome"], "PASS");
        assert_eq!(parsed["summary"]["failed_rules"], 0);
    }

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

    #[test]
    fn redlines_prose_change_with_exact_spans() {
        let old = b"Order for 1,152 servers totaling $533.9 million.";
        let new = b"Order for 512 servers totaling $255.5 million.";
        let out = redline_compare_core(old, new, "whitespace", true).expect("redline ok");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["outcome"], "CHANGES_FOUND");
        assert!(parsed["summary"]["semantic_hunks"].as_u64().unwrap_or(0) >= 1);
    }
}
