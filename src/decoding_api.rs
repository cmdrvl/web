//! Decoding 0.8 in-memory claim convergence under a caller-supplied policy.

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

/// Converge JSONL claims under a JSON policy and return the native
/// convergence report. Invalid claims or policies return the native refusal
/// code (`E_CLAIM_INVALID`, `E_POLICY_INVALID`) as an error JSON string.
pub fn converge(claims_bytes: &[u8], policy_bytes: &[u8]) -> Result<String, String> {
    match decoding::decoding_converge_bytes(claims_bytes, policy_bytes) {
        Ok(mut report) => {
            // Native Decoding builds escalations as serde_json::Value, whose
            // objects serialize with sorted keys. Another engine in the full
            // bundle enables serde_json/preserve_order, which would otherwise
            // keep insertion order and break byte parity with the CLI.
            report
                .top_escalations
                .iter_mut()
                .for_each(serde_json::Value::sort_all_objects);
            serde_json::to_string(&report).map_err(|error| error.to_string())
        }
        Err(refusal) => {
            Err(serde_json::to_string(&refusal).unwrap_or_else(|error| error.to_string()))
        }
    }
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn decoding_converge_json(claims_bytes: &[u8], policy_bytes: &[u8]) -> Result<String, JsValue> {
    converge(claims_bytes, policy_bytes).map_err(|error| JsValue::from_str(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const POLICY: &[u8] = include_bytes!("../tests/fixtures/decoding/legacy.decode.v0.json");

    fn scoped_claim(id: usize, origin: &str) -> String {
        json!({
            "event": "claim.v0",
            "claim_id": format!("sha256:{id:064x}"),
            "source": {"kind": "parser_extraction", "scanner": "web-fixture",
                "artifact_id": format!("sha256:{:064x}", id + 100),
                "locator": {"kind": "fixture", "value": id.to_string()}},
            "subject": {"kind": "fund", "id": "test-fund"},
            "property_type": "numeric_scalar",
            "value": {"kind": "numeric_scalar", "value": 100, "scale": "dollars"},
            "confidence": 0.9,
            "context": {"accession": "filing-a", "document": "document-a", "amendment": "original",
                "asof": "2026-03-31", "currency": "USD", "unit": "dollars",
                "scope": "consolidated", "grain": "position:row-1"},
            "ancestry": {"status": "known", "origin_source_ids": [origin]}
        })
        .to_string()
    }

    fn totals(claims: &[String]) -> Value {
        let report: Value =
            serde_json::from_str(&converge(claims.join("\n").as_bytes(), POLICY).unwrap()).unwrap();
        report["totals"].clone()
    }

    #[test]
    fn matches_released_convergence_fixture_exactly() {
        let report = converge(
            include_bytes!("../tests/fixtures/decoding/mixed_source.jsonl"),
            POLICY,
        )
        .unwrap();
        let expected = include_str!("../tests/fixtures/decoding/mixed_source.convergence.json");
        assert_eq!(report, expected.trim_end());
    }

    #[test]
    fn shared_upstream_origin_does_not_corroborate() {
        let independent = totals(&[
            scoped_claim(1, "issuer-filing"),
            scoped_claim(2, "independent-document"),
        ]);
        assert_eq!(independent["converged"], 1, "{independent}");
        assert_eq!(independent["escalated"], 0, "{independent}");
        let shared = totals(&[scoped_claim(1, "filing-a"), scoped_claim(2, "filing-a")]);
        assert_eq!(shared["converged"], 0, "{shared}");
        assert_eq!(shared["escalated"], 1, "{shared}");
    }

    #[test]
    fn refuses_invalid_claims_and_policies_with_native_codes() {
        let error: Value =
            serde_json::from_str(&converge(b"{\"event\":\"nope\"}", POLICY).unwrap_err()).unwrap();
        assert_eq!(error["code"], "E_CLAIM_INVALID");
        let error: Value = serde_json::from_str(&converge(b"", b"{}").unwrap_err()).unwrap();
        assert_eq!(error["code"], "E_POLICY_INVALID");
    }
}
