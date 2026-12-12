//! Canon in the browser: identifier normalization, exact lookup against a
//! registry snapshot, and key-observation sidecars, through `canon-core`.
//!
//! `canon-core` builds its JSON with `serde_json::Map`. In the full bundle,
//! another engine turns on serde_json's `preserve_order`, which changes the key
//! order of that JSON. Every answer here is re-serialized with sorted keys, so
//! the bytes are the same in every build.

use serde_json::Value;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

/// The redaction used when the caller names none: no key value is written.
const DEFAULT_REDACTION: &str = r#"{"mode":"ordinal"}"#;

fn sorted(text: String) -> String {
    match serde_json::from_str::<Value>(&text) {
        Ok(mut value) => {
            value.sort_all_objects();
            value.to_string()
        }
        Err(_) => text,
    }
}

fn answer(result: Result<String, canon_core::PortableError>) -> Result<String, String> {
    result.map(sorted).map_err(|error| sorted(error.to_json()))
}

/// Check and canonicalise CIK, LEI, CUSIP, ISIN and ticker keys, and normalise
/// names. Request: `{"items": [{"namespace", "value"}]}`.
pub fn normalize(request_json: &str) -> Result<String, String> {
    answer(canon_core::normalize_identifiers(request_json))
}

/// Exact lookup of `{"values": [...]}` or `{"rows": [...], "column"}` against a
/// `canon.registry_lookup_snapshot.v1` document.
pub fn lookup(request_json: &str, snapshot_json: &str) -> Result<String, String> {
    answer(canon_core::lookup_snapshot_json(
        request_json,
        snapshot_json,
    ))
}

/// The key-observation sidecar for one document. With no redaction (`None` or
/// blank), the mode is `ordinal`: no key value and no unsalted digest is
/// written. `hmac` writes keyed tokens only under the caller's key; `plain`
/// writes key values and must be asked for by name.
pub fn sidecar(
    doc_digest: &str,
    fingerprint_id: &str,
    keys_json: &str,
    redaction_json: Option<&str>,
) -> Result<String, String> {
    let redaction = redaction_json
        .filter(|text| !text.trim().is_empty())
        .unwrap_or(DEFAULT_REDACTION);
    answer(canon_core::emit_observation_sidecar(
        doc_digest,
        fingerprint_id,
        keys_json,
        redaction,
    ))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn canon_normalize_json(request_json: &str) -> Result<String, JsValue> {
    normalize(request_json).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn canon_lookup_json(request_json: &str, snapshot_json: &str) -> Result<String, JsValue> {
    lookup(request_json, snapshot_json).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn canon_extract_sidecar_json(
    doc_digest: &str,
    fingerprint_id: &str,
    keys_json: &str,
    redaction_json: Option<String>,
) -> Result<String, JsValue> {
    sidecar(
        doc_digest,
        fingerprint_id,
        keys_json,
        redaction_json.as_deref(),
    )
    .map_err(|error| JsValue::from_str(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SNAPSHOT: &str = include_str!("../tests/fixtures/canon/cusip-isin.snapshot.json");
    const DIGEST: &str = "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    const KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn parse(text: &str) -> Value {
        serde_json::from_str(text).expect("JSON")
    }

    fn refusal_code(text: &str) -> String {
        let value = parse(text);
        assert_eq!(value["outcome"], "refusal", "{value}");
        value["refusal"]["code"].as_str().expect("code").to_string()
    }

    fn keys() -> String {
        json!({
            "registry": {"id": "cusip-isin", "version": "1.0.0"},
            "resolved": [
                {"namespace": "cusip", "value": "037833100", "canonical_id": "US0378331005", "canonical_type": "isin"},
                {"namespace": "cusip", "value": "594918104", "canonical_id": "US5949181045", "canonical_type": "isin"}
            ],
            "unmatched": [{"namespace": "cusip", "value": "459200101"}]
        })
        .to_string()
    }

    #[test]
    fn normalize_canonicalises_a_key_and_refuses_a_bad_check_digit() {
        let out = parse(
            &normalize(
                &json!({"items": [
                    {"namespace": "cusip", "value": " 037833100 "},
                    {"namespace": "cusip", "value": "037833101"},
                    {"namespace": "cik", "value": "0000320193"}
                ]})
                .to_string(),
            )
            .expect("normalize"),
        );
        let items = out["items"].as_array().expect("items");
        assert_eq!(items[0]["valid"], true, "{out}");
        assert_eq!(items[0]["canonical"], "037833100", "{out}");
        assert_eq!(items[1]["valid"], false, "{out}");
        assert_eq!(items[1]["rejection"], "check_digit", "{out}");
        assert_eq!(items[2]["canonical"], "320193", "{out}");
    }

    #[test]
    fn lookup_resolves_the_partial_fixture_as_the_cli_does() {
        // canon 0.21.0: `canon partial.csv --registry registry --column cusip`
        // resolves 2 of 3 rows to ISINs and leaves UNKNOWN99 unresolved.
        let out = parse(
            &lookup(
                &json!({"values": ["037833100", "UNKNOWN99", "594918104"]}).to_string(),
                SNAPSHOT,
            )
            .expect("lookup"),
        );
        assert_eq!(out["summary"]["resolved"], 2, "{out}");
        assert_eq!(out["summary"]["unresolved"], 1, "{out}");
        let ids = out["mappings"]
            .as_array()
            .expect("mappings")
            .iter()
            .map(|row| row["canonical_id"].as_str().expect("id"))
            .collect::<Vec<_>>();
        assert_eq!(ids, ["US0378331005", "US5949181045"]);
        assert_eq!(out["unresolved"][0]["input"], "UNKNOWN99", "{out}");
        assert_eq!(out["registry"]["id"], "cusip-isin", "{out}");
    }

    #[test]
    fn lookup_refusals_are_typed() {
        let empty = lookup(&json!({"values": []}).to_string(), SNAPSHOT).expect_err("empty");
        assert_eq!(refusal_code(&empty), "empty_input");
        let bad = lookup(&json!({"values": ["x"]}).to_string(), "{}").expect_err("snapshot");
        assert_eq!(refusal_code(&bad), "invalid_snapshot");
        let scoped = SNAPSHOT.replace(r#""scope_required":false"#, r#""scope_required":true"#);
        let scoped = lookup(&json!({"values": ["x"]}).to_string(), &scoped).expect_err("scoped");
        assert_eq!(refusal_code(&scoped), "scope_required");
        let not_json = normalize("not JSON").expect_err("json");
        assert_eq!(refusal_code(&not_json), "invalid_json");
    }

    #[test]
    fn sidecar_defaults_to_ordinal_and_writes_no_key() {
        for redaction in [None, Some(""), Some("  ")] {
            let text = sidecar(DIGEST, "holdings-tape.v1", &keys(), redaction).expect("sidecar");
            // The key that matched nothing appears nowhere. Resolved keys are not
            // written either, but these ids are ISINs, which contain the CUSIP.
            assert!(!text.contains("459200101"), "{text}");
            let out = parse(&text);
            assert_eq!(out["redaction"]["mode"], "ordinal", "{out}");
            assert_eq!(out["redaction"]["zero_retention"], true, "{out}");
            assert_eq!(out["summary"], json!({"resolved": 2, "unmatched": 1}));
            assert_eq!(out["resolved"][0]["canonical_id"], "US0378331005", "{out}");
            assert_eq!(out["resolved"][0]["ordinal"], 1, "{out}");
            assert_eq!(out["unmatched"][0]["ordinal"], 3, "{out}");
            for row in out["resolved"]
                .as_array()
                .unwrap()
                .iter()
                .chain(out["unmatched"].as_array().unwrap())
            {
                assert!(
                    row.get("value").is_none() && row.get("token").is_none(),
                    "{row}"
                );
            }
        }
    }

    #[test]
    fn sidecar_hmac_writes_keyed_tokens_and_never_the_key() {
        let redaction = json!({"mode": "hmac", "key_hex": KEY_HEX, "key_id": "k1"}).to_string();
        let text = sidecar(DIGEST, "holdings-tape.v1", &keys(), Some(&redaction)).expect("hmac");
        assert!(!text.contains("459200101"), "{text}");
        assert!(!text.contains(KEY_HEX), "{text}");
        let out = parse(&text);
        assert_eq!(out["redaction"]["key_id"], "k1", "{out}");
        for row in out["resolved"]
            .as_array()
            .unwrap()
            .iter()
            .chain(out["unmatched"].as_array().unwrap())
        {
            assert!(row.get("value").is_none(), "{row}");
            assert_eq!(row["token"].as_str().map(str::len), Some(64), "{row}");
        }
        // Same key under the same HMAC key gives the same token in another document.
        let other = sidecar(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "other.v1",
            &json!({"resolved": [], "unmatched": [{"namespace": "cusip", "value": "459200101"}]})
                .to_string(),
            Some(&redaction),
        )
        .expect("other");
        assert_eq!(
            parse(&other)["unmatched"][0]["token"],
            out["unmatched"][0]["token"]
        );
    }

    #[test]
    fn sidecar_plain_only_when_named_and_refusals_are_typed() {
        let plain = sidecar(DIGEST, "t.v1", &keys(), Some(r#"{"mode":"plain"}"#)).expect("plain");
        assert!(plain.contains("459200101"), "{plain}");
        let short = json!({"mode": "hmac", "key_hex": "0001", "key_id": "k1"}).to_string();
        let short = sidecar(DIGEST, "t.v1", &keys(), Some(&short)).expect_err("short key");
        assert_eq!(refusal_code(&short), "invalid_redaction");
        let path = sidecar("/home/me/tape.csv", "t.v1", &keys(), None).expect_err("path");
        assert_eq!(refusal_code(&path), "invalid_doc_digest");
    }

    #[test]
    fn answers_have_sorted_keys_in_every_build() {
        let text = sidecar(DIGEST, "t.v1", &keys(), None).expect("sidecar");
        let mut value = parse(&text);
        value.sort_all_objects();
        assert_eq!(text, value.to_string());
        assert!(text.starts_with(r#"{"doc_digest":"#), "{text}");
    }
}
