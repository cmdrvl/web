//! Benchmark 0.6 in-memory scoring of a candidate table against gold assertions.

use benchmark::refusal::RefusalEnvelope;
use benchmark::{BenchmarkBytesOptions, CandidateBytesFormat, benchmark_score_bytes};
use serde::Deserialize;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
#[serde(untagged)]
enum KeyColumns {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkInput {
    key: KeyColumns,
    #[serde(default)]
    format: Option<CandidateBytesFormat>,
    #[serde(default)]
    candidate_label: Option<String>,
    #[serde(default)]
    assertion_label: Option<String>,
    #[serde(default)]
    explicit: bool,
}

fn refusal(code: &str, message: String) -> String {
    serde_json::to_string(&RefusalEnvelope::new(
        code,
        message,
        serde_json::json!({}),
        None,
    ))
    .unwrap_or_else(|error| error.to_string())
}

/// Score candidate CSV or JSONL bytes against gold assertion JSONL bytes.
///
/// Returns `benchmark.v0` JSON. Input refusals are returned as `REFUSAL`
/// reports carrying the native refusal code. Invalid options throw an
/// `E_PROFILE_INVALID` refusal string.
pub fn evaluate(
    candidate_bytes: &[u8],
    gold_bytes: &[u8],
    options_json: &str,
) -> Result<String, String> {
    let input: BenchmarkInput = serde_json::from_str(options_json).map_err(|error| {
        refusal(
            "E_PROFILE_INVALID",
            format!("Invalid benchmark options: {error}"),
        )
    })?;
    let key_columns = match input.key {
        KeyColumns::One(key) => key.split(',').map(str::to_owned).collect(),
        KeyColumns::Many(keys) => keys,
    };
    let format = input.format.unwrap_or_else(|| {
        match input
            .candidate_label
            .as_deref()
            .and_then(|label| label.rsplit_once('.'))
        {
            Some((_, ext)) if ext.eq_ignore_ascii_case("jsonl") => CandidateBytesFormat::Jsonl,
            _ => CandidateBytesFormat::Csv,
        }
    });
    let candidate_label = input.candidate_label.unwrap_or_else(|| {
        match format {
            CandidateBytesFormat::Csv => "candidate.csv",
            CandidateBytesFormat::Jsonl => "candidate.jsonl",
        }
        .to_owned()
    });
    let options = BenchmarkBytesOptions {
        format,
        candidate_label,
        assertion_label: input
            .assertion_label
            .unwrap_or_else(|| "gold.jsonl".to_owned()),
        key_columns,
        explicit: input.explicit,
        lockfiles: Vec::new(),
    };
    match benchmark_score_bytes(gold_bytes, candidate_bytes, &options) {
        Ok(report) => serde_json::to_string(&report).map_err(|error| error.to_string()),
        Err(error) => Ok(refusal(error.refusal_code(), error.to_string())),
    }
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn benchmark_evaluate_json(
    candidate_bytes: &[u8],
    gold_bytes: &[u8],
    options_json: &str,
) -> Result<String, JsValue> {
    evaluate(candidate_bytes, gold_bytes, options_json).map_err(|error| JsValue::from_str(&error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gold(entity: &str, expected: &str) -> String {
        serde_json::json!({"entity": entity, "field": "amount", "expected": expected, "compare_as": "number"})
            .to_string()
    }

    fn run(candidate: &str, gold: &str, options: &str) -> serde_json::Value {
        serde_json::from_str(&evaluate(candidate.as_bytes(), gold.as_bytes(), options).unwrap())
            .unwrap()
    }

    #[test]
    fn scores_exact_values_beyond_f64_and_separates_missing_rows() {
        let csv = "id,part,amount\nA,01,9007199254740993\n";
        let options = r#"{"key":["id","part"]}"#;
        let pass = run(csv, &gold("A|01", "9007199254740993"), options);
        assert_eq!(pass["outcome"], "PASS", "{pass}");
        let wrong = run(csv, &gold("A|01", "9007199254740992"), options);
        assert_eq!(wrong["outcome"], "FAIL", "{wrong}");
        let missing = run(csv, &gold("Z|01", "3"), options);
        assert_eq!(missing["outcome"], "FAIL", "{missing}");
        assert_ne!(missing["summary"], wrong["summary"]);
        let jsonl = r#"{"id":"A","part":"01","amount":9007199254740993}"#;
        let from_jsonl = run(
            jsonl,
            &gold("A|01", "9007199254740993"),
            r#"{"key":"id,part","candidate_label":"candidate.jsonl"}"#,
        );
        assert_eq!(from_jsonl["outcome"], "PASS", "{from_jsonl}");
    }

    #[test]
    fn refuses_bad_gold_missing_keys_and_bad_options() {
        let csv = "id,amount\nA,1\n";
        let bad_gold = run(csv, "{\"entity\":", r#"{"key":"id"}"#);
        assert_eq!(bad_gold["outcome"], "REFUSAL");
        assert_eq!(bad_gold["refusal"]["code"], "E_BAD_ASSERTIONS");
        let missing_key = run(csv, &gold("A", "1"), r#"{"key":"nope"}"#);
        assert_eq!(missing_key["refusal"]["code"], "E_KEY_NOT_FOUND");
        let duplicate = run("id,amount\nA,1\nA,2\n", &gold("A", "1"), r#"{"key":"id"}"#);
        assert_eq!(duplicate["refusal"]["code"], "E_KEY_NOT_UNIQUE");
        let error = evaluate(csv.as_bytes(), b"", r#"{"key":"id","lockfiles":[]}"#).unwrap_err();
        assert!(error.contains("E_PROFILE_INVALID"), "{error}");
    }
}
