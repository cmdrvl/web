//! Assess in-memory decision classification of an evidence bundle against a
//! policy, through `assess::evaluate_bundle_json`.

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

/// The policy name used in YAML parse refusals when the caller gives none.
const DEFAULT_POLICY_PATH: &str = "policy.yaml";

/// The `assess.v0` decision or refusal JSON, exactly as `assess <ARTIFACT>...
/// --policy <POLICY> --json` prints it, and the CLI's exit code.
pub fn evaluate(
    artifacts_json: &str,
    policy_bytes: &[u8],
    policy_path: Option<&str>,
) -> (u8, String) {
    let policy_path = policy_path
        .filter(|path| !path.trim().is_empty())
        .unwrap_or(DEFAULT_POLICY_PATH);
    let out = assess::evaluate_bundle_json(artifacts_json, policy_bytes, policy_path);
    (out.exit_code, out.json)
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn assess_evaluate_json(
    artifacts_json: &str,
    policy_bytes: &[u8],
    policy_path: Option<String>,
) -> String {
    evaluate(artifacts_json, policy_bytes, policy_path.as_deref()).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const POLICY: &[u8] = include_bytes!("../tests/fixtures/assess/loan_tape_monthly_v1.yaml");
    const SHAPE: &str = include_str!("../tests/fixtures/assess/shape_compatible.json");
    const SHAPE_PARTIAL: &str =
        include_str!("../tests/fixtures/assess/shape_incompatible_partial.json");
    const RVL: &str = include_str!("../tests/fixtures/assess/rvl_real_change.json");
    const VERIFY_PASS: &str = include_str!("../tests/fixtures/assess/verify_pass.json");
    const VERIFY_FAIL: &str = include_str!("../tests/fixtures/assess/verify_fail.json");

    fn run(items: &[(&str, &str)]) -> (u8, Value) {
        let request = Value::Array(
            items
                .iter()
                .map(|(path, text)| json!({"path": path, "text": text}))
                .collect(),
        );
        let (code, text) = evaluate(&request.to_string(), POLICY, None);
        assert!(text.ends_with("}\n"), "{text}");
        (code, serde_json::from_str(&text).expect("JSON"))
    }

    #[test]
    fn every_band_and_its_exit_code() {
        let rvl_other = json!({"tool": "rvl", "version": "rvl.v0", "outcome": "REFUSAL", "refusal": {"code": "E_OTHER"}}).to_string();
        for (items, band, code) in [
            (
                vec![
                    ("shape.json", SHAPE),
                    ("rvl.json", RVL),
                    ("verify.json", VERIFY_PASS),
                ],
                "PROCEED",
                0,
            ),
            (
                vec![
                    ("shape.json", SHAPE_PARTIAL),
                    ("rvl.json", RVL),
                    ("verify.json", VERIFY_PASS),
                ],
                "PROCEED_WITH_RISK",
                0,
            ),
            (
                vec![
                    ("shape.json", SHAPE),
                    ("rvl.json", RVL),
                    ("verify.json", VERIFY_FAIL),
                ],
                "ESCALATE",
                1,
            ),
            (
                vec![
                    ("shape.json", SHAPE),
                    ("rvl.json", rvl_other.as_str()),
                    ("verify.json", VERIFY_PASS),
                ],
                "BLOCK",
                3,
            ),
        ] {
            let (exit, report) = run(&items);
            assert_eq!(
                (exit, report["decision_band"].as_str()),
                (code, Some(band)),
                "{report}"
            );
            assert_eq!(report["policy"]["id"], "loan_tape.monthly.v1");
        }
    }

    #[test]
    fn refusals_are_reports_with_exit_code_2() {
        let (exit, report) = run(&[("shape.json", SHAPE)]);
        assert_eq!(
            (exit, report["refusal"]["code"].as_str()),
            (2, Some("E_INCOMPLETE_BASIS"))
        );
        let (exit, report) = run(&[("a.json", SHAPE), ("b.json", SHAPE)]);
        assert_eq!(
            (exit, report["refusal"]["code"].as_str()),
            (2, Some("E_DUPLICATE_TOOL"))
        );
        let (_, text) = evaluate("not JSON", POLICY, None);
        assert!(text.contains("E_BAD_ARTIFACT"), "{text}");
        let (_, text) = evaluate(
            r#"[{"path":"a.json","text":"{}"}]"#,
            b"rules: [",
            Some("mine.yaml"),
        );
        assert!(
            text.contains("E_BAD_POLICY") && text.contains("path `mine.yaml`"),
            "{text}"
        );
    }

    #[test]
    fn refusal_detail_keys_are_sorted_in_every_build() {
        // The full bundle turns on serde_json `preserve_order`; the CLI sorts.
        let constraints = json!({"tool": "verify", "version": "verify.constraint.v1"}).to_string();
        let (_, report) = run(&[
            ("shape.json", SHAPE),
            ("rvl.json", RVL),
            ("c.json", constraints.as_str()),
        ]);
        let keys = report["refusal"]["detail"]
            .as_object()
            .expect("detail")
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(keys, ["artifact", "expected_version", "received_version"]);
    }
}
