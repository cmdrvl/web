//! Coverage CSV/TSV bindings over the same evaluator as the native CLI.

use std::borrow::Cow;

use coverage::memory::{CsvInput, CsvOptions, CsvRequest, CsvUniverse, evaluate_csv_bytes};
use coverage::refusal::{Refusal, RefusalCode, refuse};
use coverage::{Report, Spec};
use serde::Deserialize;
use serde_json::json;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
#[serde(untagged)]
enum Key {
    Column(String),
    Composite(Vec<String>),
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Options {
    source: Option<String>,
    key: Option<Key>,
    value: Option<String>,
    weight: Option<String>,
    origin: Option<String>,
    stratify_by: Option<String>,
    canon_status: Option<String>,
    allow_unknown_universe: Option<bool>,
    declared_total: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster {
    name: String,
    source: Option<String>,
    text: Option<String>,
    bytes_base64: Option<String>,
}

fn bad_spec(problem: impl ToString) -> Box<Refusal> {
    Box::new(refuse(
        RefusalCode::BadSpec,
        json!({ "problem": problem.to_string() }),
    ))
}

fn load_roster(roster: Roster) -> Result<(String, String, Vec<u8>), Box<Refusal>> {
    let bytes = match (roster.text, roster.bytes_base64) {
        (Some(text), None) => text.into_bytes(),
        (None, Some(base64)) => crate::decode_file_bytes(&base64).map_err(|error| {
            bad_spec(format!(
                "Invalid base64 for universe {}: {error}",
                roster.name
            ))
        })?,
        _ => {
            return Err(bad_spec(
                "Each universe requires exactly one of text or bytes_base64",
            ));
        }
    };
    if roster.name.trim().is_empty() {
        return Err(bad_spec("Universe names must be nonempty"));
    }
    let label = roster
        .source
        .unwrap_or_else(|| format!("{}.csv", roster.name));
    if label.is_empty() {
        return Err(bad_spec("Universe source labels must be nonempty"));
    }
    Ok((roster.name, label, bytes))
}

fn evaluate(
    observed: &[u8],
    spec_text: &str,
    universes: Option<&str>,
    options: Option<&str>,
) -> Result<Report, Box<Refusal>> {
    let spec = Spec::parse(spec_text.as_bytes()).map_err(Box::new)?;
    let options: Options = options
        .map(serde_json::from_str)
        .transpose()
        .map_err(bad_spec)?
        .unwrap_or_default();
    let source = options.source.as_deref().unwrap_or("observed.csv");
    if source.is_empty() {
        return Err(bad_spec("Observed source label must be nonempty"));
    }
    let mut columns = spec.columns;
    if let Some(key) = options.key {
        columns.key = match key {
            Key::Column(name) => vec![name],
            Key::Composite(names) => names,
        };
        if columns.key.is_empty() || columns.key.iter().any(String::is_empty) {
            return Err(bad_spec("Key override requires nonempty column names"));
        }
    }
    columns.value = options.value.or(columns.value);
    columns.weight = options.weight.or(columns.weight);
    columns.origin = options.origin.or(columns.origin);
    columns.stratify_by = options.stratify_by.or(columns.stratify_by);
    columns.canon_status = options.canon_status.or(columns.canon_status);

    let mut spec_bytes = Cow::Borrowed(spec_text.as_bytes());
    if let Some(allow) = options.allow_unknown_universe {
        let current = spec
            .universe
            .as_ref()
            .is_some_and(|thresholds| thresholds.allow_unknown_universe);
        if allow != current {
            let mut document: serde_yaml::Value =
                serde_yaml::from_str(spec_text).map_err(bad_spec)?;
            let universe = document
                .get_mut("thresholds")
                .and_then(|thresholds| thresholds.get_mut("universe"))
                .and_then(serde_yaml::Value::as_mapping_mut)
                .ok_or_else(|| {
                    bad_spec("allow_unknown_universe requires thresholds.universe in the spec")
                })?;
            universe.insert("allow_unknown_universe".into(), allow.into());
            spec_bytes = Cow::Owned(
                serde_yaml::to_string(&document)
                    .map_err(bad_spec)?
                    .into_bytes(),
            );
        }
    }

    let inputs: Vec<Roster> = universes
        .map(serde_json::from_str)
        .transpose()
        .map_err(bad_spec)?
        .unwrap_or_default();
    let inputs = inputs
        .into_iter()
        .map(load_roster)
        .collect::<Result<Vec<_>, _>>()?;
    let universes: Vec<CsvUniverse<'_>> = inputs
        .iter()
        .map(|(name, source, bytes)| CsvUniverse {
            name,
            input: CsvInput { source, bytes },
        })
        .collect();
    Ok(evaluate_csv_bytes(&CsvRequest {
        observed: CsvInput {
            source,
            bytes: observed,
        },
        spec: &spec_bytes,
        universes: &universes,
        options: CsvOptions {
            columns: Some(&columns),
            declared_total: options.declared_total.as_deref(),
            ..CsvOptions::default()
        },
    }))
}

/// Return Coverage's native JSON, including report refusals.
pub fn evaluate_json(
    observed: &[u8],
    spec: &str,
    universes: Option<&str>,
    options: Option<&str>,
) -> serde_json::Result<String> {
    let report = evaluate(observed, spec, universes, options)
        .unwrap_or_else(|refusal| Report::refused(None, *refusal));
    serde_json::to_string(&report)
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn coverage_evaluate_json(
    observed_csv_bytes: &[u8],
    spec_yaml_or_json: &str,
    universes_json: Option<String>,
    options_json: Option<String>,
) -> Result<String, JsValue> {
    evaluate_json(
        observed_csv_bytes,
        spec_yaml_or_json,
        universes_json.as_deref(),
        options_json.as_deref(),
    )
    .map_err(|error| JsValue::from_str(&error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const SPEC: &str = "schema_version: 1\nspec_id: notes\nclaim_type: exact_sum\ncolumns:\n  key: id\n  weight: balance\n  origin: filing\nthresholds:\n  universe:\n    complete_min: 0.995\n    partial_min: 0.6\n    over_coverage_max: 1.005\n";
    const NOTES: &[u8] = b"id,balance,filing\na,100000000,x\nb,150000000,x\nc,60000000,y\n";

    #[test]
    fn reports_match_pinned_native_evaluator() {
        let roster = b"id\na\nb\nc\n";
        let universes = [CsvUniverse {
            name: "claimed",
            input: CsvInput {
                source: "claimed.csv",
                bytes: roster,
            },
        }];
        let direct = evaluate_csv_bytes(&CsvRequest {
            observed: CsvInput {
                source: "observed.csv",
                bytes: NOTES,
            },
            spec: SPEC.as_bytes(),
            universes: &universes,
            options: CsvOptions::default(),
        });
        let bound = evaluate_json(
            NOTES,
            SPEC,
            Some(r#"[{"name":"claimed","bytes_base64":"aWQKYQpiCmMK"}]"#),
            None,
        )
        .unwrap();
        assert_eq!(bound, serde_json::to_string(&direct).unwrap());
        assert_eq!(direct.outcome, coverage::Outcome::Adequate);
    }

    #[test]
    fn mass_independence_and_refusals_use_the_coverage_contract() {
        for (declared, outcome, band) in [
            ("450000000", "PARTIAL", "PARTIAL_KNOWN_MISSING"),
            ("300000000", "INADEQUATE", "OVER_COVERAGE"),
        ] {
            let options = json!({ "declared_total": declared }).to_string();
            let result: Value =
                serde_json::from_str(&evaluate_json(NOTES, SPEC, None, Some(&options)).unwrap())
                    .unwrap();
            assert_eq!(result["outcome"], outcome);
            assert_eq!(result["policy_signals"]["universe_band"], band);
            // 310²/(100² + 150² + 60²) = 2.66205...; filings x and y are two origins.
            assert_eq!(result["metrics"]["sample_adequacy"]["n_eff"], 2.66205);
            assert_eq!(result["metrics"]["sample_adequacy"]["n_indep"], 2);
        }
        for (spec, options, code) in [
            ("not a spec", None, "E_BAD_SPEC"),
            (SPEC, Some(r#"{"key":"missing"}"#), "E_MISSING_COLUMN"),
            (SPEC, Some(r#"{"declared_total":450000000}"#), "E_BAD_SPEC"),
        ] {
            let result: Value =
                serde_json::from_str(&evaluate_json(NOTES, spec, None, options).unwrap()).unwrap();
            assert_eq!(result["outcome"], "REFUSAL");
            assert_eq!(result["refusal"]["code"], code);
        }
        let result: Value = serde_json::from_str(
            &evaluate_json(
                NOTES,
                SPEC,
                None,
                Some(r#"{"allow_unknown_universe":true}"#),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(result["outcome"], "ADEQUATE");
        assert_eq!(
            result["policy_signals"]["universe_band"],
            "UNKNOWN_UNIVERSE"
        );
    }
}
