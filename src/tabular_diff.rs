//! Structural and value comparisons over in-memory CSV and TSV inputs.

use rvl::api::{CompareOptions, KeyMode, compare_bytes};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use shape::api::{EvaluateOptions, evaluate_bytes_with_options};
use shape::checks::suite::Outcome;
use shape::normalize::headers::ascii_trim;
use shape::output::json::{JsonRenderContext, render_shape_json};

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShapeInput {
    old_name: Option<String>,
    new_name: Option<String>,
    key_columns: Vec<String>,
    min_coverage: Option<f64>,
    delimiter: Option<u8>,
    explicit: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RvlInput {
    old_name: Option<String>,
    new_name: Option<String>,
    key: Option<String>,
    key_mode: Option<KeyAlignment>,
    threshold: Option<String>,
    tolerance: Option<String>,
    delimiter: Option<u8>,
    exhaustive: bool,
    audit_fields: bool,
    non_numeric: bool,
    max_audit_changes: Option<u64>,
    explicit: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeyAlignment {
    Exact,
    Overlap,
}

fn binding_error(tool: &str, code: &str, message: impl ToString) -> String {
    json!({
        "tool": tool,
        "outcome": "REFUSAL",
        "refusal": { "code": code, "message": message.to_string() },
    })
    .to_string()
}

fn config<T: Default + DeserializeOwned>(tool: &str, options: Option<&str>) -> Result<T, String> {
    options
        .map(serde_json::from_str)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|error| binding_error(tool, "E_BAD_OPTIONS", error))
}

fn check_delimiter(tool: &str, delimiter: Option<u8>) -> Result<(), String> {
    if delimiter.is_some_and(|byte| !byte.is_ascii() || matches!(byte, 0 | b'\r' | b'\n' | b'"')) {
        return Err(binding_error(
            tool,
            "E_BAD_OPTIONS",
            "invalid delimiter byte",
        ));
    }
    Ok(())
}

/// Return the native Shape report, including typed input refusals.
pub fn evaluate_shape(old: &[u8], new: &[u8], options: Option<&str>) -> Result<String, String> {
    let input: ShapeInput = config("shape", options)?;
    check_delimiter("shape", input.delimiter)?;
    if input
        .min_coverage
        .is_some_and(|ratio| !(0.0..=1.0).contains(&ratio))
    {
        return Err(binding_error(
            "shape",
            "E_BAD_OPTIONS",
            "min_coverage must be between 0 and 1",
        ));
    }
    let options = EvaluateOptions {
        old_name_hint: input.old_name,
        new_name_hint: input.new_name,
        key_columns: input
            .key_columns
            .iter()
            .map(|column| ascii_trim(column.as_bytes()).to_vec())
            .collect(),
        min_coverage: input.min_coverage,
        delimiter: input.delimiter,
        explicit: input.explicit,
        ..EvaluateOptions::default()
    };
    let rendered = match evaluate_bytes_with_options(old, new, &options) {
        Ok(report) => serde_json::to_string(&report),
        Err(refusal) => {
            let mut context = JsonRenderContext::minimal(Outcome::Refusal, Some(&refusal));
            context.old_file = options.old_name_hint.as_deref().unwrap_or("old.csv");
            context.new_file = options.new_name_hint.as_deref().unwrap_or("new.csv");
            render_shape_json(context)
        }
    };
    rendered.map_err(|error| binding_error("shape", "E_REPORT", error))
}

/// Return RVL's native JSON using exact checked decimal settings.
pub fn compare_rvl(old: &[u8], new: &[u8], options: Option<&str>) -> Result<String, String> {
    let input: RvlInput = config("rvl", options)?;
    check_delimiter("rvl", input.delimiter)?;
    let mut options = CompareOptions::default();
    if let Some(name) = input.old_name {
        options.old_name = name;
    }
    if let Some(name) = input.new_name {
        options.new_name = name;
    }
    options.key = input.key;
    options.key_mode = match input.key_mode.unwrap_or(KeyAlignment::Exact) {
        KeyAlignment::Exact => KeyMode::Exact,
        KeyAlignment::Overlap => KeyMode::Overlap,
    };
    options.delimiter = input.delimiter;
    options.exhaustive = input.exhaustive;
    options.audit_fields = input.audit_fields;
    options.non_numeric = input.non_numeric;
    options.explicit = input.explicit;
    if let Some(limit) = input.max_audit_changes {
        options.max_audit_changes = limit;
    }
    if let Some(threshold) = input.threshold {
        options
            .set_threshold_str(&threshold)
            .map_err(|error| binding_error("rvl", "E_BAD_OPTIONS", error))?;
    }
    if let Some(tolerance) = input.tolerance {
        options
            .set_tolerance_str(&tolerance)
            .map_err(|error| binding_error("rvl", "E_BAD_OPTIONS", error))?;
    }
    compare_bytes(old, new, &options)
        .map(|result| result.output)
        .map_err(|error| binding_error("rvl", "E_COMPARE", error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn shape_evaluate(
    old_csv: &[u8],
    new_csv: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    evaluate_shape(old_csv, new_csv, options_json.as_deref())
        .map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn rvl_compare(
    old_csv: &[u8],
    new_csv: &[u8],
    options_json: Option<String>,
) -> Result<String, JsValue> {
    compare_rvl(old_csv, new_csv, options_json.as_deref())
        .map_err(|error| JsValue::from_str(&error))
}
