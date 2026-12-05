//! Portable Profile adapters for caller-supplied table and profile bytes.

use profile::api::{self, BytesOptions};
use profile::refusal::RefusalPayload;
use profile::schema::parse_profile_yaml;
use serde::Serialize;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

fn report<T: Serialize>(result: Result<T, RefusalPayload>) -> Result<String, String> {
    match result {
        Ok(value) => serde_json::to_string(&value).map_err(|error| error.to_string()),
        Err(refusal) => {
            Err(serde_json::to_string(&refusal).unwrap_or_else(|error| error.to_string()))
        }
    }
}

pub fn inspect(bytes: &[u8], explicit: bool, name: Option<String>) -> Result<String, String> {
    report(api::inspect_bytes_with_options(
        bytes,
        &BytesOptions {
            name_hint: name,
            explicit,
            ..BytesOptions::default()
        },
    ))
}

pub fn slice(
    bytes: &[u8],
    preamble_skip: usize,
    explicit: bool,
    name: Option<String>,
) -> Result<String, String> {
    report(
        api::slice_bytes_with_options(
            bytes,
            preamble_skip,
            &BytesOptions {
                name_hint: name,
                explicit,
                ..BytesOptions::default()
            },
        )
        .map(|output| output.result),
    )
}

pub fn draft(bytes: &[u8], name: Option<String>) -> Result<String, String> {
    report(api::draft_bytes_with_options(
        bytes,
        &BytesOptions {
            name_hint: name,
            ..BytesOptions::default()
        },
    ))
}

pub fn evolve(profile: &str, csv_bytes: &[u8]) -> Result<String, String> {
    report(parse_profile_yaml(profile).and_then(|profile| api::evolve(&profile, csv_bytes)))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn profile_inspect_bytes(
    bytes: &[u8],
    explicit: bool,
    source: Option<String>,
) -> Result<String, JsValue> {
    inspect(bytes, explicit, source).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn profile_slice_bytes(
    bytes: &[u8],
    preamble_skip: usize,
    explicit: bool,
    source: Option<String>,
) -> Result<String, JsValue> {
    slice(bytes, preamble_skip, explicit, source).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn profile_draft_bytes(bytes: &[u8], source: Option<String>) -> Result<String, JsValue> {
    draft(bytes, source).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn profile_evolve_json(
    profile_yaml_or_json: &str,
    csv_bytes: &[u8],
) -> Result<String, JsValue> {
    evolve(profile_yaml_or_json, csv_bytes).map_err(|error| JsValue::from_str(&error))
}
