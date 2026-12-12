//! Pack 0.9 in-memory adapters. The member list holds the actual supplied files.

use pack::brief::{BriefMode, BriefOptions};
use pack::refusal::{RefusalCode, RefusalEnvelope};
use pack::render::RenderFormat;
use pack::seal::manifest::Manifest;
use serde::Deserialize;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
struct MemberInput {
    path: String,
    text: Option<String>,
    bytes_base64: Option<String>,
}

fn members(json: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let entries: Vec<MemberInput> = serde_json::from_str(json)
        .map_err(|error| bad_pack(format!("Invalid member list: {error}")))?;
    entries
        .into_iter()
        .map(|entry| {
            let bytes = match (entry.text, entry.bytes_base64) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(encoded)) => crate::decode_file_bytes(&encoded)
                    .map_err(|error| bad_pack(format!("Invalid member base64: {error}")))?,
                _ => {
                    return Err(bad_pack(
                        "Each member must provide exactly one of text or bytes_base64",
                    ));
                }
            };
            Ok((entry.path, bytes))
        })
        .collect()
}

fn with_members<T>(
    json: &str,
    operation: impl FnOnce(&[(&str, &[u8])]) -> Result<T, String>,
) -> Result<T, String> {
    let loaded = members(json)?;
    let borrowed: Vec<_> = loaded
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    operation(&borrowed)
}

fn bad_pack(message: impl Into<String>) -> String {
    RefusalEnvelope::new(RefusalCode::BadPack, Some(message.into()), None).to_json()
}

/// Return the native verify report for a deterministic Pack tar archive.
#[cfg_attr(feature = "wasm", wasm_bindgen)]
pub fn pack_verify_tar(tar_bytes: &[u8]) -> String {
    pack::verify::verify_tar_bytes(tar_bytes).to_json()
}

/// Verify loose files against a manifest and optional independently pinned ID.
pub fn verify_manifest(
    manifest: &[u8],
    members_json: &str,
    expected_id: Option<&str>,
) -> Result<String, String> {
    with_members(members_json, |members| {
        Ok(pack::verify::verify_manifest_bytes(manifest, members, expected_id).to_json())
    })
}

/// Seal a tar archive with a caller-supplied creation time.
pub fn seal_tar(members_json: &str, created: &str, note: Option<&str>) -> Result<Vec<u8>, String> {
    with_members(members_json, |members| {
        pack::seal::seal_to_tar_bytes(members, created, note).map_err(|refusal| refusal.to_json())
    })
}

/// Render a verified manifest and member set as a redacted audit dossier.
pub fn render(manifest: &[u8], members_json: &str, format: &str) -> Result<String, String> {
    let manifest = parse_manifest(manifest)?;
    let format = match format {
        "md" => RenderFormat::Md,
        "html" => RenderFormat::Html,
        _ => return Err(bad_pack("Expected render format md or html")),
    };
    with_members(members_json, |members| {
        let bytes = pack::render::render_in_memory(&manifest, members, format)
            .map_err(|refusal| refusal.to_json())?;
        String::from_utf8(bytes).map_err(|error| bad_pack(error.to_string()))
    })
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct BriefInput {
    training: bool,
    max_rows: Option<usize>,
    max_chars: Option<usize>,
    include_context: Vec<String>,
    allow_context_in_training: bool,
}

/// Return pack.brief.v0 JSON, including the verified Markdown brief.
pub fn brief(
    manifest: &[u8],
    members_json: &str,
    options_json: Option<&str>,
) -> Result<String, String> {
    let manifest = parse_manifest(manifest)?;
    let input: BriefInput = options_json
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| bad_pack(format!("Invalid brief options: {error}")))?
        .unwrap_or_default();
    let options = BriefOptions {
        mode: if input.training {
            BriefMode::Training
        } else {
            BriefMode::Agent
        },
        max_rows: input
            .max_rows
            .unwrap_or_else(|| BriefOptions::default().max_rows),
        max_chars: input.max_chars,
        include_context: input.include_context,
        allow_context_in_training: input.allow_context_in_training,
    };
    with_members(members_json, |members| {
        let report = pack::brief::brief_report_in_memory(&manifest, members, &options)
            .map_err(|refusal| refusal.to_json())?;
        serde_json::to_string_pretty(&report).map_err(|error| bad_pack(error.to_string()))
    })
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, String> {
    serde_json::from_slice(bytes)
        .map_err(|error| bad_pack(format!("Invalid manifest.json: {error}")))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn pack_verify_manifest(
    manifest: &[u8],
    members_json: &str,
    expected_id: Option<String>,
) -> Result<String, JsValue> {
    verify_manifest(manifest, members_json, expected_id.as_deref())
        .map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn pack_seal_tar(
    members_json: &str,
    created: &str,
    note: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    seal_tar(members_json, created, note.as_deref()).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn pack_render(manifest: &[u8], members_json: &str, format: &str) -> Result<String, JsValue> {
    render(manifest, members_json, format).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn pack_brief(
    manifest: &[u8],
    members_json: &str,
    options_json: Option<String>,
) -> Result<String, JsValue> {
    brief(manifest, members_json, options_json.as_deref())
        .map_err(|error| JsValue::from_str(&error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapters_match_native_pack_and_reject_bad_inputs() {
        let json = r#"[{"path":"series.csv","bytes_base64":"eCx5CjEsMgo="}]"#;
        let members: &[(&str, &[u8])] = &[("series.csv", b"x,y\n1,2\n")];
        let created = "2026-12-04T00:00:00Z";
        let tar = seal_tar(json, created, None).unwrap();
        assert_eq!(
            tar,
            pack::seal::seal_to_tar_bytes(members, created, None).unwrap()
        );
        let manifest_size =
            usize::from_str_radix(std::str::from_utf8(&tar[124..135]).unwrap().trim(), 8).unwrap();
        let bytes = &tar[512..512 + manifest_size];
        let manifest: Manifest = serde_json::from_slice(bytes).unwrap();
        let pin = &manifest.pack_id;
        assert_eq!(
            pack_verify_tar(&tar),
            pack::verify::verify_tar_bytes(&tar).to_json()
        );
        assert_eq!(
            verify_manifest(bytes, json, Some(pin)).unwrap(),
            pack::verify::verify_manifest_bytes(bytes, members, Some(pin)).to_json()
        );
        assert_eq!(
            render(bytes, json, "md").unwrap().as_bytes(),
            pack::render::render_in_memory(&manifest, members, RenderFormat::Md).unwrap()
        );
        let report: serde_json::Value =
            serde_json::from_str(&brief(bytes, json, Some(r#"{"training":true}"#)).unwrap())
                .unwrap();
        assert!(report["markdown"].as_str().unwrap().contains("| 1 | 2 |"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&verify_manifest(bytes, "[]", None).unwrap())
                .unwrap()["invalid"][0]["code"],
            "MISSING_MEMBER"
        );
        let changed = r#"[{"path":"series.csv","text":"different"}]"#;
        for refusal in [render(bytes, changed, "html"), brief(bytes, changed, None)] {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&refusal.unwrap_err()).unwrap()["refusal"]
                    ["code"],
                "E_BAD_PACK"
            );
        }
        assert!(
            seal_tar(
                r#"[{"path":"x","text":"","bytes_base64":""}]"#,
                created,
                None
            )
            .is_err()
        );
    }
}
