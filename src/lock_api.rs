//! Lock 0.8 in-memory creation and verification of native `lock.v0` artifacts.

use lock::{
    CreateLockOptions, LockBytesHash, LockMemberBytes, VerifyLockOptions, create_lock_bytes,
    verify_lock_bytes_with_options,
};
use serde::Deserialize;

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberInput {
    path: String,
    text: Option<String>,
    bytes_base64: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    created: String,
    #[serde(default)]
    algorithm: Option<String>,
    dataset_id: Option<String>,
    as_of: Option<String>,
    note: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct VerifyInput {
    closed_set: bool,
}

fn bad_input(message: String) -> String {
    serde_json::json!({
        "outcome": "REFUSAL",
        "refusal": { "code": "E_BAD_OPTIONS", "message": message }
    })
    .to_string()
}

fn members(json: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let entries: Vec<MemberInput> = serde_json::from_str(json)
        .map_err(|error| bad_input(format!("Invalid member list: {error}")))?;
    entries
        .into_iter()
        .map(|entry| {
            let bytes = match (entry.text, entry.bytes_base64) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(encoded)) => crate::decode_file_bytes(&encoded)
                    .map_err(|error| bad_input(format!("Invalid member base64: {error}")))?,
                _ => {
                    return Err(bad_input(
                        "Each member must provide exactly one of text or bytes_base64".to_owned(),
                    ));
                }
            };
            Ok((entry.path, bytes))
        })
        .collect()
}

fn borrowed(loaded: &[(String, Vec<u8>)]) -> Vec<LockMemberBytes<'_>> {
    loaded
        .iter()
        .map(|(path, bytes)| LockMemberBytes { path, bytes })
        .collect()
}

/// Create a self-hashed `lock.v0` from caller-supplied members. The
/// timestamp is required so output never depends on a clock. Refusals are
/// returned as the native refusal JSON in the error string.
pub fn create(members_json: &str, options_json: &str) -> Result<String, String> {
    let input: CreateInput = serde_json::from_str(options_json)
        .map_err(|error| bad_input(format!("Invalid lock options: {error}")))?;
    let algorithm = match input.algorithm.as_deref() {
        None | Some("sha256") => LockBytesHash::Sha256,
        Some("blake3") => LockBytesHash::Blake3,
        Some(other) => {
            return Err(bad_input(format!(
                "Unknown algorithm {other:?}; expected sha256 or blake3"
            )));
        }
    };
    let loaded = members(members_json)?;
    let mut options = CreateLockOptions::new(&input.created);
    options.algorithm = algorithm;
    options.dataset_id = input.dataset_id.as_deref();
    options.as_of = input.as_of.as_deref();
    options.note = input.note.as_deref();
    create_lock_bytes(&borrowed(&loaded), &options)
        .map(|output| output.json)
        .map_err(|refusal| refusal.json)
}

/// Verify a `lock.v0` against caller-supplied members, returning the native
/// `lock verify --json` report (`VERIFY_OK`, `VERIFY_FAILED` or a refusal).
pub fn verify(
    lock_json: &str,
    members_json: &str,
    options_json: Option<&str>,
) -> Result<String, String> {
    let input: VerifyInput = options_json
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| bad_input(format!("Invalid verify options: {error}")))?
        .unwrap_or_default();
    let loaded = members(members_json)?;
    let options = VerifyLockOptions {
        closed_set: input.closed_set,
        ..VerifyLockOptions::default()
    };
    Ok(
        match verify_lock_bytes_with_options(lock_json.as_bytes(), &borrowed(&loaded), &options) {
            Ok(output) => output.json,
            Err(refusal) => refusal.json,
        },
    )
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn lock_create_json(members_json: &str, options_json: &str) -> Result<String, JsValue> {
    create(members_json, options_json).map_err(|error| JsValue::from_str(&error))
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn lock_verify_json(
    lock_json: &str,
    members_json: &str,
    options_json: Option<String>,
) -> Result<String, JsValue> {
    verify(lock_json, members_json, options_json.as_deref())
        .map_err(|error| JsValue::from_str(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const MEMBERS: &str = r#"[{"path":"member.txt","text":"original"}]"#;
    const CREATED: &str = r#"{"created":"2026-12-09T09:30:00Z"}"#;

    fn report(json: &str) -> Value {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn creates_deterministic_self_hashed_lock_and_verifies_it() {
        let lock = create(MEMBERS, CREATED).unwrap();
        assert_eq!(lock, create(MEMBERS, CREATED).unwrap());
        let parsed = report(&lock);
        assert_eq!(parsed["version"], "lock.v0");
        assert_eq!(
            parsed["members"][0]["bytes_hash"],
            format!("sha256:{}", crate::sha256_hex_core(b"original"))
        );
        let blake = report(
            &create(
                MEMBERS,
                r#"{"created":"2026-12-09T09:30:00Z","algorithm":"blake3"}"#,
            )
            .unwrap(),
        );
        assert_eq!(
            blake["members"][0]["bytes_hash"],
            format!("blake3:{}", crate::blake3_hex_core(b"original"))
        );
        assert_eq!(
            report(&verify(&lock, MEMBERS, None).unwrap())["outcome"],
            "VERIFY_OK"
        );
    }

    #[test]
    fn reports_drift_missing_extra_and_tampered_lock_hash() {
        let lock = create(MEMBERS, CREATED).unwrap();
        let drift =
            report(&verify(&lock, r#"[{"path":"member.txt","text":"modified!"}]"#, None).unwrap());
        assert_eq!(drift["outcome"], "VERIFY_FAILED");
        assert_eq!(drift["members"]["failures"][0]["reason"], "SIZE_MISMATCH");
        let same_size =
            report(&verify(&lock, r#"[{"path":"member.txt","text":"ORIGINAL"}]"#, None).unwrap());
        assert_eq!(
            same_size["members"]["failures"][0]["reason"],
            "HASH_MISMATCH"
        );
        let missing = report(&verify(&lock, "[]", None).unwrap());
        assert_eq!(missing["members"]["failures"][0]["reason"], "MISSING");
        let extra = r#"[{"path":"member.txt","text":"original"},{"path":"extra","text":"x"}]"#;
        assert_eq!(
            report(&verify(&lock, extra, None).unwrap())["outcome"],
            "VERIFY_OK"
        );
        let closed = report(&verify(&lock, extra, Some(r#"{"closed_set":true}"#)).unwrap());
        assert_eq!(closed["members"]["failures"][0]["reason"], "EXTRA_MEMBER");
        let tampered = lock.replacen("2026-12-09", "2026-12-08", 1);
        assert_ne!(tampered, lock);
        assert_eq!(
            report(&verify(&tampered, MEMBERS, None).unwrap())["outcome"],
            "VERIFY_FAILED"
        );
    }

    #[test]
    fn refuses_bad_timestamps_lockfiles_and_options() {
        for created in [
            r#"{"created":""}"#,
            r#"{"created":"2026-12-09T09:30:00-05:00"}"#,
        ] {
            let error = report(&create(MEMBERS, created).unwrap_err());
            assert_eq!(error["outcome"], "REFUSAL", "{error}");
        }
        assert_eq!(
            report(&create("[]", CREATED).unwrap_err())["outcome"],
            "REFUSAL"
        );
        assert_eq!(
            report(&verify("not JSON", MEMBERS, None).unwrap())["refusal"]["code"],
            "E_BAD_LOCKFILE"
        );
        let error = report(
            &create(
                MEMBERS,
                r#"{"created":"2026-12-09T09:30:00Z","algorithm":"md5"}"#,
            )
            .unwrap_err(),
        );
        assert_eq!(error["refusal"]["code"], "E_BAD_OPTIONS");
    }
}
