//! NIST ACVP known-answer test runner for ML-KEM-768 and ML-DSA-65.
//!
//! This runs the official test vectors that NIST publishes for algorithm
//! validation (<https://github.com/usnistgov/ACVP-Server>,
//! `gen-val/json-files/*/internalProjection.json`) against the code DyberVPN
//! ships. It is used by:
//!
//! - `cargo test -p dybervpn-protocol --test nist_acvp` (see `tests/nist_acvp.rs`)
//! - `dybervpn self-test --acvp-dir <DIR>`, which checks an installed binary
//!
//! Fetch the vectors with `scripts/fetch-acvp-vectors.sh`, which pins the
//! ACVP-Server commit and checks the SHA-256 of every file.
//!
//! # Coverage
//!
//! Only the parameter sets DyberVPN uses are run: ML-KEM-768 and ML-DSA-65.
//! Groups for other parameter sets are reported as skipped.
//!
//! | File | Groups run | Path |
//! |---|---|---|
//! | ML-KEM keyGen | all ML-KEM-768 | `ml-kem` KeyGen_internal(d, z), then the backend encapsulates/decapsulates with the NIST keys |
//! | ML-KEM encapDecap | encapsulation, decapsulation, both key checks | `ml-kem` Encaps_internal(m); backend `mlkem_decaps`; backend key checks (FIPS 203 sections 7.2 / 7.3) |
//! | ML-DSA keyGen | all ML-DSA-65 | `ml-dsa` KeyGen_internal(seed); backend `mldsa_public_from_secret` |
//! | ML-DSA sigGen | pure (external) and internal, deterministic and hedged; external mu (deterministic) | `ml-dsa` Sign / Sign_internal; backend `mldsa_sign` for every deterministic external case, with its context |
//! | ML-DSA sigVer | pure (external), internal, external mu | `ml-dsa` Verify / Verify_internal; backend `mldsa_verify` for every external case, with its context |
//!
//! Not run: HashML-DSA (pre-hash) groups and hedged external-mu signing.
//! DyberVPN uses neither.
//!
//! "Backend" means DyberVPN's [`CryptoBackend`], the same API that the
//! handshake code in `boringtun/src/noise/hybrid_handshake.rs` calls.
//! `mldsa_sign` / `mldsa_verify` take the FIPS 204 context string as an
//! argument (DyberVPN's own contexts are in [`crate::mldsa_context`]), so the
//! NIST vectors go through them with whatever context each vector carries.
//! Hedged signing is randomized and cannot be compared with a fixed answer
//! through the backend, which only signs deterministically.

use std::path::Path;

use ml_dsa::{MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::EncapsulationKey;
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use serde::Serialize;
use serde_json::Value;

use crate::crypto::CryptoBackend;
use crate::types::{
    MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature, MlKemCiphertext, MlKemPublicKey, MlKemSecretKey,
};

/// ACVP files the runner expects, as `<name>.json` in the vector directory.
pub const ACVP_FILES: [&str; 5] = [
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
];

/// One failing test case.
#[derive(Debug, Clone, Serialize)]
pub struct CaseFailure {
    /// ACVP test case id
    pub tc_id: u64,
    /// What went wrong
    pub detail: String,
}

/// Result of one ACVP test group.
#[derive(Debug, Clone, Serialize)]
pub struct GroupResult {
    /// ACVP file name (without `.json`)
    pub file: String,
    /// ACVP test group id
    pub tg_id: u64,
    /// Parameter set and interface, e.g. `ML-DSA-65 sigGen external/pure deterministic`
    pub description: String,
    /// Cases that matched NIST's expected answer
    pub passed: usize,
    /// Cases that did not
    pub failed: usize,
    /// Cases not run
    pub skipped: usize,
    /// Cases that were also run through DyberVPN's `CryptoBackend`
    pub via_backend: usize,
    /// Why the group was skipped, if it was
    pub skip_reason: Option<String>,
    /// Details of failing cases
    pub failures: Vec<CaseFailure>,
}

/// Result of a whole ACVP run.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AcvpReport {
    /// Per-group results
    pub groups: Vec<GroupResult>,
    /// Expected files that were not found
    pub missing_files: Vec<String>,
}

impl AcvpReport {
    /// Total passing cases
    pub fn passed(&self) -> usize {
        self.groups.iter().map(|g| g.passed).sum()
    }
    /// Total failing cases
    pub fn failed(&self) -> usize {
        self.groups.iter().map(|g| g.failed).sum()
    }
    /// Total skipped cases
    pub fn skipped(&self) -> usize {
        self.groups.iter().map(|g| g.skipped).sum()
    }
    /// Total cases that also went through the backend
    pub fn via_backend(&self) -> usize {
        self.groups.iter().map(|g| g.via_backend).sum()
    }
    /// True if every expected file was present, something ran and nothing failed
    pub fn ok(&self) -> bool {
        self.missing_files.is_empty() && self.failed() == 0 && self.passed() > 0
    }
}

/// Run every ACVP file found in `dir` (see [`ACVP_FILES`]).
pub fn run_dir(dir: &Path, backend: &dyn CryptoBackend) -> AcvpReport {
    let mut report = AcvpReport::default();
    for name in ACVP_FILES {
        let path = dir.join(format!("{name}.json"));
        match std::fs::read_to_string(&path) {
            Ok(text) => match run_file(name, &text, backend) {
                Ok(groups) => report.groups.extend(groups),
                Err(e) => report.groups.push(GroupResult {
                    file: name.to_string(),
                    tg_id: 0,
                    description: "file could not be parsed".into(),
                    passed: 0,
                    failed: 1,
                    skipped: 0,
                    via_backend: 0,
                    skip_reason: None,
                    failures: vec![CaseFailure {
                        tc_id: 0,
                        detail: e,
                    }],
                }),
            },
            Err(_) => report.missing_files.push(path.display().to_string()),
        }
    }
    report
}

/// Run one ACVP `internalProjection.json` document.
pub fn run_file(
    name: &str,
    json: &str,
    backend: &dyn CryptoBackend,
) -> Result<Vec<GroupResult>, String> {
    let doc: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    let algorithm = str_field(&doc, "algorithm")?;
    let mode = str_field(&doc, "mode")?;
    let groups = doc
        .get("testGroups")
        .and_then(Value::as_array)
        .ok_or("missing testGroups")?;

    let mut out = Vec::with_capacity(groups.len());
    for group in groups {
        let tg_id = group.get("tgId").and_then(Value::as_u64).unwrap_or(0);
        let param = group
            .get("parameterSet")
            .and_then(Value::as_str)
            .unwrap_or("?");
        let tests = group
            .get("tests")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut result = GroupResult {
            file: name.to_string(),
            tg_id,
            description: describe(algorithm, mode, param, group),
            passed: 0,
            failed: 0,
            skipped: 0,
            via_backend: 0,
            skip_reason: None,
            failures: Vec::new(),
        };

        let runner: Option<CaseRunner> = match (algorithm, mode) {
            _ if param != "ML-KEM-768" && param != "ML-DSA-65" => {
                result.skip_reason = Some(format!("{param} is not used by DyberVPN"));
                None
            }
            ("ML-KEM", "keyGen") => Some(mlkem_keygen),
            ("ML-KEM", "encapDecap") => match group.get("function").and_then(Value::as_str) {
                Some("encapsulation") => Some(mlkem_encapsulation),
                Some("decapsulation") => Some(mlkem_decapsulation),
                Some("encapsulationKeyCheck") => Some(mlkem_ek_check),
                Some("decapsulationKeyCheck") => Some(mlkem_dk_check),
                other => {
                    result.skip_reason = Some(format!("unknown ML-KEM function {other:?}"));
                    None
                }
            },
            ("ML-DSA", "keyGen") => Some(mldsa_keygen),
            ("ML-DSA", "sigGen") | ("ML-DSA", "sigVer") => {
                match mldsa_interface(group, mode == "sigGen") {
                    Ok(r) => Some(r),
                    Err(reason) => {
                        result.skip_reason = Some(reason);
                        None
                    }
                }
            }
            _ => {
                result.skip_reason = Some(format!("unsupported {algorithm} {mode}"));
                None
            }
        };

        match runner {
            None => result.skipped = tests.len(),
            Some(run) => {
                for test in &tests {
                    let tc_id = test.get("tcId").and_then(Value::as_u64).unwrap_or(0);
                    match run(group, test, backend) {
                        Ok(used_backend) => {
                            result.passed += 1;
                            if used_backend {
                                result.via_backend += 1;
                            }
                        }
                        Err(detail) => {
                            result.failed += 1;
                            result.failures.push(CaseFailure { tc_id, detail });
                        }
                    }
                }
            }
        }
        out.push(result);
    }
    Ok(out)
}

/// A case runner returns `Ok(true)` if the case also went through the backend.
type CaseRunner = fn(&Value, &Value, &dyn CryptoBackend) -> Result<bool, String>;

fn describe(algorithm: &str, mode: &str, param: &str, group: &Value) -> String {
    let mut d = format!("{param} {mode}");
    if algorithm == "ML-KEM" {
        if let Some(f) = group.get("function").and_then(Value::as_str) {
            d.push(' ');
            d.push_str(f);
        }
    }
    if let Some(iface) = group.get("signatureInterface").and_then(Value::as_str) {
        let pre = group.get("preHash").and_then(Value::as_str).unwrap_or("");
        d.push_str(&format!(" {iface}/{pre}"));
        if group.get("externalMu").and_then(Value::as_bool) == Some(true) {
            d.push_str(" external-mu");
        }
        match group.get("deterministic").and_then(Value::as_bool) {
            Some(true) => d.push_str(" deterministic"),
            Some(false) => d.push_str(" hedged"),
            None => {}
        }
    }
    d
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing field {key}"))
}

fn hex_field(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = str_field(v, key)?;
    hex::decode(s).map_err(|e| format!("field {key} is not hex: {e}"))
}

fn bool_field(v: &Value, key: &str) -> Result<bool, String> {
    v.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing field {key}"))
}

fn expect_eq(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "{what} mismatch: got {}..., want {}...",
            hex::encode(&got[..got.len().min(8)]),
            hex::encode(&want[..want.len().min(8)])
        ))
    }
}

// ─── ML-KEM-768 ─────────────────────────────────────────────────────────────

fn b32_kem(bytes: &[u8], what: &str) -> Result<ml_kem::B32, String> {
    ml_kem::B32::try_from(bytes).map_err(|_| format!("{what} must be 32 bytes"))
}

fn mlkem_keygen(_: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    let d = b32_kem(&hex_field(t, "d")?, "d")?;
    let z = b32_kem(&hex_field(t, "z")?, "z")?;
    let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
    let (ek_b, dk_b) = (ek.as_bytes(), dk.as_bytes());
    expect_eq("ek", ek_b.as_slice(), &hex_field(t, "ek")?)?;
    expect_eq("dk", dk_b.as_slice(), &hex_field(t, "dk")?)?;

    // The backend must accept the NIST key pair and round-trip with it.
    let pk = MlKemPublicKey(ek_b.to_vec());
    let sk = MlKemSecretKey(dk_b.to_vec());
    let (ct, ss) = backend
        .mlkem_encaps(&pk)
        .map_err(|e| format!("backend encaps with NIST ek: {e}"))?;
    let ss2 = backend
        .mlkem_decaps(&sk, &ct)
        .map_err(|e| format!("backend decaps with NIST dk: {e}"))?;
    expect_eq("backend round-trip secret", ss2.as_bytes(), ss.as_bytes())?;
    Ok(true)
}

fn mlkem_encapsulation(_: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    let ek_bytes = hex_field(t, "ek")?;
    let m = b32_kem(&hex_field(t, "m")?, "m")?;
    let enc = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(ek_bytes.as_slice())
        .map_err(|_| "ek has the wrong length".to_string())?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&enc);
    let (c, k) = ek
        .encapsulate_deterministic(&m)
        .map_err(|_| "encapsulation failed".to_string())?;
    let want_c = hex_field(t, "c")?;
    let want_k = hex_field(t, "k")?;
    expect_eq("c", c.as_slice(), &want_c)?;
    expect_eq("k", k.as_slice(), &want_k)?;

    // DyberVPN's decapsulation of NIST's ciphertext gives NIST's key.
    let sk = MlKemSecretKey(hex_field(t, "dk")?);
    let ss = backend
        .mlkem_decaps(&sk, &MlKemCiphertext(want_c))
        .map_err(|e| format!("backend decaps: {e}"))?;
    expect_eq("backend k", ss.as_bytes(), &want_k)?;
    Ok(true)
}

fn mlkem_decapsulation(_: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    // Valid and modified ciphertexts alike must yield NIST's k (implicit
    // rejection returns a pseudorandom key rather than an error).
    let sk = MlKemSecretKey(hex_field(t, "dk")?);
    let ct = MlKemCiphertext(hex_field(t, "c")?);
    let ss = backend
        .mlkem_decaps(&sk, &ct)
        .map_err(|e| format!("backend decaps: {e}"))?;
    expect_eq("k", ss.as_bytes(), &hex_field(t, "k")?)?;
    Ok(true)
}

fn mlkem_ek_check(_: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    let ek = hex_field(t, "ek")?;
    let want = bool_field(t, "testPassed")?;
    let got = crate::fips203::mlkem768_encapsulation_key_check(&ek);
    if got != want {
        return Err(format!("FIPS 203 7.2 check returned {got}, want {want}"));
    }
    let accepted = backend.mlkem_encaps(&MlKemPublicKey(ek)).is_ok();
    if accepted != want {
        return Err(format!("backend encaps accepted={accepted}, want {want}"));
    }
    Ok(true)
}

fn mlkem_dk_check(_: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    let dk = hex_field(t, "dk")?;
    let want = bool_field(t, "testPassed")?;
    let got = crate::fips203::mlkem768_decapsulation_key_check(&dk);
    if got != want {
        return Err(format!("FIPS 203 7.3 check returned {got}, want {want}"));
    }
    let ct = MlKemCiphertext(vec![0u8; crate::types::mlkem768::CIPHERTEXT_SIZE]);
    let accepted = backend.mlkem_decaps(&MlKemSecretKey(dk), &ct).is_ok();
    if accepted != want {
        return Err(format!("backend decaps accepted={accepted}, want {want}"));
    }
    Ok(true)
}

// ─── ML-DSA-65 ──────────────────────────────────────────────────────────────

fn signing_key(sk: &[u8]) -> Result<SigningKey<MlDsa65>, String> {
    let enc: ml_dsa::ExpandedSigningKey<MlDsa65> = sk
        .try_into()
        .map_err(|_| "sk has the wrong length".to_string())?;
    // FIPS 204 keys are distributed in expanded form in ACVP.
    #[allow(deprecated)]
    Ok(SigningKey::<MlDsa65>::from_expanded(&enc))
}

fn verifying_key(pk: &[u8]) -> Result<VerifyingKey<MlDsa65>, String> {
    let enc: ml_dsa::EncodedVerifyingKey<MlDsa65> = pk
        .try_into()
        .map_err(|_| "pk has the wrong length".to_string())?;
    Ok(VerifyingKey::<MlDsa65>::decode(&enc))
}

fn decode_signature(sig: &[u8]) -> Option<Signature<MlDsa65>> {
    let enc: ml_dsa::EncodedSignature<MlDsa65> = sig.try_into().ok()?;
    Signature::<MlDsa65>::decode(&enc)
}

fn mldsa_keygen(_: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    let seed = ml_dsa::B32::try_from(hex_field(t, "seed")?.as_slice())
        .map_err(|_| "seed must be 32 bytes".to_string())?;
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let want_pk = hex_field(t, "pk")?;
    let want_sk = hex_field(t, "sk")?;
    expect_eq("pk", sk.verifying_key().encode().as_slice(), &want_pk)?;
    #[allow(deprecated)]
    let expanded = sk.to_expanded();
    expect_eq("sk", expanded.as_slice(), &want_sk)?;

    // The backend derives the same public key from NIST's secret key.
    let pk = backend
        .mldsa_public_from_secret(&MlDsaSecretKey(want_sk))
        .map_err(|e| format!("backend public-from-secret: {e}"))?;
    expect_eq("backend pk", pk.as_bytes(), &want_pk)?;
    Ok(true)
}

/// Pick the sigGen / sigVer runner for a group.
fn mldsa_interface(group: &Value, sign: bool) -> Result<CaseRunner, String> {
    let iface = group
        .get("signatureInterface")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pre = group.get("preHash").and_then(Value::as_str).unwrap_or("");
    let mu = group.get("externalMu").and_then(Value::as_bool) == Some(true);
    let deterministic = group.get("deterministic").and_then(Value::as_bool);
    if pre == "preHash" {
        return Err("HashML-DSA (pre-hash) is not used by DyberVPN".into());
    }
    Ok(match (sign, iface, mu, deterministic) {
        (true, "external", false, _) => mldsa_sign_external,
        (true, "internal", false, _) => mldsa_sign_internal,
        (true, "internal", true, Some(true)) => mldsa_sign_mu,
        (true, "internal", true, _) => {
            return Err("hedged external-mu signing is not used by DyberVPN".into())
        }
        (false, "external", false, _) => mldsa_verify_external,
        (false, "internal", false, _) => mldsa_verify_internal,
        (false, "internal", true, _) => mldsa_verify_mu,
        _ => return Err(format!("unsupported interface {iface}/{pre}")),
    })
}

fn rnd_for(group: &Value, t: &Value) -> Result<ml_dsa::B32, String> {
    if group.get("deterministic").and_then(Value::as_bool) == Some(true) {
        Ok(ml_dsa::B32::default())
    } else {
        ml_dsa::B32::try_from(hex_field(t, "rnd")?.as_slice())
            .map_err(|_| "rnd must be 32 bytes".to_string())
    }
}

fn mldsa_sign_external(g: &Value, t: &Value, backend: &dyn CryptoBackend) -> Result<bool, String> {
    let sk_bytes = hex_field(t, "sk")?;
    let msg = hex_field(t, "message")?;
    let ctx = hex_field(t, "context")?;
    let want = hex_field(t, "signature")?;
    let sk = signing_key(&sk_bytes)?;
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| "context longer than 255 bytes")?;
    // ML-DSA.Sign: M' = 0 || |ctx| || ctx || M, then Sign_internal(sk, M', rnd)
    let rnd = rnd_for(g, t)?;
    let sig = sk.sign_internal(&[&[0u8, ctx_len], &ctx, &msg], &rnd);
    expect_eq("signature", sig.encode().as_slice(), &want)?;

    let det = g.get("deterministic").and_then(Value::as_bool) == Some(true);
    if det {
        // Same answer through the crate's public deterministic API.
        let sig = sk
            .sign_deterministic(&msg, &ctx)
            .map_err(|e| format!("sign_deterministic: {e}"))?;
        expect_eq("sign_deterministic", sig.encode().as_slice(), &want)?;
    }
    if det {
        // DyberVPN signs this way: pure, deterministic, with a context.
        let sig = backend
            .mldsa_sign(&MlDsaSecretKey(sk_bytes), &msg, &ctx)
            .map_err(|e| format!("backend sign: {e}"))?;
        expect_eq("backend signature", sig.as_bytes(), &want)?;
        return Ok(true);
    }
    Ok(false)
}

fn mldsa_sign_internal(g: &Value, t: &Value, _: &dyn CryptoBackend) -> Result<bool, String> {
    let sk = signing_key(&hex_field(t, "sk")?)?;
    let msg = hex_field(t, "message")?;
    let sig = sk.sign_internal(&[&msg], &rnd_for(g, t)?);
    expect_eq(
        "signature",
        sig.encode().as_slice(),
        &hex_field(t, "signature")?,
    )?;
    Ok(false)
}

fn mldsa_sign_mu(_: &Value, t: &Value, _: &dyn CryptoBackend) -> Result<bool, String> {
    let sk = signing_key(&hex_field(t, "sk")?)?;
    let mu_bytes = hex_field(t, "mu")?;
    let mu = mu_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "mu must be 64 bytes".to_string())?;
    let sig = sk.sign_mu_deterministic(&mu);
    expect_eq(
        "signature",
        sig.encode().as_slice(),
        &hex_field(t, "signature")?,
    )?;
    Ok(false)
}

fn verify_result(got: bool, want: bool) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("verification returned {got}, want {want}"))
    }
}

fn mldsa_verify_external(
    _: &Value,
    t: &Value,
    backend: &dyn CryptoBackend,
) -> Result<bool, String> {
    let pk_bytes = hex_field(t, "pk")?;
    let msg = hex_field(t, "message")?;
    let ctx = hex_field(t, "context")?;
    let sig_bytes = hex_field(t, "signature")?;
    let want = bool_field(t, "testPassed")?;
    let vk = verifying_key(&pk_bytes)?;
    let got = decode_signature(&sig_bytes)
        .map(|s| vk.verify_with_context(&msg, &ctx, &s))
        .unwrap_or(false);
    verify_result(got, want)?;
    let got = backend
        .mldsa_verify(
            &MlDsaPublicKey(pk_bytes),
            &msg,
            &ctx,
            &MlDsaSignature(sig_bytes),
        )
        .unwrap_or(false);
    verify_result(got, want).map_err(|e| format!("backend: {e}"))?;
    Ok(true)
}

fn mldsa_verify_internal(_: &Value, t: &Value, _: &dyn CryptoBackend) -> Result<bool, String> {
    let vk = verifying_key(&hex_field(t, "pk")?)?;
    let msg = hex_field(t, "message")?;
    let got = decode_signature(&hex_field(t, "signature")?)
        .map(|s| vk.verify_internal(&msg, &s))
        .unwrap_or(false);
    verify_result(got, bool_field(t, "testPassed")?)?;
    Ok(false)
}

fn mldsa_verify_mu(_: &Value, t: &Value, _: &dyn CryptoBackend) -> Result<bool, String> {
    let vk = verifying_key(&hex_field(t, "pk")?)?;
    let mu_bytes = hex_field(t, "mu")?;
    let mu = mu_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "mu must be 64 bytes".to_string())?;
    let got = decode_signature(&hex_field(t, "signature")?)
        .map(|s| vk.verify_mu(&mu, &s))
        .unwrap_or(false);
    verify_result(got, bool_field(t, "testPassed")?)?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::SoftwareBackend;
    use serde_json::json;

    fn cast(name: &str) -> Value {
        let all: Value = serde_json::from_str(include_str!("../kat/cast-vectors.json")).unwrap();
        all[name].clone()
    }

    fn flip_first_byte(hex_str: &str) -> String {
        let mut b = hex::decode(hex_str).unwrap();
        b[0] ^= 1;
        hex::encode(b)
    }

    #[test]
    fn runner_detects_wrong_kem_answers() {
        let v = cast("mlkem768_decap_valid");
        let doc = json!({
            "algorithm": "ML-KEM", "mode": "encapDecap",
            "testGroups": [{
                "tgId": 1, "testType": "VAL", "parameterSet": "ML-KEM-768",
                "function": "decapsulation",
                "tests": [
                    {"tcId": 1, "dk": v["dk"], "c": v["c"], "k": v["k"]},
                    {"tcId": 2, "dk": v["dk"], "c": v["c"],
                     "k": flip_first_byte(v["k"].as_str().unwrap())}
                ]
            }, {
                "tgId": 2, "testType": "VAL", "parameterSet": "ML-KEM-512",
                "function": "decapsulation", "tests": [{"tcId": 3}]
            }]
        });
        let groups = run_file("t", &doc.to_string(), &SoftwareBackend::new()).unwrap();
        assert_eq!((groups[0].passed, groups[0].failed), (1, 1));
        assert_eq!(groups[0].failures[0].tc_id, 2);
        assert_eq!(groups[0].via_backend, 1);
        assert_eq!(groups[1].skipped, 1, "other parameter sets are skipped");
    }

    #[test]
    fn runner_detects_wrong_signature_verdicts() {
        let v = cast("mldsa65_sign");
        let case = |id: u64, passed: bool| {
            json!({"tcId": id, "testPassed": passed, "pk": v["pk"], "message": v["message"],
                   "context": "", "signature": v["signature"]})
        };
        let doc = json!({
            "algorithm": "ML-DSA", "mode": "sigVer",
            "testGroups": [{
                "tgId": 1, "testType": "AFT", "parameterSet": "ML-DSA-65",
                "signatureInterface": "external", "preHash": "pure", "externalMu": false,
                "tests": [case(1, true), case(2, false)]
            }, {
                "tgId": 2, "testType": "AFT", "parameterSet": "ML-DSA-65",
                "signatureInterface": "external", "preHash": "preHash", "externalMu": false,
                "tests": [case(3, true)]
            }]
        });
        let groups = run_file("t", &doc.to_string(), &SoftwareBackend::new()).unwrap();
        assert_eq!((groups[0].passed, groups[0].failed), (1, 1));
        assert_eq!(
            groups[0].via_backend, 1,
            "empty context goes through the backend"
        );
        assert!(groups[1].skip_reason.is_some(), "HashML-DSA is skipped");
    }

    /// Vectors with a non-empty context go through the backend too (the
    /// backend takes the context as an argument, audit CRYPTO-6), and the
    /// context is bound: the same signature under another context fails.
    #[test]
    fn non_empty_contexts_go_through_the_backend() {
        let v = cast("mldsa65_sign");
        let sk = signing_key(&hex::decode(v["sk"].as_str().unwrap()).unwrap()).unwrap();
        let msg = hex::decode(v["message"].as_str().unwrap()).unwrap();
        let ctx = b"an ACVP-style context".to_vec();
        let sig = hex::encode(sk.sign_deterministic(&msg, &ctx).unwrap().encode());

        let sig_gen = json!({
            "algorithm": "ML-DSA", "mode": "sigGen",
            "testGroups": [{
                "tgId": 1, "testType": "AFT", "parameterSet": "ML-DSA-65",
                "signatureInterface": "external", "preHash": "pure", "externalMu": false,
                "deterministic": true,
                "tests": [{"tcId": 1, "sk": v["sk"], "message": v["message"],
                           "context": hex::encode(&ctx), "signature": sig}]
            }]
        });
        let groups = run_file("t", &sig_gen.to_string(), &SoftwareBackend::new()).unwrap();
        assert_eq!((groups[0].passed, groups[0].failed), (1, 0));
        assert_eq!(groups[0].via_backend, 1);

        let case = |id: u64, context: &[u8], passed: bool| {
            json!({"tcId": id, "testPassed": passed, "pk": v["pk"], "message": v["message"],
                   "context": hex::encode(context), "signature": sig})
        };
        let sig_ver = json!({
            "algorithm": "ML-DSA", "mode": "sigVer",
            "testGroups": [{
                "tgId": 1, "testType": "AFT", "parameterSet": "ML-DSA-65",
                "signatureInterface": "external", "preHash": "pure", "externalMu": false,
                "tests": [case(1, &ctx, true), case(2, b"", false), case(3, b"other", false)]
            }]
        });
        let groups = run_file("t", &sig_ver.to_string(), &SoftwareBackend::new()).unwrap();
        assert_eq!((groups[0].passed, groups[0].failed), (3, 0));
        assert_eq!(groups[0].via_backend, 3);
    }

    #[test]
    fn report_is_not_ok_when_files_are_missing() {
        let dir = std::env::temp_dir().join("dybervpn-acvp-empty-dir-test");
        std::fs::create_dir_all(&dir).unwrap();
        let report = run_dir(&dir, &SoftwareBackend::new());
        assert_eq!(report.missing_files.len(), ACVP_FILES.len());
        assert!(!report.ok());
    }
}
