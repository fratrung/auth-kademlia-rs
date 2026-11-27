//! Verification of DID records.
//!
//! `SignatureVerifierHandler` is the rule, and it is pluggable:
//! `DIDSignatureVerifierHandler` checks records in the DID-document format
//! below. The functions after it are how a node runs the rule, shared by
//! `protocol` and `network`: the binding to the key first, then the signature
//! cache, then the signature on a blocking thread.
//!
//! ```text
//! | algorithm "ML-DSA-65" (12 bytes, null-padded) | signature | DID Document (JSON) |
//! ```
//!
//! A record must be signed with ML-DSA-65, and its DID Document must hold the
//! public key as an RFC 9964 JWK whose `alg` is the record's algorithm.
use std::path::PathBuf;
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use thiserror::Error;

use crate::crypto::factory::SignatureVerifierFactory;
use crate::crypto::mldsa::ML_DSA_65;
use crate::crypto::signature_verifier::{resolve_alg_and_length, VerifierError};
use crate::signature_cache::{SignatureCache, VerificationDomain};
use crate::utils::{digest, ID_LEN, STATUS_LIST_KEY};

pub mod did;
pub mod owner;
pub mod rules;
#[cfg(test)]
pub(crate) mod test_tree;
pub mod tree;

#[derive(Debug, Error)]
pub enum AuthHandlerError {
    #[error("crypto error: {0}")]
    Crypto(#[from] VerifierError),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("missing field: {0}")]
    MissingField(String),
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("invalid record format")]
    InvalidFormat,
    #[error("invalid did:iiot identifier")]
    InvalidDid,
    #[error("the key in the DID Document does not match the record: {0}")]
    KeyMismatch(String),
}

/// The only algorithm a record may be signed with.
pub const RECORD_ALGORITHM: &str = ML_DSA_65;

/// Abstract handler for signature operations performed by the DHT.
///
/// Implementing this trait allows callers to plug in another verification
/// strategy without changing the protocol layer.
pub trait SignatureVerifierHandler: Send + Sync {
    /// Verify that the DID Document carried by the signed record identifies
    /// the requested DHT key.
    fn handle_key_binding_verification(
        &self,
        key: &[u8; ID_LEN],
        value: &[u8],
    ) -> Result<bool, AuthHandlerError>;

    /// Verify that `value` is correctly self-signed (store / get path).
    fn handle_signature_verification(&self, value: &[u8]) -> Result<bool, AuthHandlerError>;

    /// Verify that `value` is signed by the issuer node's public key.
    fn handle_issuer_node_signature_verification(
        &self,
        value: &[u8],
    ) -> Result<bool, AuthHandlerError>;
}

/// Parse the algorithm string from the first 12 bytes of a record.
///
/// The 12-byte field is null-padded on the right; we strip trailing nulls.
fn get_alg_string(value: &[u8]) -> Result<String, AuthHandlerError> {
    if value.len() < 12 {
        return Err(AuthHandlerError::InvalidFormat);
    }
    let raw = &value[..12];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    if raw[end..].iter().any(|&byte| byte != 0) {
        return Err(AuthHandlerError::InvalidFormat);
    }
    Ok(std::str::from_utf8(&raw[..end])?.to_string())
}

/// The algorithm of a record, which must be `RECORD_ALGORITHM`. Records
/// signed with any other algorithm, even one `crypto/` implements, are refused.
fn record_algorithm(value: &[u8]) -> Result<String, AuthHandlerError> {
    let alg = get_alg_string(value)?;
    if alg != RECORD_ALGORITHM {
        return Err(VerifierError::UnsupportedAlgorithm(alg).into());
    }
    Ok(alg)
}

/// Split a record into `(signature_bytes, data_bytes)`.
///
/// The record layout is:
/// ```text
/// [0..12]              → algorithm (null-padded)
/// [12..12+sig_length]  → signature
/// [12+sig_length..]    → data (DID Document JSON)
/// ```
fn extract_sig_and_data(
    value: &[u8],
    sig_length: usize,
) -> Result<(&[u8], &[u8]), AuthHandlerError> {
    let data_start = 12 + sig_length;
    if value.len() < data_start {
        return Err(AuthHandlerError::InvalidFormat);
    }
    Ok((&value[12..data_start], &value[data_start..]))
}

/// Decode a base64url string (with or without padding).
fn decode_b64url(key: &str) -> Result<Vec<u8>, AuthHandlerError> {
    // URL_SAFE_NO_PAD handles both padded and unpadded input.
    let stripped = key.trim_end_matches('=');
    Ok(URL_SAFE_NO_PAD.decode(stripped)?)
}

/// Extract the signing key from a DID Document: `verificationMethod[0]
/// .publicKeyJwk`, an RFC 9964 key (`kty` "AKP") whose `alg` is `alg`, the
/// algorithm of the record. Its `pub` is the raw public key, base64url.
fn public_key_from_did_doc(data: &[u8], alg: &str) -> Result<Vec<u8>, AuthHandlerError> {
    let doc: Value = serde_json::from_slice(data)?;
    let jwk = &doc["verificationMethod"][0]["publicKeyJwk"];
    if jwk["kty"].as_str() != Some("AKP") {
        return Err(AuthHandlerError::KeyMismatch(format!(
            "kty {} instead of AKP",
            jwk["kty"]
        )));
    }
    if jwk["alg"].as_str() != Some(alg) {
        return Err(AuthHandlerError::KeyMismatch(format!(
            "alg {} instead of {alg}",
            jwk["alg"]
        )));
    }
    let public = jwk["pub"].as_str().ok_or_else(|| {
        AuthHandlerError::MissingField("verificationMethod[0].publicKeyJwk.pub".into())
    })?;
    decode_b64url(public)
}

/// Whether `value` has the form of a record of the DID whose key is `key`
/// (`tree::tree_form`): its key and code are those of its position in the
/// tree the DID commits to. No signature is verified.
fn did_document_matches_key(value: &[u8], key: &[u8; ID_LEN]) -> Result<bool, AuthHandlerError> {
    Ok(tree::tree_form(key, value).is_ok())
}

/// Concrete handler that verifies ML-DSA-65-signed DID Document records.
pub struct DIDSignatureVerifierHandler {
    /// Path to the issuer node's raw public key file.
    issuer_pub_key_path: PathBuf,
}

impl DIDSignatureVerifierHandler {
    /// Create a new handler.
    ///
    /// `issuer_pub_key_path` points to a file containing the raw bytes of the
    /// issuer node's ML-DSA-65 public key. The file is read lazily on each
    /// issuer-verification call so that key rotation does not require a restart.
    pub fn new(issuer_pub_key_path: impl Into<PathBuf>) -> Self {
        Self {
            issuer_pub_key_path: issuer_pub_key_path.into(),
        }
    }

    fn load_issuer_pub_key(&self) -> Result<Vec<u8>, AuthHandlerError> {
        Ok(std::fs::read(&self.issuer_pub_key_path)?)
    }

    /// Verify that `value` is self-signed: the public key is extracted from
    /// the embedded DID Document and used to check the record's own signature.
    fn verify_self_signed(&self, value: &[u8]) -> Result<bool, AuthHandlerError> {
        let alg = record_algorithm(value)?;
        let (_, sig_len) = resolve_alg_and_length(&alg)?;
        let (signature, data) = extract_sig_and_data(value, sig_len)?;
        let pub_key = public_key_from_did_doc(data, &alg)?;
        let verifier = SignatureVerifierFactory::get_verifier(&alg)?;
        Ok(verifier.verify(&pub_key, signature, data)?)
    }
}

impl SignatureVerifierHandler for DIDSignatureVerifierHandler {
    fn handle_key_binding_verification(
        &self,
        key: &[u8; ID_LEN],
        value: &[u8],
    ) -> Result<bool, AuthHandlerError> {
        did_document_matches_key(value, key)
    }

    fn handle_signature_verification(&self, value: &[u8]) -> Result<bool, AuthHandlerError> {
        self.verify_self_signed(value)
    }

    fn handle_issuer_node_signature_verification(
        &self,
        value: &[u8],
    ) -> Result<bool, AuthHandlerError> {
        let alg = record_algorithm(value)?;
        let (_, sig_len) = resolve_alg_and_length(&alg)?;
        let (signature, data) = extract_sig_and_data(value, sig_len)?;
        let issuer_pub_key = self.load_issuer_pub_key()?;
        let verifier = SignatureVerifierFactory::get_verifier(&alg)?;
        Ok(verifier.verify(&issuer_pub_key, signature, data)?)
    }
}

/// Whether `value` belongs to `key`: its DID Document has the form of a
/// record of the DID whose key is `key` (`tree::tree_form`). No signature.
/// The Status List is exempt: its key is fixed and its record is signed by
/// the issuer.
pub(crate) fn is_bound_to_key(
    handler: &dyn SignatureVerifierHandler,
    key: &[u8; ID_LEN],
    value: &[u8],
) -> bool {
    *key == digest(STATUS_LIST_KEY)
        || handler
            .handle_key_binding_verification(key, value)
            .unwrap_or(false)
}

/// Whether `value` is a valid record for `key`, as a node checks it before
/// storing or returning it: bound to `key`, then signed with the key in its
/// own DID Document, or by the issuer for the Status List.
///
/// The binding comes first, so a record of another key never reaches the
/// cache. The result of the signature check of a DID record is cached
/// (`cache`, when enabled) under the SHA-256 of the record, whose own key it
/// is checked with. The Status List is never cached: its signature is
/// checked with the key in the issuer's file, which may be replaced while
/// the node runs, and a result kept under the list's bytes alone would keep
/// for an hour a list the replaced key signed. The signature runs on a
/// blocking thread, so ML-DSA does not stall the async workers.
pub(crate) async fn verify_record(
    handler: &Arc<dyn SignatureVerifierHandler>,
    cache: Option<&SignatureCache>,
    key: &[u8; ID_LEN],
    value: &[u8],
) -> bool {
    let is_status = *key == digest(STATUS_LIST_KEY);
    if !is_bound_to_key(handler.as_ref(), key, value) {
        return false;
    }
    let cache = cache.filter(|_| !is_status);
    let cache_key =
        cache.map(|_| SignatureCache::compute_key(VerificationDomain::SelfSigned, value));
    if let (Some(cache), Some(ck)) = (cache, &cache_key) {
        if let Some(cached) = cache.get_by_key(ck) {
            return cached;
        }
    }
    let handler = Arc::clone(handler);
    let v = value.to_vec();
    let result = tokio::task::spawn_blocking(move || {
        if is_status {
            handler
                .handle_issuer_node_signature_verification(&v)
                .unwrap_or(false)
        } else {
            handler.handle_signature_verification(&v).unwrap_or(false)
        }
    })
    .await
    .unwrap_or(false);
    if result && is_status {
        log::info!("Status-list signature verified");
    }
    if let (Some(cache), Some(ck)) = (cache, cache_key) {
        cache.insert_by_key(ck, result);
    }
    result
}

/// Whether `value` is signed by the issuer node (an update of the Status
/// List). Not cached. Runs on a blocking thread.
pub(crate) async fn verify_issuer_signed(
    handler: &Arc<dyn SignatureVerifierHandler>,
    value: &[u8],
) -> bool {
    let handler = Arc::clone(handler);
    let value = value.to_vec();
    tokio::task::spawn_blocking(move || {
        handler
            .handle_issuer_node_signature_verification(&value)
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(key, record)`: position 5 of a DID, holding one ML-DSA-65 key
    /// (RFC 9964), self-signed.
    fn ml_dsa_65_record() -> ([u8; ID_LEN], Vec<u8>) {
        let owner = test_tree::TreeOwner::new(1);
        (owner.key, owner.record(5, Some(b"4")))
    }

    /// A complete ML-DSA-65 record passes the check a node runs before storing
    /// or returning it, with and without the signature cache; a tampered copy
    /// does not.
    #[tokio::test]
    async fn verify_record_accepts_an_ml_dsa_65_record() {
        let handler: Arc<dyn SignatureVerifierHandler> =
            Arc::new(DIDSignatureVerifierHandler::new("unused"));
        let cache = SignatureCache::new(16);
        let (key, record) = ml_dsa_65_record();
        assert!(verify_record(&handler, None, &key, &record).await);
        assert!(verify_record(&handler, Some(&cache), &key, &record).await);
        assert!(verify_record(&handler, Some(&cache), &key, &record).await);

        // A bit of the signature: the document still parses and binds.
        let mut tampered = record.clone();
        tampered[20] ^= 1;
        assert!(is_bound_to_key(handler.as_ref(), &key, &tampered));
        assert!(!verify_record(&handler, None, &key, &tampered).await);
        assert!(!verify_record(&handler, None, &[0; ID_LEN], &record).await);
    }

    #[test]
    fn algorithm_header_requires_null_only_right_padding() {
        let mut canonical = [0_u8; 12];
        canonical[..3].copy_from_slice(b"XYZ");
        assert_eq!(get_alg_string(&canonical).unwrap(), "XYZ");

        let mut embedded_data = canonical;
        embedded_data[4] = b'X';
        assert!(matches!(
            get_alg_string(&embedded_data),
            Err(AuthHandlerError::InvalidFormat)
        ));
    }
}
