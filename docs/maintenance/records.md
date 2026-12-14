# Records, keys and Python bindings

[Contributor guide](../../AGENTS.md) · [Design](../../DESIGN.md) · [Decisions](../adr/README.md)

| File | Role |
|---|---|
| `src/custody/mod.rs` | The owner's custody of a DID: `Custody`, `Calendar`, `Activation`, `ActivationVerifier`, templates (`draft_of`, `template_of`) |
| `src/custody/file.rs` | `FileCustody`: `tree`, `secrets`, `state` in an owner-only directory |
| `src/custody/acceptance_tests.rs` | The custody's acceptance cases, with a clock the tests move |
| `src/signature_cache.rs` | `SignatureCache` (moka) for the verification of DID records |
| `src/auth_handler/mod.rs` | `SignatureVerifierHandler`, `DIDSignatureVerifierHandler`; `verify_record`, `verify_issuer_signed` (binding first, cache, blocking thread) |
| `src/auth_handler/did.rs` | The DID suffix (`key_of_did`, `did_of_key`), canonical JSON, the placeholder, `FormError` |
| `src/auth_handler/tree.rs` | The tree of keys, `Genesis`, `document_at`, and the form of a record for a key (`tree_form`) |
| `src/auth_handler/owner.rs` | `OwnerTree`, a tree in memory for tests, examples and the testbed; `sign_position`, shared with the custody |
| `src/auth_handler/test_tree.rs` | `TreeOwner`: the 64 positions of one DID for unit tests, computed with `sha2` alone |
| `src/crypto/signature_verifier.rs` | `SignatureVerifier`, `resolve_alg_and_length()` |
| `src/crypto/factory.rs` | Verifiers and signers by algorithm string |
| `src/crypto/mldsa.rs` | ML-DSA-65 from `aws-lc-rs` (`MlDsa65KeyPair`; pure ML-DSA, empty context) |
| `src/crypto/key_manager.rs` | `MlDsaKeyManager` (a private key file is written owner-only through `write_durably`, never `fs::write`), `MlKemKeyManager` |
| `src/utils.rs` | `digest()`, `ID_LEN = 32`, `STATUS_LIST_KEY` (ADR 0004) |
| `src/py_bindings.rs` | PyO3 module and Tokio runtime for Python |

## Wire record format
```
| algorithm  (12 B, null-padded UTF-8) |
| signature  (3309 B for ML-DSA-65)    |
| DID Document (JSON, canonical/sorted keys) |
```
A node accepts only `ML-DSA-65` records (ADR 0003): `record_algorithm()` in
`src/auth_handler/mod.rs` refuses any other algorithm field, for DID Documents,
key rotations and the Status List. `resolve_alg_and_length()` takes the
signature length from `aws-lc-rs` (`mldsa::signature_len()`), never from a
literal. The DID Document holds one key, an RFC 9964 JWK in
`verificationMethod[0]`:
`{"kty": "AKP", "alg": "ML-DSA-65", "pub": <base64url>}`, the raw key; a key
of another length, such as the DER
`SubjectPublicKeyInfo` that `aws-lc-rs` would also take, is refused. Another
`kty` or `alg` is `KeyMismatch` (`InvalidRecord`). There is no `keyAgreement`
key: key agreement is ephemeral ML-KEM, outside the DHT. A record is at most
`MAX_RECORD_LEN` (255 KiB, `src/auth_handler/tree.rs`), checked first by
`tree_form` (`FormError::TooLong`), so that a `Store` or a `FindValueHit`
carrying it fits in `MAX_MESSAGE_SIZE`
(`the_longest_record_fits_in_a_store_and_in_an_answer`); the custody checks the
form before it writes the position as activated.

Every DID Document (ADR 0006) has `seq`, its position, the index of its leaf
(0 to 62; 63 is reserved), `prev` (the base64url SHA-256 of the record the
owner published before, absent at 0; only its form is checked) and
`treeProof`, exactly `{code, genesis, path}`: the 32-byte activation code of
the position, the genesis, and the 192-byte path from the leaf to the root.
It is in canonical form: printable ASCII only, integers within ±(2^53 − 1)
without fraction or exponent, and bytes equal to their `serde_json`
re-serialization (sorted keys, no whitespace). A leaf is SHA-256(0x00 ‖ `seq`
as u32 big-endian ‖ raw public key ‖ code), a node SHA-256(0x01 ‖ left ‖
right). The genesis is exactly `{hashAlg: "SHA-256", height: 6,
initialBodyHash, root, sigAlg: "ML-DSA-65", version: 1}`; the DID is
`did:iiot:` and the base64url, without padding, of the SHA-256 of its
canonical bytes. `initialBodyHash` is the SHA-256 of document 0 without `id`
and `treeProof`, its own DID written as the placeholder `did:iiot:self` in
string values.

## Verification and custody

- DHT key = the decoded suffix of the DID (`key_of_did`): `did:iiot:` then 43
  characters of base64url without padding, in canonical form (one DID is one
  key), the SHA-256 of the canonical genesis.
- **A record proves its own key** (ADR 0006, `tree_form`): its `id` decodes to
  the key, its genesis hashes to the key, and the leaf of its key and code at
  `seq` reaches the genesis root through its path; at position 0 its body
  also hashes to `initialBodyHash`. Then its signature must verify with that
  key. This runs before the signature cache, on SET, GET, STORE and the
  fetches of the network check. `STATUS_LIST_KEY` is exempt.
- **Signature cache**: keyed on the SHA-256 of the record, computed once per
  miss (`compute_key`); TTL 1 h, 4096 entries. DID records only: the Status
  List is checked with the key in `issuer.bin`, read at each verification so
  that it can be replaced while the node runs, and a cached result would
  outlive the key. An eviction is a miss, never a bypass.
- **The owner never reuses a position** (`Custody`, ADR 0006 point 1): a
  position is signed only when due (`Activation::due`: the calendar's index
  or the highest activated, whichever is greater), and written as the highest
  activated, flushed, before its record is returned. Within its slot the
  same bytes come back; another template is `AlreadySigned`. Nothing signs
  below the highest activated, after a restart or with the clock set back.
  One instance at a time holds a custody directory (`lock_dir`:
  `File::try_lock`, an `flock`, which also refuses a second instance in the
  same process, unlike a POSIX record lock; `Busy` otherwise): two instances
  would sign one position twice. Early activation reaches only the next
  position that is not skipped, and the application's verifier is called
  before anything is signed, without the custody's lock. A skipped position
  is never signed nor its code released. Each custody file ends with the
  SHA-256 of its other bytes (`tree` and `state` checked at `open`, `secrets`
  when a position is signed): do not read them without it, since single
  flipped bits signed positions again or exhausted the tree (ADR 0006).
  `OwnerTree` enforces none of this: tests, examples and the testbed only.

## Python binding (`src/py_bindings.rs`)
`docs/integration.md` documents the Python API for applications; update it
with any change to it. What a change must keep:
- The module builds its Tokio runtime at import, with
  `max_blocking_threads = available_parallelism()`; `init_runtime()` is an
  idempotent compatibility hook.
- Key generation, signing, verification and key-file I/O release the GIL;
  async `Server` methods run on Tokio without holding it. Binary data comes
  back as `bytes` (`PyBytes`), never as lists.
- `MlKemKeyManager(max_age_secs=30, max_outstanding=64)` gives one ML-KEM-768
  pair per handshake: `ephemeral_public_key()` returns `(key_id, bytes)`,
  `decapsulate(key_id, ciphertext)` returns the shared secret and destroys the
  pair, the static `encapsulate(public_key)` returns
  `(shared_secret, ciphertext)`.
- `Custody` has no method that returns a private key, a seed or a code no
  record has released (ADR 0006, Owner custody), and `MlKemKeyManager` none
  that returns, stores or reads a private key (ADR 0003): do not add one.

Python extension (maturin, optional — do not use in Rust-only deployments):
```
maturin develop --features python
```

## Adding a new crypto algorithm
Records accept one algorithm, ML-DSA-65 (ADR 0003); accepting another one in
records is a new ADR.
1. Implement `SignatureVerifier` (and optionally `Signer`) in `src/crypto/<alg>.rs`.
2. Register in `src/crypto/factory.rs` → `SignatureVerifierFactory::get_verifier()` and `SignerFactory::get_signer()`.
3. Add the algorithm string + signature length to `resolve_alg_and_length()` in
   `src/crypto/signature_verifier.rs`, the length taken from the crate, not a literal.
4. To accept it in records, change `record_algorithm()` in `src/auth_handler/mod.rs`.
5. Add tests in `tests/crypto_tests.rs`.
