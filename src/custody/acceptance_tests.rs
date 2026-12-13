//! The custody's acceptance cases, on the file backend with a clock the
//! tests move: what is signed, when, and what survives a restart.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};

use crate::auth_handler::did::FormError;
use crate::auth_handler::did::{canonical_bytes, document_of, PLACEHOLDER};
use crate::auth_handler::owner::signed_record;
use crate::auth_handler::owner::OwnerError;
use crate::auth_handler::tree::{document_at, tree_form, Genesis, MAX_RECORD_LEN, RESERVED};
use crate::auth_handler::{DIDSignatureVerifierHandler, SignatureVerifierHandler};
use crate::crypto::mldsa::MlDsa65KeyPair;
use crate::durable::test_dir::{refuse_directory_flush, set_read_only, TestDir};
use crate::utils::digest_bytes;

use super::*;

const DAY: u64 = 86_400_000;
const START: u64 = 20_000 * DAY;
const INTERVAL: u64 = 7 * DAY;

/// The start of slot `index`.
fn slot(index: u64) -> u64 {
    START + index * INTERVAL
}

fn template() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{PLACEHOLDER}#k0"),
            "type": "JsonWebKey2020",
            "controller": PLACEHOLDER,
            "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65"},
        }],
        "authentication": [format!("{PLACEHOLDER}#k0")],
        "service": [{
            "id": format!("{PLACEHOLDER}#device"),
            "type": "DeviceAgent",
            "serviceEndpoint": "https://device.example/agent",
        }],
    })
}

fn other_template() -> Value {
    let mut template = template();
    template["service"][0]["serviceEndpoint"] = json!("https://elsewhere.example/agent");
    template
}

/// A custody provisioned at the start of slot 0, its directory and its
/// clock.
struct Owner {
    dir: TestDir,
    now: Arc<AtomicU64>,
    custody: FileCustody,
}

impl Owner {
    fn new() -> Self {
        let dir = TestDir::new();
        let now = Arc::new(AtomicU64::new(slot(0)));
        let calendar = Calendar::new(START, INTERVAL).unwrap();
        let custody = FileCustody::provision_with(
            dir.path().to_path_buf(),
            calendar,
            &template(),
            clock(&now),
        )
        .unwrap();
        Self { dir, now, custody }
    }

    fn at(&self, now: u64) -> &Self {
        self.now.store(now, Ordering::SeqCst);
        self
    }

    /// The directory and the clock, once this instance has ended.
    fn close(self) -> (TestDir, Arc<AtomicU64>) {
        let Self { dir, now, custody } = self;
        drop(custody);
        (dir, now)
    }

    /// The custody as a restart finds it, on the same clock: this instance
    /// ends first, as its process would.
    fn restart(self) -> Self {
        let (dir, now) = self.close();
        let custody = FileCustody::open_with(dir.path().to_path_buf(), clock(&now)).unwrap();
        Self { dir, now, custody }
    }

    /// Prepare and publish `position`, due now.
    fn publish(&self, position: u64) -> Vec<u8> {
        let record = self.custody.prepare(position, &template()).unwrap();
        self.custody.mark_published(&record).unwrap();
        record
    }

    fn seq(&self, record: &[u8]) -> u64 {
        tree_form(&self.custody.genesis().key(), record)
            .unwrap()
            .seq
    }

    fn authorization(&self, position: u64) -> Vec<u8> {
        format!("{}:{position}", self.custody.did()).into_bytes()
    }

    /// The code of `position` as a record carries it.
    fn code_text(&self, position: u64) -> String {
        URL_SAFE_NO_PAD.encode(self.custody.secrets_of(position).unwrap().1)
    }
}

fn clock(now: &Arc<AtomicU64>) -> crate::clock::Clock {
    let now = now.clone();
    Arc::new(move || now.load(Ordering::SeqCst))
}

fn document(record: &[u8]) -> Value {
    serde_json::from_slice(document_of(record).unwrap()).unwrap()
}

fn signature_verifies(record: &[u8]) -> bool {
    DIDSignatureVerifierHandler::new("unused")
        .handle_signature_verification(record)
        .unwrap_or(false)
}

/// Accepts `<did>:<position>`, as an issuer's signature would bind both,
/// and counts the authorizations it was shown.
#[derive(Default)]
struct Issuer {
    shown: AtomicUsize,
}

impl ActivationVerifier for Issuer {
    fn verify(&self, did: &str, position: u64, authorization: &[u8]) -> bool {
        self.shown.fetch_add(1, Ordering::SeqCst);
        authorization == format!("{did}:{position}").as_bytes()
    }
}

// ---- The acceptance cases --------------------------------------------------

#[test]
fn an_unready_clock_prevents_provisioning_and_reopening_the_custody() {
    use crate::clock::{simulated, NEXT_SAMPLE};
    use std::io::ErrorKind;
    let dir = TestDir::new();
    let calendar = Calendar::new(START, INTERVAL).unwrap();
    NEXT_SAMPLE.set(Some(Err(ErrorKind::InvalidData.into())));
    assert!(matches!(
        FileCustody::provision(dir.path(), calendar, &template()),
        Err(CustodyError::Io(e)) if e.kind() == ErrorKind::InvalidData
    ));
    assert!(!dir.path().exists());
    let clock = simulated(START).0;
    let pending =
        FileCustody::provision_with_clock(dir.path(), calendar, &template(), clock.clone())
            .unwrap()
            .pending()
            .unwrap();
    NEXT_SAMPLE.set(Some(Err(ErrorKind::InvalidData.into())));
    assert!(matches!(
        FileCustody::open(dir.path()),
        Err(CustodyError::Io(e)) if e.kind() == ErrorKind::InvalidData
    ));
    assert_eq!(
        FileCustody::open_with_clock(dir.path(), clock)
            .unwrap()
            .pending(),
        Some(pending)
    );
}

#[test]
fn a_wall_clock_step_cannot_consume_positions_in_an_open_custody() {
    use crate::clock::{simulated, NEXT_SAMPLE};
    let owner = Owner::new();
    let published = owner.at(slot(2)).publish(2);
    let auth = owner.authorization(13);
    let (dir, _) = owner.close();
    let (clock, elapsed) = simulated(slot(2));
    NEXT_SAMPLE.set(Some(Ok(clock)));
    let custody = FileCustody::open(dir.path()).unwrap();
    NEXT_SAMPLE.set(Some(Ok(simulated(slot(12)).0)));
    assert_eq!(custody.due(), Due::Position(2));
    assert!(matches!(
        custody.prepare(12, &template()),
        Err(CustodyError::NotDue { .. })
    ));
    assert!(matches!(
        custody.activate_early(13, &template(), &auth, &Issuer::default()),
        Err(CustodyError::NotNext(13))
    ));
    assert_eq!(custody.published(), Some(published));
    assert!(custody.pending().is_none());
    assert!(NEXT_SAMPLE.take().is_some());
    elapsed.store(INTERVAL - 1, Ordering::Relaxed);
    assert_eq!(custody.due(), Due::Position(2));
    elapsed.store(INTERVAL, Ordering::Relaxed);
    let signed = custody.prepare(3, &template()).unwrap();
    drop(custody);
    let reopened = FileCustody::open_with_clock(dir.path(), simulated(slot(2)).0).unwrap();
    assert_eq!(reopened.due(), Due::Position(3));
    assert_eq!(reopened.prepare(3, &template()).unwrap(), signed);
}

#[test]
fn a_position_is_never_signed_before_its_slot_without_an_authorization() {
    let owner = Owner::new();
    owner.at(slot(3)).publish(3);
    for _ in 0..3 {
        assert!(matches!(
            owner.custody.prepare(5, &template()),
            Err(CustodyError::NotDue {
                requested: 5,
                due: Due::Position(3)
            })
        ));
    }
    assert_eq!(owner.custody.pending(), None);
    assert_eq!(owner.custody.due(), Due::Position(3));
}

#[test]
fn the_boundary_belongs_to_the_slot_it_opens() {
    let owner = Owner::new();
    owner.at(slot(3)).publish(3);
    owner.at(slot(4) - 1);
    assert_eq!(owner.custody.due(), Due::Position(3));
    assert!(owner.custody.prepare(4, &template()).is_err());
    owner.at(slot(4));
    assert_eq!(owner.custody.due(), Due::Position(4));
    let record = owner.custody.prepare(4, &template()).unwrap();
    assert_eq!(owner.seq(&record), 4);
}

#[test]
fn a_retry_in_the_same_slot_gives_the_same_bytes() {
    let mut owner = Owner::new();
    let first = owner.at(slot(3)).custody.prepare(3, &template()).unwrap();
    assert_eq!(owner.custody.prepare(3, &template()).unwrap(), first);
    owner.custody.mark_published(&first).unwrap();
    assert_eq!(owner.custody.prepare(3, &template()).unwrap(), first);
    owner = owner.restart();
    assert_eq!(owner.custody.prepare(3, &template()).unwrap(), first);
    // A position is signed once: another document is refused.
    assert!(matches!(
        owner.custody.prepare(3, &other_template()),
        Err(CustodyError::AlreadySigned(3))
    ));
}

#[test]
fn a_restart_in_slot_5_after_publishing_2_prepares_5_after_2() {
    let mut owner = Owner::new();
    let zero = owner.custody.pending().unwrap();
    owner.custody.mark_published(&zero).unwrap();
    let two = owner.at(slot(2)).publish(2);
    owner.at(slot(5));
    owner = owner.restart();

    assert_eq!(owner.custody.published(), Some(two.clone()));
    let five = owner.custody.prepare(5, &template()).unwrap();
    let form = tree_form(&owner.custody.genesis().key(), &five).unwrap();
    assert_eq!((form.seq, form.prev), (5, Some(digest_bytes(&two))));
    // 2 stays published until the application publishes 5.
    assert_eq!(owner.custody.published(), Some(two.clone()));
    assert_eq!(owner.custody.pending(), Some(five.clone()));
    // The only code released is 5's: 3 and 4 never leave.
    let released = [&zero, &two, &five].map(|record| document(record)["treeProof"]["code"].clone());
    assert!(!released.contains(&json!(owner.code_text(3))));
    assert!(!released.contains(&json!(owner.code_text(4))));
    assert_eq!(released[2], owner.code_text(5));
    // Once 5 is published, they are erased.
    owner.custody.mark_published(&five).unwrap();
    assert_eq!(owner.custody.secrets_of(3), None);
    assert_eq!(owner.custody.secrets_of(4), None);
}

#[test]
fn a_clock_set_back_reopens_no_position() {
    let mut owner = Owner::new();
    let five = owner.at(slot(5)).publish(5);
    owner.at(slot(3));
    for position in [3, 4] {
        assert!(matches!(
            owner.custody.prepare(position, &template()),
            Err(CustodyError::NotDue {
                due: Due::Position(5),
                ..
            })
        ));
    }
    owner = owner.restart();
    assert_eq!(owner.custody.due(), Due::Position(5));
    assert_eq!(owner.custody.prepare(5, &template()).unwrap(), five);
}

#[test]
fn the_first_slot_beyond_the_last_position_exhausts_the_tree() {
    let owner = Owner::new();
    let last = owner.at(slot(62)).publish(62);
    assert_eq!(owner.seq(&last), 62);
    for now in [slot(63), slot(64), slot(10_000)] {
        owner.at(now);
        assert_eq!(owner.custody.due(), Due::Exhausted);
        for position in [0, 62, RESERVED] {
            assert!(owner.custody.prepare(position, &template()).is_err());
        }
        assert!(matches!(
            owner.custody.activate_early(
                RESERVED,
                &template(),
                &owner.authorization(RESERVED),
                &Issuer::default()
            ),
            Err(CustodyError::NotNext(RESERVED))
        ));
    }
    // The last record stays published, for republication.
    assert_eq!(owner.custody.published(), Some(last));
}

/// The real key and path of 5 with a wrong code: the signature verifies,
/// the leaf does not reach the root. With the right code, both hold.
#[test]
fn a_record_with_another_code_fails_the_tree_though_its_signature_verifies() {
    let owner = Owner::new();
    let custody = &owner.custody;
    let genesis: Genesis = custody.genesis();
    let (seed, code) = custody.secrets_of(5).unwrap();
    let key = MlDsa65KeyPair::from_seed(&seed).unwrap();
    let path = custody.path_of(5).unwrap();
    let previous = custody.pending().unwrap();
    let draft = draft_of(
        &template(),
        5,
        key.public_key(),
        Some(&digest_bytes(&previous)),
    )
    .unwrap();
    let record_with = |code: &[u8; 32]| {
        let document =
            canonical_bytes(&document_at(&draft, &genesis, code, &path).unwrap()).unwrap();
        signed_record(&key.sign(&document).unwrap(), &document)
    };

    let mut wrong = code;
    wrong[0] ^= 1;
    let forged = record_with(&wrong);
    assert!(signature_verifies(&forged));
    assert_eq!(
        tree_form(&genesis.key(), &forged),
        Err(crate::auth_handler::did::FormError::NotInTree)
    );

    let genuine = record_with(&code);
    assert!(signature_verifies(&genuine));
    assert_eq!(tree_form(&genesis.key(), &genuine).unwrap().seq, 5);
}

#[test]
fn an_authorized_early_activation_signs_the_next_position_and_keeps_it() {
    let mut owner = Owner::new();
    owner.at(slot(5)).publish(5);
    let issuer = Issuer::default();
    let six = owner
        .custody
        .activate_early(6, &template(), &owner.authorization(6), &issuer)
        .unwrap();
    assert_eq!(owner.seq(&six), 6);
    assert!(signature_verifies(&six));
    assert_eq!(document(&six)["treeProof"]["code"], owner.code_text(6));
    owner = owner.restart();
    assert_eq!(owner.custody.due(), Due::Position(6));
    assert_eq!(owner.custody.pending(), Some(six));
}

/// The state with 1 signed is renamed into place, then the directory cannot
/// be flushed: 1 is not returned, but the custody holds it as signed, as a
/// restart finds it, so 1 is signed once. A power cut may still lose that
/// state and make 1 signable again, so neither `pending` nor `prepare`
/// gives the record until the state is written whole once more: a flush
/// that succeeds after a failed one does not prove that the rename reached
/// the device. Here the rename is lost, as a power cut would lose it,
/// before the directory can be flushed again; then the same bytes come
/// back, also after a restart.
#[test]
fn a_position_whose_directory_was_not_flushed_is_signed_once() {
    let mut owner = Owner::new();
    owner.publish(0);
    owner.at(slot(1));
    let state = owner.dir.path().join("state");
    let before = std::fs::read(&state).unwrap();
    if !refuse_directory_flush(owner.dir.path(), true) {
        eprintln!("skipped: this process opens a directory it may not read");
        return;
    }
    let first = owner.custody.prepare(1, &template());
    let pending = owner.custody.pending();
    let again = owner.custody.prepare(1, &template());
    refuse_directory_flush(owner.dir.path(), false);
    assert!(matches!(first, Err(CustodyError::Io(_))), "{first:?}");
    assert_eq!(pending, None, "released before its state is durable");
    assert!(matches!(again, Err(CustodyError::Io(_))), "{again:?}");

    std::fs::write(&state, before).unwrap();
    let signed = owner.custody.pending().expect("held as signed");
    assert_eq!(owner.custody.prepare(1, &template()).unwrap(), signed);
    owner = owner.restart();
    assert_eq!(owner.custody.pending(), Some(signed));
}

/// The record leaves only once 6 is stored as the highest activated: when
/// that write fails, nothing is returned and nothing changes.
#[test]
fn an_early_activation_that_cannot_be_stored_releases_nothing() {
    let mut owner = Owner::new();
    let five = owner.at(slot(5)).publish(5);
    if !set_read_only(owner.dir.path(), true) {
        eprintln!("skipped: this process writes to a read-only directory");
        return;
    }
    let early =
        owner
            .custody
            .activate_early(6, &template(), &owner.authorization(6), &Issuer::default());
    set_read_only(owner.dir.path(), false);
    assert!(matches!(early, Err(CustodyError::Io(_))), "{early:?}");
    assert_eq!(owner.custody.pending(), None);
    owner = owner.restart();
    assert_eq!(owner.custody.due(), Due::Position(5));
    assert_eq!(owner.custody.published(), Some(five));
}

#[test]
fn an_authorization_holds_once_for_its_did_and_position() {
    let owner = Owner::new();
    owner.at(slot(5)).publish(5);
    let issuer = Issuer::default();
    let other_did = b"did:iiot:another:6".to_vec();
    for wrong in [other_did, owner.authorization(7)] {
        assert!(matches!(
            owner
                .custody
                .activate_early(6, &template(), &wrong, &issuer),
            Err(CustodyError::Unauthorized(6))
        ));
    }
    assert_eq!(owner.custody.due(), Due::Position(5));
    let authorization = owner.authorization(6);
    owner
        .custody
        .activate_early(6, &template(), &authorization, &issuer)
        .unwrap();
    assert!(matches!(
        owner
            .custody
            .activate_early(6, &template(), &authorization, &issuer),
        Err(CustodyError::NotNext(6))
    ));
    assert_eq!(issuer.shown.load(Ordering::SeqCst), 3);
}

#[test]
fn the_slot_of_an_early_position_brings_no_new_record() {
    let owner = Owner::new();
    owner.at(slot(5)).publish(5);
    let six = owner
        .custody
        .activate_early(6, &template(), &owner.authorization(6), &Issuer::default())
        .unwrap();
    owner.custody.mark_published(&six).unwrap();
    owner.at(slot(6));
    assert_eq!(owner.custody.prepare(6, &template()).unwrap(), six);
    owner.at(slot(7) - 1);
    assert_eq!(owner.custody.due(), Due::Position(6));
    assert!(owner.custody.prepare(7, &template()).is_err());
    owner.at(slot(7));
    let seven = owner.custody.prepare(7, &template()).unwrap();
    let form = tree_form(&owner.custody.genesis().key(), &seven).unwrap();
    assert_eq!((form.seq, form.prev), (7, Some(digest_bytes(&six))));
}

#[test]
fn an_authorization_never_reaches_a_skipped_lower_or_reserved_position() {
    let owner = Owner::new();
    owner.at(slot(3)).publish(3);
    owner.custody.skip(4).unwrap();
    let issuer = Issuer::default();
    for position in [4, 3, 2, RESERVED] {
        assert!(matches!(
            owner.custody.activate_early(
                position,
                &template(),
                &owner.authorization(position),
                &issuer
            ),
            Err(CustodyError::NotNext(p)) if p == position
        ));
    }
    assert_eq!(issuer.shown.load(Ordering::SeqCst), 0);
    // The next one past the skipped position is 5.
    let five = owner
        .custody
        .activate_early(5, &template(), &owner.authorization(5), &issuer)
        .unwrap();
    assert_eq!(owner.seq(&five), 5);
}

// ---- The file backend --------------------------------------------------------

#[test]
fn provisioning_gives_a_record_of_position_0_that_verifies() {
    let owner = Owner::new();
    let zero = owner.custody.pending().unwrap();
    assert_eq!(owner.seq(&zero), 0);
    assert!(signature_verifies(&zero));
    assert_eq!(document(&zero)["id"], owner.custody.did());
    assert_eq!(owner.custody.published(), None);
    assert_eq!(owner.custody.due(), Due::Position(0));
}

#[test]
fn provisioning_never_replaces_a_custody() {
    let owner = Owner::new();
    let (did, calendar, pending) = (
        owner.custody.did(),
        owner.custody.calendar(),
        owner.custody.pending(),
    );
    let (dir, now) = owner.close();
    let again =
        FileCustody::provision_with(dir.path().to_path_buf(), calendar, &template(), clock(&now));
    assert!(matches!(again, Err(CustodyError::Exists(_))));
    let reopened = FileCustody::open_with(dir.path().to_path_buf(), clock(&now)).unwrap();
    assert_eq!(reopened.did(), did);
    assert_eq!(reopened.calendar(), calendar);
    assert_eq!(reopened.pending(), pending);
}

/// Each instance decides from its own copy of the state: two on one
/// directory would each sign the next position, from two templates, two
/// valid records at one position. While one lives, no other opens or
/// provisions the directory, in this process or another; once it ends, the
/// next one opens it as it was left.
#[test]
fn one_instance_at_a_time_holds_a_custody() {
    let owner = Owner::new();
    let did = owner.custody.did();
    let dir = owner.dir.path().to_path_buf();
    assert!(matches!(
        FileCustody::open_with(dir.clone(), clock(&owner.now)),
        Err(CustodyError::Busy(_))
    ));
    assert!(matches!(
        FileCustody::provision_with(
            dir,
            owner.custody.calendar(),
            &other_template(),
            clock(&owner.now)
        ),
        Err(CustodyError::Busy(_))
    ));

    let one = owner.at(slot(1)).custody.prepare(1, &template()).unwrap();
    let owner = owner.restart();
    assert_eq!(owner.custody.did(), did);
    assert!(matches!(
        owner.custody.prepare(1, &other_template()),
        Err(CustodyError::AlreadySigned(1))
    ));
    assert_eq!(owner.custody.prepare(1, &template()).unwrap(), one);
}

#[test]
fn publishing_erases_the_secrets_below_the_published_position() {
    let owner = Owner::new();
    owner.at(slot(3)).publish(3);
    for position in 0..3 {
        assert_eq!(owner.custody.secrets_of(position), None);
    }
    assert!(owner.custody.secrets_of(3).is_some());
    assert!(owner.custody.secrets_of(62).is_some());
}

#[test]
fn only_the_record_prepared_can_be_marked_published() {
    let owner = Owner::new();
    let zero = owner.custody.pending().unwrap();
    owner.custody.mark_published(&zero).unwrap();
    owner.custody.mark_published(&zero).unwrap();
    let three = owner.at(slot(3)).custody.prepare(3, &template()).unwrap();
    assert!(owner.custody.mark_published(b"not a record").is_err());
    owner.custody.mark_published(&three).unwrap();
    assert_eq!(owner.custody.published(), Some(three));
    // An older record, neither prepared nor published now.
    assert!(matches!(
        owner.custody.mark_published(&zero),
        Err(CustodyError::NotPrepared)
    ));
}

#[test]
fn a_skipped_position_stays_skipped_across_a_restart() {
    let mut owner = Owner::new();
    owner.at(slot(3)).publish(3);
    for position in [0, 3, RESERVED, 64] {
        assert!(matches!(
            owner.custody.skip(position),
            Err(CustodyError::NotSkippable(p)) if p == position
        ));
    }
    owner.custody.skip(4).unwrap();
    owner.at(slot(4));
    owner = owner.restart();
    assert_eq!(owner.custody.due(), Due::Skipped(4));
    assert!(owner.custody.prepare(4, &template()).is_err());
    owner.at(slot(5));
    assert_eq!(owner.seq(&owner.publish(5)), 5);
}

#[test]
fn a_template_must_leave_the_filled_fields_to_the_custody() {
    let owner = Owner::new();
    owner.at(slot(1));
    let mut with_seq = template();
    with_seq["seq"] = json!(1);
    let mut with_key = template();
    with_key["verificationMethod"][0]["publicKeyJwk"]["pub"] = json!("AAAA");
    for (template, field) in [(with_seq, "seq"), (with_key, "pub")] {
        assert!(matches!(
            owner.custody.prepare(1, &template),
            Err(CustodyError::Template(f)) if f == field
        ));
    }
    assert_eq!(owner.seq(&owner.custody.pending().unwrap()), 0);
    assert_eq!(owner.custody.due(), Due::Position(1));
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_custody() {
    use std::os::unix::fs::PermissionsExt;
    let owner = Owner::new();
    let mode = |name: &str| {
        std::fs::metadata(owner.dir.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(""), 0o700);
    for file in ["tree", "secrets", "state"] {
        assert_eq!(mode(file), 0o600, "{file}");
    }
}

/// The verifier runs without the custody's lock, so it may read the
/// custody itself.
#[test]
fn the_verifier_may_call_back_into_the_custody() {
    struct Asking<'a>(&'a FileCustody);
    impl ActivationVerifier for Asking<'_> {
        fn verify(&self, _: &str, position: u64, _: &[u8]) -> bool {
            self.0.due() == Due::Position(position - 1)
        }
    }
    let owner = Owner::new();
    owner.at(slot(2)).publish(2);
    let three = owner
        .custody
        .activate_early(3, &template(), b"", &Asking(&owner.custody))
        .unwrap();
    assert_eq!(owner.seq(&three), 3);
}

/// A record too long for the network to carry is refused before its
/// position is activated: the position is still due, for a shorter
/// template. At provisioning nothing is written, and the directory can be
/// provisioned again.
#[test]
fn a_record_too_long_to_publish_activates_nothing() {
    let mut long = template();
    long["service"][0]["serviceEndpoint"] = json!(format!(
        "https://device.example/{}",
        "a".repeat(MAX_RECORD_LEN)
    ));
    let too_long = |result: Result<Vec<u8>, CustodyError>| {
        matches!(
            result,
            Err(CustodyError::Owner(OwnerError::Form(FormError::TooLong)))
        )
    };

    let owner = Owner::new();
    owner.at(slot(1));
    assert!(too_long(owner.custody.prepare(1, &long)));
    assert_eq!(owner.custody.due(), Due::Position(1));
    let one = owner.custody.prepare(1, &template()).unwrap();
    assert_eq!(owner.seq(&one), 1);

    let dir = TestDir::new();
    let calendar = Calendar::new(START, INTERVAL).unwrap();
    let provision = |template: &Value| {
        FileCustody::provision_with(
            dir.path().to_path_buf(),
            calendar,
            template,
            clock(&owner.now),
        )
    };
    assert!(too_long(provision(&long).map(|_| vec![])));
    assert!(provision(&template()).is_ok());
}

/// Position 0 is signed at provisioning, since the genesis commits its
/// body: it is the position due from then until the end of its slot, also
/// before the start. Position 1 falls due at its boundary, not before.
#[test]
fn position_zero_is_due_from_provisioning_until_the_end_of_its_slot() {
    let dir = TestDir::new();
    let now = Arc::new(AtomicU64::new(START - DAY));
    let calendar = Calendar::new(START, INTERVAL).unwrap();
    let custody =
        FileCustody::provision_with(dir.path().to_path_buf(), calendar, &template(), clock(&now))
            .unwrap();
    let zero = custody.pending().unwrap();
    assert_eq!(custody.due(), Due::Position(0));
    assert_eq!(custody.prepare(0, &template()).unwrap(), zero);
    assert!(matches!(
        custody.prepare(1, &template()),
        Err(CustodyError::NotDue { requested: 1, .. })
    ));
    for (at, due) in [(START, 0), (slot(1) - 1, 0), (slot(1), 1)] {
        now.store(at, Ordering::SeqCst);
        assert_eq!(custody.due(), Due::Position(due), "at {at}");
    }
}

/// A bit the device flips in a file of the custody is refused, never
/// trusted. In `state` the highest activated position 1 would become 0, and
/// position 1 would be signed again; in `tree` a week would become about 19
/// hours, and positions would be consumed early. `secrets` is checked when a
/// position is signed: the custody still opens and serves its published
/// record, and activates nothing.
#[test]
fn a_custody_file_whose_bytes_changed_is_refused() {
    let flip = |dir: &TestDir, name: &str, at: usize, bit: u8| {
        let path = dir.path().join(name);
        let original = std::fs::read(&path).unwrap();
        let mut damaged = original.clone();
        damaged[at] ^= 1 << bit;
        std::fs::write(&path, damaged).unwrap();
        original
    };
    let open = |dir: &TestDir, now: &Arc<AtomicU64>| {
        FileCustody::open_with(dir.path().to_path_buf(), clock(now))
    };

    let owner = Owner::new();
    let zero = owner.publish(0);
    owner.at(slot(1));
    let one = owner.custody.prepare(1, &template()).unwrap();
    let (dir, now) = owner.close();
    // After the 6 bytes of the header: in `state` the highest activated
    // position, 8 bytes big-endian, whose last bit turns 1 into 0; in `tree`
    // the start, then the interval, whose bit 29 is set in a week of
    // milliseconds.
    for (name, at, bit) in [("state", 13, 0), ("tree", 18, 5)] {
        let original = flip(&dir, name, at, bit);
        assert!(
            matches!(open(&dir, &now), Err(CustodyError::Damaged(file)) if file == name),
            "{name}"
        );
        std::fs::write(dir.path().join(name), original).unwrap();
    }

    // The seed of position 2, after the header and the 64-byte secrets of
    // positions 0 and 1.
    flip(&dir, "secrets", 6 + 2 * 64, 1);
    let custody = open(&dir, &now).unwrap();
    assert_eq!(custody.pending(), Some(one));
    assert_eq!(custody.published(), Some(zero.clone()));
    assert!(signature_verifies(&zero));
    now.store(slot(2), Ordering::SeqCst);
    assert!(matches!(
        custody.prepare(2, &template()),
        Err(CustodyError::Damaged("secrets"))
    ));
    assert_eq!(custody.due(), Due::Position(2));
}
