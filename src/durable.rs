//! The files of a persistent replica store, one per key.
//!
//! A file holds a record with its expiry or, once the record has expired,
//! the highest position accepted for the key and until when it is
//! remembered. It is replaced by writing a temporary file, flushing it to
//! the device, renaming it over the old one and flushing the directory. On
//! a journaling file system such as ext4 a power cut then leaves the old
//! file or the new one, never a mix of them.
//!
//! A record file is written when its record changes, never to renew it.
//! The expiries that renewals moved later are kept apart, all in one file,
//! `renewals`, each with the SHA-256 of the record it renews: a renewal
//! rewrites a few bytes per record instead of every record, and applies
//! only to the exact record it renewed, never to one written after it.
//!
//! Each file ends with the SHA-256 of the bytes before it. A file whose
//! bytes the device changed, such as a flipped bit on an SD card, is not
//! loaded, as a file that cannot be read: the store would otherwise serve,
//! and keep against valid copies, a record whose signature no longer
//! verifies, or remember a position that was never accepted. A damaged
//! file of renewals is ignored, and the records keep the expiries of their
//! own files. A writer that can change the files can also recompute the
//! hash: it is no defence against the host.
//!
//! One store at a time holds a directory (`lock_dir`), from before it reads
//! it until it is dropped. Each store decides from its own map of the
//! files, under the locks of its own entries: two stores on one directory
//! both acknowledged a record for one key, and only the file written last
//! survived.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::utils::{digest_bytes, ID_LEN};

const MAGIC: &[u8; 4] = b"AKRS";
const VERSION: u8 = 2;
const RECORD: u8 = 1;
const MARKER: u8 = 2;
const RENEWALS: u8 = 3;
const HEADER_LEN: usize = MAGIC.len() + 2;
const CHECKSUM_LEN: usize = ID_LEN;
const EXTENSION: &str = "rec";
const TEMPORARY: &str = "tmp";
const RENEWALS_FILE: &str = "renewals";
const LOCK: &str = "lock";

/// What a file holds for its key. Times are milliseconds since the Unix
/// epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stored {
    /// A record, the expiry its file holds, and the later expiry a renewal
    /// of this exact record gave it, if any.
    Record {
        value: Vec<u8>,
        expires: u64,
        renewed: Option<u64>,
    },
    /// The position of a record that expired, remembered until `until`,
    /// and the SHA-256 of that record; `None` in a marker written before
    /// markers kept it, 16 bytes of position and deadline alone.
    Marker {
        seq: u64,
        until: u64,
        digest: Option<[u8; ID_LEN]>,
    },
}

/// The renewals of a file of renewals: by key, the SHA-256 of the record
/// each renews and its later expiry.
type Renewed = HashMap<Vec<u8>, ([u8; ID_LEN], u64)>;

/// The bytes of one renewal of a key of `ID_LEN` bytes in the file of
/// renewals: the length of the key, the key, the SHA-256 of the record and
/// the expiry.
const RENEWAL_LEN: usize = 2 + ID_LEN + ID_LEN + 8;

/// The file of renewals as it is built, one renewal at a time, for
/// `write_renewals`: the renewals go straight into the bytes of the file,
/// sized once, rather than into a list copied into them afterwards.
#[derive(Debug)]
pub(crate) struct Renewals {
    bytes: Vec<u8>,
    count: usize,
}

impl Renewals {
    /// Room for `entries` renewals of keys of `ID_LEN` bytes and the
    /// SHA-256 that ends the file, in one allocation.
    pub(crate) fn with_capacity(entries: usize) -> Self {
        let mut bytes = Vec::with_capacity(HEADER_LEN + entries * RENEWAL_LEN + CHECKSUM_LEN);
        bytes.extend_from_slice(&header(RENEWALS));
        Self { bytes, count: 0 }
    }

    /// A later expiry for the record of `key` whose SHA-256 is `record`.
    pub(crate) fn push(
        &mut self,
        key: &[u8],
        record: &[u8; ID_LEN],
        expires: u64,
    ) -> io::Result<()> {
        let len = u16::try_from(key.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "key too long"))?;
        self.bytes.extend_from_slice(&len.to_be_bytes());
        self.bytes.extend_from_slice(key);
        self.bytes.extend_from_slice(record);
        self.bytes.extend_from_slice(&expires.to_be_bytes());
        self.count += 1;
        Ok(())
    }

    /// How many renewals it holds.
    pub(crate) fn count(&self) -> usize {
        self.count
    }
}

/// The directory of a persistent store.
#[derive(Debug)]
pub(crate) struct DurableDir {
    dir: PathBuf,
    _lock: File,
}

impl DurableDir {
    /// The directory `dir`, created if missing, held by this store until it
    /// is dropped: `WouldBlock` while another store holds it.
    pub(crate) fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let lock = lock_dir(&dir)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} is held by another store", dir.display()),
            )
        })?;
        Ok(Self { dir, _lock: lock })
    }

    fn path(&self, key: &[u8], extension: &str) -> PathBuf {
        self.dir.join(format!("{}.{extension}", hex::encode(key)))
    }

    /// Make the file of `key` hold the record `value`, which expires at
    /// `expires`, durably, before returning: `Written::NotFlushed` when the
    /// file is in place but its directory could not be flushed.
    pub(crate) fn write_record(
        &self,
        key: &[u8],
        value: &[u8],
        expires: u64,
    ) -> io::Result<Written> {
        let mut bytes = header(RECORD);
        bytes.extend_from_slice(&expires.to_be_bytes());
        bytes.extend_from_slice(value);
        self.replace(key, &bytes)
    }

    /// Make the file of `key` hold the marker of position `seq`, remembered
    /// until `until`, with `digest`, the SHA-256 of the record that expired
    /// there, durably, before returning.
    pub(crate) fn write_marker(
        &self,
        key: &[u8],
        seq: u64,
        until: u64,
        digest: &[u8; ID_LEN],
    ) -> io::Result<()> {
        let mut bytes = header(MARKER);
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(&until.to_be_bytes());
        bytes.extend_from_slice(digest);
        self.replace(key, &bytes)?.durably()
    }

    fn replace(&self, key: &[u8], bytes: &[u8]) -> io::Result<Written> {
        write_durably(
            &self.dir,
            &self.path(key, TEMPORARY),
            &self.path(key, EXTENSION),
            &seal(bytes),
            false,
        )
    }

    /// Make the file of renewals hold `renewals`, and only them, durably,
    /// before returning.
    pub(crate) fn write_renewals(&self, renewals: Renewals) -> io::Result<()> {
        let mut bytes = renewals.bytes;
        let checksum = digest_bytes(&bytes);
        bytes.extend_from_slice(&checksum);
        let target = self.dir.join(RENEWALS_FILE);
        let temporary = target.with_extension(TEMPORARY);
        write_durably(&self.dir, &temporary, &target, &bytes, false)?.durably()
    }

    /// The renewals the file of renewals holds, by key; none if it is
    /// missing, or damaged, which is logged.
    fn renewals(&self) -> Renewed {
        let path = self.dir.join(RENEWALS_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return HashMap::new(),
            Err(error) => {
                log::warn!("storage: cannot read {}: {error}", path.display());
                return HashMap::new();
            }
        };
        decode_renewals(&bytes).unwrap_or_else(|| {
            log::warn!(
                "storage: {} is damaged, records keep the expiries of their files",
                path.display()
            );
            HashMap::new()
        })
    }

    /// Remove the file of `key`, if any.
    pub(crate) fn remove(&self, key: &[u8]) -> io::Result<()> {
        match fs::remove_file(self.path(key, EXTENSION)) {
            Ok(()) => sync_dir(&self.dir),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Every key and what its file holds, a record with the later expiry a
    /// renewal of its exact bytes gave it, given to `take` one file at a
    /// time, in the order of the keys: one record is read before `take`
    /// keeps or drops it, so that opening a directory holds what the store
    /// keeps, the names of the files and the renewals, and one record at a
    /// time. Reading every file first took the memory of the whole
    /// directory, whatever the budget. The names
    /// are listed before any file is read, so that a file `take` writes,
    /// renamed into place as a new entry, is not read again. An error of
    /// `take` ends the load.
    ///
    /// Only the files of keys are read, and no file is removed: a temporary
    /// file a crash left before its rename is never loaded, and the next
    /// write of its key starts from a new one (`write_durably`). Removing
    /// every `.tmp` file also removed files of other programs in the
    /// directory. A file that cannot be read is logged and left where it
    /// is.
    pub(crate) fn load_each(
        &self,
        mut take: impl FnMut(Vec<u8>, Stored) -> io::Result<()>,
    ) -> io::Result<()> {
        let renewals = self.renewals();
        let mut paths = vec![];
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().and_then(|extension| extension.to_str()) == Some(EXTENSION) {
                paths.push(path);
            }
        }
        paths.sort();
        for path in paths {
            let key = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| hex::decode(stem).ok());
            match (key, fs::read(&path).ok().as_deref().and_then(decode)) {
                (Some(key), Some(Stored::Record { value, expires, .. })) => {
                    let renewed = renewals
                        .get(&key)
                        .filter(|(record, later)| {
                            *later > expires && *record == digest_bytes(&value)
                        })
                        .map(|(_, later)| *later);
                    let record = Stored::Record {
                        value,
                        expires,
                        renewed,
                    };
                    take(key, record)?;
                }
                (Some(key), Some(marker)) => take(key, marker)?,
                _ => log::warn!("storage: cannot read {}, left as is", path.display()),
            }
        }
        Ok(())
    }

    /// The record the file of `key` holds, if its bytes match the SHA-256
    /// that ends the file: `None` for a marker, a missing file, or one that
    /// cannot be read or does not match, which `load_each` leaves unread as
    /// well.
    pub(crate) fn read_record(&self, key: &[u8]) -> Option<Vec<u8>> {
        match fs::read(self.path(key, EXTENSION))
            .ok()
            .as_deref()
            .and_then(decode)?
        {
            Stored::Record { value, .. } => Some(value),
            Stored::Marker { .. } => None,
        }
    }

    /// Every key and what its file holds, all at once.
    #[cfg(test)]
    pub(crate) fn load(&self) -> io::Result<Vec<(Vec<u8>, Stored)>> {
        let mut entries = vec![];
        self.load_each(|key, stored| {
            entries.push((key, stored));
            Ok(())
        })?;
        Ok(entries)
    }
}

/// How a write of `write_durably` that reached the rename went.
#[must_use]
pub(crate) enum Written {
    /// In place and flushed, its directory too: it survives a power cut.
    Durably,
    /// Renamed into place, but its directory could not be flushed: a
    /// restart finds it, a power cut may not. The caller must not take it
    /// for unchanged: memory follows what the directory now holds.
    NotFlushed(io::Error),
}

impl Written {
    /// For a caller that needs no more than durable or not: an error when
    /// the directory was not flushed.
    pub(crate) fn durably(self) -> io::Result<()> {
        match self {
            Self::Durably => Ok(()),
            Self::NotFlushed(error) => Err(error),
        }
    }
}

/// Make `target`, a file of `dir`, hold `bytes`: written to `temporary`,
/// flushed to the device, renamed over `target`, and the directory
/// flushed. With `owner_only` only the owner of the process can read or
/// write the file. An error means `target` is unchanged; once it has been
/// renamed, a failed flush of the directory is `Written::NotFlushed`.
pub(crate) fn write_durably(
    dir: &Path,
    temporary: &Path,
    target: &Path,
    bytes: &[u8],
    owner_only: bool,
) -> io::Result<Written> {
    // A temporary file left by a crash keeps its permissions when opened
    // again: start from a new one.
    match fs::remove_file(temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = owner_only;
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, target)?;
    Ok(match sync_dir(dir) {
        Ok(()) => Written::Durably,
        Err(error) => Written::NotFlushed(error),
    })
}

/// The exclusive lock of `dir`, held while the returned file is open, or
/// `None` at once, rather than waiting, while another instance holds it.
/// It is `flock` on Unix, held by the open file rather than by the
/// process, so a second instance in the same process is refused too (a
/// POSIX record lock would let it through), and the kernel releases it
/// when the process ends, so a crash leaves nothing to remove.
pub(crate) fn lock_dir(dir: &Path) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(dir.join(LOCK))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// A rename or a removal is durable once its directory is.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// `| "AKRS" | version | kind | ... | SHA-256 |`, integers big-endian: a
/// record is its expiry and its bytes, a marker its position and its
/// deadline, the file of renewals a list of `| key length (2) | key |
/// SHA-256 of the record | expiry |`, and the hash covers everything before
/// it.
fn header(kind: u8) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(VERSION);
    bytes.push(kind);
    bytes
}

/// `bytes` followed by their SHA-256.
fn seal(bytes: &[u8]) -> Vec<u8> {
    let mut sealed = bytes.to_vec();
    sealed.extend_from_slice(&digest_bytes(bytes));
    sealed
}

/// The kind and the body of a file whose hash and header hold.
fn unseal(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let (sealed, checksum) = bytes.split_at_checked(bytes.len().checked_sub(CHECKSUM_LEN)?)?;
    if digest_bytes(sealed) != checksum {
        return None;
    }
    let (header, body) = sealed.split_at_checked(HEADER_LEN)?;
    if &header[..MAGIC.len()] != MAGIC || header[MAGIC.len()] != VERSION {
        return None;
    }
    Some((header[MAGIC.len() + 1], body))
}

fn number(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn decode(bytes: &[u8]) -> Option<Stored> {
    match unseal(bytes)? {
        (RECORD, body) => Some(Stored::Record {
            expires: number(body, 0)?,
            value: body.get(8..)?.to_vec(),
            renewed: None,
        }),
        (MARKER, body) if body.len() == 16 || body.len() == 16 + ID_LEN => Some(Stored::Marker {
            seq: number(body, 0)?,
            until: number(body, 8)?,
            digest: body.get(16..).and_then(|digest| digest.try_into().ok()),
        }),
        _ => None,
    }
}

fn decode_renewals(bytes: &[u8]) -> Option<Renewed> {
    let (RENEWALS, mut body) = unseal(bytes)? else {
        return None;
    };
    let mut renewals = HashMap::new();
    while !body.is_empty() {
        let (len, rest) = body.split_first_chunk::<2>()?;
        let (key, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        let (record, rest) = rest.split_first_chunk::<ID_LEN>()?;
        let expires = number(rest, 0)?;
        renewals.insert(key.to_vec(), (*record, expires));
        body = &rest[8..];
    }
    Some(renewals)
}

#[cfg(test)]
pub(crate) mod test_dir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// A fresh directory under the system's temporary directory, removed
    /// when dropped.
    pub(crate) struct TestDir(PathBuf);

    impl TestDir {
        pub(crate) fn new() -> Self {
            let name = format!(
                "akrs-{}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
                rand::random::<u32>()
            );
            Self(std::env::temp_dir().join(name))
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            set_read_only(&self.0, false);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// How many files `dir` holds, the lock of its store aside.
    pub(crate) fn files_in(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().file_name() != super::LOCK)
            .count()
    }

    /// Make `dir` let files be written and renamed in it but refuse to be
    /// opened itself, so that its flush fails after a rename (`refuse`), or
    /// open to its owner again. `false` when the process opens it anyway, as
    /// root can.
    pub(crate) fn refuse_directory_flush(dir: &Path, refuse: bool) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let mode = if refuse { 0o300 } else { 0o700 };
        if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).is_err() {
            return false;
        }
        refuse != std::fs::File::open(dir).is_ok()
    }

    /// Make `dir` refuse new files, or accept them again. `false` when the
    /// process can write there anyway, as root can.
    pub(crate) fn set_read_only(dir: &Path, read_only: bool) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let mode = if read_only { 0o555 } else { 0o755 };
        if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).is_err() {
            return false;
        }
        let probe = dir.join("probe");
        let writable = std::fs::write(&probe, b"").is_ok();
        let _ = std::fs::remove_file(&probe);
        read_only != writable
    }
}

#[cfg(test)]
mod tests {
    use super::test_dir::{files_in, TestDir};
    use super::*;

    #[test]
    fn records_and_markers_read_back_as_written() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        store
            .write_record(&[1; 32], b"record", 1_700_000_000_000)
            .and_then(Written::durably)
            .unwrap();
        store.write_marker(&[2; 32], 6, 42, &[9; 32]).unwrap();
        let record = Stored::Record {
            value: b"record".to_vec(),
            expires: 1_700_000_000_000,
            renewed: None,
        };
        let marker = Stored::Marker {
            seq: 6,
            until: 42,
            digest: Some([9; 32]),
        };
        let mut loaded = store.load().unwrap();
        loaded.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(loaded, vec![(vec![1; 32], record), (vec![2; 32], marker)]);
    }

    #[test]
    fn a_write_replaces_the_file_and_a_removal_deletes_it() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        store.write_marker(&[1; 32], 5, 1, &[9; 32]).unwrap();
        store.write_marker(&[1; 32], 6, 2, &[9; 32]).unwrap();
        let six = Stored::Marker {
            seq: 6,
            until: 2,
            digest: Some([9; 32]),
        };
        assert_eq!(store.load().unwrap(), vec![(vec![1; 32], six)]);
        store.remove(&[1; 32]).unwrap();
        store.remove(&[1; 32]).unwrap();
        assert!(store.load().unwrap().is_empty());
    }

    fn write_legacy_marker(store: &DurableDir, key: &[u8; 32]) {
        let mut bytes = header(MARKER);
        bytes.extend_from_slice(&6u64.to_be_bytes());
        bytes.extend_from_slice(&42u64.to_be_bytes());
        store
            .replace(key, &bytes)
            .and_then(Written::durably)
            .unwrap();
    }

    /// A marker written before markers kept the SHA-256 of their record,
    /// its position and deadline alone, still loads, without it.
    #[test]
    fn a_marker_without_the_sha_256_of_its_record_still_loads() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        write_legacy_marker(&store, &[1; 32]);
        let six = Stored::Marker {
            seq: 6,
            until: 42,
            digest: None,
        };
        assert_eq!(store.load().unwrap(), vec![(vec![1; 32], six)]);
    }

    /// The shorter file still needs the full marker budget in memory.
    /// A failed open must leave the position and its deadline intact.
    #[test]
    fn a_legacy_marker_needs_the_full_budget_until_its_deadline() -> io::Result<()> {
        use crate::storage::ForgetfulStorage;
        use std::sync::Arc;

        let dir = TestDir::new();
        write_legacy_marker(&DurableDir::open(dir.path().to_path_buf())?, &[1; 32]);
        let open = |budget, now| {
            ForgetfulStorage::open(dir.path().to_path_buf(), 100, budget, Arc::new(move || now))
        };
        let budget = 32 + 48; // key, position, deadline and room for the digest
        assert!(matches!(open(budget - 1, 41), Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        let store = open(budget, 41)?;
        assert_eq!(store.current_storage_bytes(), budget);
        let (record, marker) = store.snapshot(&[1; 32]);
        assert_eq!(record, None);
        let marker = marker.expect("legacy position");
        assert_eq!(marker.digest, None);
        assert!(!marker.accepts(5, || [9; 32]));
        assert!(marker.accepts(6, || [9; 32]));
        assert!(!marker.holds(6, || [9; 32]));
        drop(store);

        let expired = open(budget - 1, 42)?;
        assert_eq!(expired.snapshot(&[1; 32]), (None, None));
        assert_eq!(expired.current_storage_bytes(), 0);
        Ok(())
    }

    #[test]
    fn a_write_over_a_legacy_marker_checks_only_the_position() -> io::Result<()> {
        use crate::auth_handler::test_tree::TreeOwner;
        use crate::storage::{
            ForgetfulStorage, IStorage, StorageWriteStatus, DEFAULT_MAX_STORAGE_BYTES,
        };
        use std::sync::Arc;

        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let dir = TestDir::new();
        write_legacy_marker(&DurableDir::open(dir.path().to_path_buf())?, &owner.key);
        let store = ForgetfulStorage::open(
            dir.path().to_path_buf(),
            100,
            DEFAULT_MAX_STORAGE_BYTES,
            Arc::new(|| 41),
        )?;
        assert_eq!(
            store.insert_if_absent(owner.key.to_vec(), v5),
            StorageWriteStatus::Conflict
        );
        assert_eq!(
            store.insert_if_absent(owner.key.to_vec(), v6.clone()),
            StorageWriteStatus::Stored
        );
        assert_eq!(store.snapshot(&owner.key), (Some(v6), None));
        Ok(())
    }

    /// Opening a directory removes no file the store did not write: not one
    /// whose name ends in `.tmp`, whatever the rest of its name, nor one
    /// named as a temporary file of the store could be.
    #[test]
    fn opening_a_directory_removes_no_file() {
        let dir = TestDir::new();
        std::fs::create_dir_all(dir.path()).unwrap();
        let others: Vec<_> = [
            "provisioning.tmp",
            "deadbeef.tmp",
            "ABCD.tmp",
            "renewals.tmp",
        ]
        .iter()
        .map(|name| dir.path().join(name))
        .collect();
        for path in &others {
            std::fs::write(path, b"not the store's").unwrap();
        }
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        assert!(store.load().unwrap().is_empty());
        assert!(others.iter().all(|path| path.exists()));
    }

    /// A crash before the rename leaves the temporary file and the old one:
    /// the old one is read, the temporary one is not loaded, and the next
    /// write of the key starts from a new temporary file and renames it
    /// into place.
    #[test]
    fn a_temporary_file_left_by_a_crash_is_not_loaded_and_the_next_write_replaces_it() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        store.write_marker(&[1; 32], 5, 1, &[9; 32]).unwrap();
        let five = Stored::Marker {
            seq: 5,
            until: 1,
            digest: Some([9; 32]),
        };
        let half_written = dir.path().join(format!("{}.tmp", hex::encode([1u8; 32])));
        std::fs::write(&half_written, b"AKRS\x01").unwrap();
        assert_eq!(store.load().unwrap(), vec![(vec![1; 32], five)]);
        assert!(half_written.exists());

        store.write_marker(&[1; 32], 6, 2, &[9; 32]).unwrap();
        let six = Stored::Marker {
            seq: 6,
            until: 2,
            digest: Some([9; 32]),
        };
        assert!(!half_written.exists());
        assert_eq!(store.load().unwrap(), vec![(vec![1; 32], six)]);
    }

    /// A byte changed on the device, in a record or in a marker: the file is
    /// not loaded, and is left as it is.
    #[test]
    fn a_file_whose_bytes_changed_is_skipped_and_kept() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        store
            .write_record(&[1; 32], b"record", 7)
            .and_then(Written::durably)
            .unwrap();
        store.write_marker(&[2; 32], 6, 42, &[9; 32]).unwrap();
        for (key, at) in [([1u8; 32], HEADER_LEN + 8 + 2), ([2u8; 32], HEADER_LEN + 7)] {
            let path = dir.path().join(format!("{}.rec", hex::encode(key)));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[at] ^= 0x01;
            std::fs::write(&path, &bytes).unwrap();
        }
        assert!(store.load().unwrap().is_empty());
        assert_eq!(files_in(dir.path()), 2);
    }

    /// A renewal moves the expiry of the exact record it renewed, and only
    /// later: not that of another record under the same key. A damaged file
    /// of renewals moves nothing.
    #[test]
    fn a_renewal_applies_only_to_the_record_it_renewed() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        for (key, value) in [(1u8, &b"six"[..]), (2, b"seven"), (3, b"eight")] {
            store
                .write_record(&[key; 32], value, 100)
                .and_then(Written::durably)
                .unwrap();
        }
        let mut renewals = Renewals::with_capacity(3);
        for (key, record, expires) in [(1u8, &b"six"[..], 200), (2, b"six", 200), (3, b"eight", 50)]
        {
            renewals
                .push(&[key; 32], &digest_bytes(record), expires)
                .unwrap();
        }
        store.write_renewals(renewals).unwrap();
        let renewed = || -> Vec<Option<u64>> {
            let mut loaded = store.load().unwrap();
            loaded.sort_by(|a, b| a.0.cmp(&b.0));
            loaded
                .into_iter()
                .map(|(_, stored)| match stored {
                    Stored::Record { renewed, .. } => renewed,
                    Stored::Marker { .. } => None,
                })
                .collect()
        };
        assert_eq!(renewed(), vec![Some(200), None, None]);

        let path = dir.path().join(RENEWALS_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[HEADER_LEN + 2] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(renewed(), vec![None, None, None]);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_skipped() {
        let dir = TestDir::new();
        let store = DurableDir::open(dir.path().to_path_buf()).unwrap();
        for bytes in [
            &b"AKRS"[..],
            b"XXXX\x01\x02",
            b"AKRS\x09\x02",
            b"AKRS\x01\x02short",
        ] {
            std::fs::write(
                dir.path().join(format!("{}.rec", hex::encode([3u8; 32]))),
                bytes,
            )
            .unwrap();
            assert!(store.load().unwrap().is_empty(), "{bytes:?}");
        }
    }
}
