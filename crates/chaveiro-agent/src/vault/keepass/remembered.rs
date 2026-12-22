// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon keeps about a KeePass database between two unlocks: the public halves
//! of its SSH keys, so the agent lists them while the database is locked and using one
//! asks for the password, and the key derivation settings it last opened with, so a file
//! that comes back with weaker ones is noticed.
//!
//! It is one small file in the cache directory, with nothing secret in it and nothing
//! that authenticates it: what it says is who the keys are, never what they may do, and a
//! key it names that the database no longer holds is simply not there once unlocked.

use std::fs;
use std::io;
use std::path::Path;

use chaveiro_core::kdf::{Argon2Variant, KdfCost};
use chaveiro_platform::safe_replace::{ReplaceSteps, replace_file};
use serde_json::{Value, json};

use crate::vault::VaultSshKey;

/// The file's name in the vault's cache directory.
pub(super) const FILE_NAME: &str = "keepass.json";
/// The format this code writes and reads.
const VERSION: u64 = 1;
/// More than any record this code writes: 100000 keys would not fill it.
const MAX_BYTES: u64 = 64 << 20;

/// One SSH key as the record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RememberedKey {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) public_key: String,
}

/// What is kept about one database.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Remembered {
    /// The key derivation settings the database last opened with.
    pub(super) kdf: Option<KdfCost>,
    /// The SSH keys it then held.
    pub(super) keys: Vec<RememberedKey>,
}

impl Remembered {
    /// What `unlocked` lists, for the record: the keys that have a public half.
    pub(super) fn keys_of(unlocked: &[VaultSshKey]) -> Vec<RememberedKey> {
        unlocked
            .iter()
            .filter_map(|key| {
                Some(RememberedKey {
                    id: key.id.clone(),
                    name: key.name.clone(),
                    public_key: key.public_key.clone()?,
                })
            })
            .collect()
    }

    /// The keys as a locked vault lists them: without a policy, which only the unlocked
    /// database can say.
    pub(super) fn ssh_keys(&self) -> Vec<VaultSshKey> {
        self.keys
            .iter()
            .map(|key| VaultSshKey {
                id: key.id.clone(),
                name: key.name.clone(),
                public_key: Some(key.public_key.clone()),
                policy: None,
            })
            .collect()
    }

    /// Reads the record at `file` when it is about the database at `database`. A record
    /// that is missing, unreadable, of another format or about another database is no
    /// record: the next unlock writes a new one.
    pub(super) fn load(file: &Path, database: &Path) -> Self {
        Self::read(file, database).unwrap_or_default()
    }

    fn read(file: &Path, database: &Path) -> Option<Self> {
        if fs::metadata(file).ok()?.len() > MAX_BYTES {
            return None;
        }
        let record: Value = serde_json::from_slice(&fs::read(file).ok()?).ok()?;
        if record.get("v")?.as_u64()? != VERSION
            || record.get("database")?.as_str()? != database.to_string_lossy()
        {
            return None;
        }
        let text = |value: &Value, name: &str| Some(value.get(name)?.as_str()?.to_owned());
        let keys = record
            .get("keys")?
            .as_array()?
            .iter()
            .filter_map(|key| {
                Some(RememberedKey {
                    id: text(key, "id")?,
                    name: text(key, "name")?,
                    public_key: text(key, "public_key")?,
                })
            })
            .collect();
        Some(Self { kdf: record.get("kdf").and_then(kdf_from_json), keys })
    }

    /// Writes the record for the database at `database` to `file`, replacing the one
    /// there in one step, as [`replace_file`] does with `steps`.
    pub(super) fn store(
        &self,
        file: &Path,
        database: &Path,
        steps: &dyn ReplaceSteps,
    ) -> io::Result<()> {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|key| json!({ "id": key.id, "name": key.name, "public_key": key.public_key }))
            .collect();
        let record = json!({
            "v": VERSION,
            "database": database.to_string_lossy(),
            "kdf": self.kdf.as_ref().map(kdf_to_json),
            "keys": keys,
        });
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        let directory = file.parent().unwrap_or_else(|| Path::new("."));
        create_private_directory(directory)?;
        replace_file(file, &bytes, steps, &mut |temporary| {
            // The user's alone, where the replacement would keep a looser mode of the old
            // record.
            #[cfg(unix)]
            fs::set_permissions(temporary, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            #[cfg(not(unix))]
            let _ = temporary;
            Ok(())
        })
    }
}

/// Creates `directory` for the user alone (0700 on Unix) when it is missing.
fn create_private_directory(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)
}

fn kdf_to_json(kdf: &KdfCost) -> Value {
    match *kdf {
        KdfCost::AesKdf { rounds } => json!({ "algorithm": "aes-kdf", "rounds": rounds }),
        KdfCost::Pbkdf2 { iterations } => {
            json!({ "algorithm": "pbkdf2", "iterations": iterations })
        }
        KdfCost::Argon2 { variant, iterations, memory_kib, parallelism } => json!({
            "algorithm": match variant {
                Argon2Variant::D => "argon2d",
                Argon2Variant::Id => "argon2id",
            },
            "iterations": iterations,
            "memory_kib": memory_kib,
            "parallelism": parallelism,
        }),
    }
}

fn kdf_from_json(kdf: &Value) -> Option<KdfCost> {
    let number = |name: &str| kdf.get(name)?.as_u64();
    let argon2 = |variant| {
        Some(KdfCost::Argon2 {
            variant,
            iterations: number("iterations")?,
            memory_kib: number("memory_kib")?,
            parallelism: number("parallelism")?,
        })
    };
    match kdf.get("algorithm")?.as_str()? {
        "aes-kdf" => Some(KdfCost::AesKdf { rounds: number("rounds")? }),
        "pbkdf2" => Some(KdfCost::Pbkdf2 { iterations: number("iterations")? }),
        "argon2d" => argon2(Argon2Variant::D),
        "argon2id" => argon2(Argon2Variant::Id),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use chaveiro_platform::safe_replace::SystemSteps;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-test-keepass-remembered-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        directory
    }

    fn sample() -> Remembered {
        Remembered {
            kdf: Some(KdfCost::Argon2 {
                variant: Argon2Variant::D,
                iterations: 2,
                memory_kib: 65536,
                parallelism: 2,
            }),
            keys: vec![RememberedKey {
                id: "0a".repeat(16),
                name: "Deploy key".into(),
                public_key: "ssh-ed25519 AAAA".into(),
            }],
        }
    }

    #[test]
    fn a_record_reads_back_for_its_database_and_for_no_other() {
        let directory = scratch("round-trip");
        let file = directory.join("vault").join(FILE_NAME);
        let database = Path::new("/home/ana/work.kdbx");

        assert_eq!(Remembered::load(&file, database), Remembered::default());
        sample().store(&file, database, &SystemSteps::new()).unwrap();
        assert_eq!(Remembered::load(&file, database), sample());
        // Stored again over the first, as every unlock does.
        sample().store(&file, database, &SystemSteps::new()).unwrap();
        assert_eq!(Remembered::load(&file, database), sample());
        assert_eq!(
            Remembered::load(&file, Path::new("/home/ana/other.kdbx")),
            Remembered::default(),
            "(record of another database): expected none"
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The real steps, noting which files were flushed once in place.
    #[derive(Default)]
    struct RecordingFlushes {
        real: SystemSteps,
        flushed: Mutex<Vec<PathBuf>>,
    }

    impl ReplaceSteps for RecordingFlushes {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            self.real.write_new(path, contents, permissions)
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.real.rename(from, to)
        }

        fn rename_new(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.real.rename_new(from, to)
        }

        fn flush_replacement(&self, target: &Path) -> io::Result<()> {
            self.flushed.lock().unwrap().push(target.to_path_buf());
            self.real.flush_replacement(target)
        }

        fn sync_directory(&self, directory: &Path) -> io::Result<()> {
            self.real.sync_directory(directory)
        }
    }

    #[test]
    fn a_stored_record_is_flushed_once_it_is_in_place() {
        let directory = scratch("flushed");
        let file = directory.join("vault").join(FILE_NAME);
        let database = Path::new("/home/ana/work.kdbx");
        let steps = RecordingFlushes::default();

        sample().store(&file, database, &steps).unwrap();
        sample().store(&file, database, &steps).unwrap();

        assert_eq!(
            *steps.flushed.lock().unwrap(),
            [file.clone(), file.clone()],
            "(record flushes): expected one after each store"
        );
        let left: Vec<_> = fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, [FILE_NAME], "(files beside the record): expected it alone");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_stored_record_is_the_users_alone_whatever_the_old_one_was() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = scratch("private");
        let file = directory.join("vault").join(FILE_NAME);
        let database = Path::new("/home/ana/work.kdbx");
        sample().store(&file, database, &SystemSteps::new()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        sample().store(&file, database, &SystemSteps::new()).unwrap();

        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600, "(record mode): expected 0600");
        assert_eq!(mode(file.parent().unwrap()), 0o700, "(directory mode): expected 0700");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn every_kind_of_key_derivation_reads_back_and_an_unknown_one_is_forgotten() {
        for kdf in [
            KdfCost::AesKdf { rounds: 60_000 },
            KdfCost::Pbkdf2 { iterations: 600_000 },
            KdfCost::Argon2 {
                variant: Argon2Variant::Id,
                iterations: 3,
                memory_kib: 1024,
                parallelism: 1,
            },
        ] {
            assert_eq!(kdf_from_json(&kdf_to_json(&kdf)), Some(kdf), "{kdf}");
        }
        assert_eq!(kdf_from_json(&json!({ "algorithm": "scrypt", "n": 1 })), None);
        assert_eq!(kdf_from_json(&json!({ "algorithm": "aes-kdf" })), None);
    }

    #[test]
    fn a_damaged_or_newer_record_is_no_record() {
        let directory = scratch("damaged");
        fs::create_dir_all(&directory).unwrap();
        let file = directory.join(FILE_NAME);
        let database = Path::new("/home/ana/work.kdbx");
        for content in [
            "not json".to_owned(),
            "{}".to_owned(),
            format!("{{\"v\":2,\"database\":\"{}\",\"keys\":[]}}", database.display()),
        ] {
            fs::write(&file, &content).unwrap();
            assert_eq!(Remembered::load(&file, database), Remembered::default(), "{content}");
        }
        // A key missing a part is left out; the rest of the record stands.
        fs::write(
            &file,
            format!(
                "{{\"v\":1,\"database\":\"{}\",\"keys\":[{{\"id\":\"a\"}},{{\"id\":\"b\",\
                 \"name\":\"n\",\"public_key\":\"k\"}}]}}",
                database.display()
            ),
        )
        .unwrap();
        let read = Remembered::load(&file, database);
        assert_eq!(read.kdf, None);
        assert_eq!(read.keys.len(), 1, "(keys): expected the whole one | received: {read:?}");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_record_lists_keys_without_a_policy_and_keeps_only_the_ones_with_a_public_half() {
        let unlocked = [
            VaultSshKey {
                id: "1".into(),
                name: "served".into(),
                public_key: Some("ssh-ed25519 AAAA".into()),
                policy: Some(chaveiro_core::policy::KeyPolicy::vault_default()),
            },
            VaultSshKey { id: "2".into(), name: "broken".into(), public_key: None, policy: None },
        ];
        let remembered = Remembered { kdf: None, keys: Remembered::keys_of(&unlocked) };
        assert_eq!(
            remembered.ssh_keys(),
            [VaultSshKey {
                id: "1".into(),
                name: "served".into(),
                public_key: Some("ssh-ed25519 AAAA".into()),
                policy: None,
            }]
        );
    }
}
