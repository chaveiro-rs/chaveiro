# chaveiro-kdbx fixtures

Real databases for `tests/fixtures.rs`. Everything in this directory is throwaway test data:
the passwords, the key files and the SSH keys protect nothing.

## How they were made

Client: **KeePassXC 2.7.10** (`keepassxc-cli`, Ubuntu package, run in WSL). Every database
starts from `source.xml` through `keepassxc-cli import`, so KeePassXC itself wrote the
KDBX bytes. Then, per database, `keepassxc-cli` added the attachments and the two SSH entries
(`mkdir`, `add`, `attachment-import`). `-t 100` was the lowest KDF target time the CLI accepts.

The CLI cannot choose the outer cipher or the KDF, and KeePassXC 2.7.10 writes KDBX 3.1
(AES-256, AES-KDF, Salsa20) unless a feature needs KDBX 4. Three fixtures therefore went through a
second step:

- `kdbx4-aes-kdf-aes`: KeePassXC wrote KDBX 4.0 because `source.xml` gets one entry custom-data
  item added (KDBX 3 cannot store it). Cipher AES-256, KDF AES-KDF.
- `kdbx4-argon2d-aes`, `kdbx4-argon2id-chacha20` and `kdbx4-aes-kdf-twofish`: **pykeepass
  4.2.0** loaded `kdbx4-aes-kdf-aes` and saved it with another cipher and KDF (the Argon2
  parameters in the table). They are not KeePassXC output, but `keepassxc-cli ls -R` opened each
  and listed the same tree.

Crafted by hand, not by KeePassXC: `fixture-v1.keyx` (a version 1 key file), the
`KeeAgent.settings` attachments (written to match `KeeAgentSettings::toXml` in KeePassXC's
`src/sshagent/KeeAgentSettings.cpp`; KeePassXC's GUI was not used to create them), and
`fixture-other.key` (any file that is not a key file).

## Credentials

Password everywhere it applies: `fixture-password`.

| File | Format | Outer cipher | KDF | Opens with |
| --- | --- | --- | --- | --- |
| `kdbx3-password.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | password |
| `kdbx3-keyfile-v2.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | `fixture-v2.keyx` only |
| `kdbx3-password-and-keyfile.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | password and `fixture-v2.keyx` |
| `kdbx3-keyfile-v1.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | `fixture-v1.keyx` only |
| `kdbx3-keyfile-raw32.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | `fixture-raw32.key` only |
| `kdbx3-keyfile-hex64.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | `fixture-hex64.key` only |
| `kdbx3-keyfile-hashed.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | `fixture-other.key` only |
| `kdbx4-aes-kdf-aes.kdbx` | KDBX 4.0 | AES-256-CBC | AES-KDF | password |
| `kdbx4-argon2d-aes.kdbx` | KDBX 4.0 | AES-256-CBC | Argon2d v0x13, 2 MiB, 2 passes, 2 lanes | password |
| `kdbx4-argon2id-chacha20.kdbx` | KDBX 4.0 | ChaCha20 | Argon2id v0x13, 1 MiB, 3 passes, 1 lane | password |
| `kdbx4-aes-kdf-twofish.kdbx` | KDBX 4.0 | Twofish-256-CBC | AES-KDF | password |
| `kdbx3-password-resaved.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | password |
| `kdbx4-aes-kdf-aes-resaved.kdbx` | KDBX 4.0 | AES-256-CBC | AES-KDF | password |
| `kdbx3-password-edited-by-chaveiro.kdbx` | KDBX 3.1 | AES-256-CBC | AES-KDF | password |

The AES-KDF databases use between 1.4 and 2.5 million rounds: the CLI picks the count for a
100 ms target and does not go lower.

Key files:

- `fixture-v2.keyx`: XML version 2 (hex `Data` with a `Hash` attribute), created by KeePassXC.
- `fixture-v1.keyx`: XML version 1 (base64 `Data`), crafted.
- `fixture-raw32.key`: 32 random bytes.
- `fixture-hex64.key`: 64 hex characters, no newline (the key is the 32 bytes they spell).
- `fixture-other.key`: 80 bytes of text; the key is its SHA-256.

## Content

All databases except the two `-resaved` copies and the ones under "Edited by chaveiro" hold
the same data, which `assert_content` in
`tests/fixtures.rs` checks field by field.

- Database name `Chaveiro fixture`, recycle bin enabled (UUID bytes all `09`).
- Groups: Root, `Work` / `Servers`, `Recycle Bin`, `SSH keys`.
- `Example login` (Root): user `alice`, password `current-password-3` (protected), URL, two-line
  notes with non-ASCII and markup characters, tags `personal` and `web`, a protected custom field
  `Security answer`, an unprotected one `Account ID`, creation `2024-01-02T03:04:05Z`, expiry
  `2030-01-01T00:00:00Z` with Expires set, attachments `notes.txt` and `binary.bin` (bytes 0 to
  255), and a history of four entries (two from `source.xml`, two that `attachment-import`
  created) whose protected values must still advance the inner stream.
- `TOTP example`: protected `otp` field with an `otpauth://totp/...` URI.
- `Build server` in `Work/Servers`, password `nested-group-password`.
- `Deleted entry` in `Recycle Bin`.
- `Deploy key` in `SSH keys`: entry password `plain-entry-password`, attachments
  `id_ed25519` (unencrypted OpenSSH ed25519 key) and `KeeAgent.settings` (attachment location,
  no constraints).
- `Encrypted deploy key`: key encrypted with the passphrase `ssh-key-passphrase`, which is also
  the entry password; attachments `id_ed25519_encrypted` and `KeeAgent.settings` (confirm
  constraint on, lifetime constraint 300 s).
- `deploy-key.pub` and `deploy-key-encrypted.pub` are the public halves; the test checks that the
  public key blob appears inside the attached private key. The private keys exist only inside the
  databases. Both were generated with `ssh-keygen -t ed25519` in a scratch directory.

## Seeds change on every save

`kdbx3-password-resaved.kdbx` and `kdbx4-aes-kdf-aes-resaved.kdbx` are copies of their originals
after a no-change `keepassxc-cli edit`. In both, the master seed, the KDF seed (`TransformSeed` in
KDBX 3, `S` in the KDBX 4 KDF parameters) and the IV differ from the
original, and a KDBX 3 file also gets new stream start bytes and protected stream key. In
KeePassXC's source, `Database::setKey(..., updateTransformSalt)` calls `Kdf::randomizeSeed()`;
the header dumps of repeated saves (three saves per format) showed new seeds every time. So a
transformed key opens only the exact file it was derived for; the composite key opens every save.
`a_file_saved_again_by_keepassxc_needs_a_new_transform_but_the_same_composite_key` covers it.

## Edited by chaveiro

These databases, all opened by password `fixture-password`, show an edit by chaveiro's
editor next to the KeePassXC original:

- `kdbx4-keepassxc-history-full.kdbx`: KeePassXC 2.7.10 wrote it. `keepassxc-cli import` read
  an XML with `HistoryMaxItems` 3, database custom data, and an entry "Rich login" with
  custom strings (one protected), tags and entry custom data; then
  `attachment-import` added `hello.txt` and two `edit` commands filled the history to its limit
  (3 items). A second entry "Untouched" is the control. The password is `old-secret-1`.
- `kdbx4-keepassxc-history-full-edited-by-chaveiro.kdbx`: the same file after `chaveiro vault
  edit 'Rich login'` through a running agent (new password `new-secret-2`, a new URL), saved by
  chaveiro, then read by `keepassxc-cli` (`show --all`, `attachment-export`, `export`). The XML
  KeePassXC exports for the two differs in the password, the URL, the entry's modification
  and access times, and the history (oldest item out, the replaced state in); the entry's
  attachment, strings, tags and custom data, the other entry and the database's metadata and
  custom data export the same. KeePassXC's own `_LAST_MODIFIED` custom data is stamped with
  the time of each export and is left out of that comparison.

- `kdbx3-password-edited-by-chaveiro.kdbx`: `kdbx3-password.kdbx` after three changes by
  chaveiro's editor, saved as KDBX 3.1: the password of "Example login" set to
  `edited-by-chaveiro` (its old state went to the history), an entry "Added by chaveiro"
  with the attachment `added.txt`, and "TOTP example" moved to the recycle bin. KeePassXC
  2.7.10 (`keepassxc-cli db-info`, `ls -R`, `show`, `attachment-export`, `export`) opened
  it; the XML it exports differs from the original's in those three changes, the renumbered
  attachment references and the export's own time stamp. Every attachment exported the
  same bytes.

- `kdbx4-created-by-chaveiro.kdbx`: a new database from `Editor::create` with KeePassXC
  2.7's settings (KDBX 4.0, AES-256, Argon2id with 64 MiB, 10 passes and 2 lanes, gzip),
  named "Created by chaveiro", with an entry "First entry" (user `alice`, password
  `first-password`, attachment `note.txt` holding `hello`) and an entry "Binned entry"
  removed to the recycle bin, which that removal created. KeePassXC 2.7.10 (`db-info`,
  `ls -R`, `show`, `attachment-export`, `export`) opened it.
- `kdbx4-created-by-chaveiro-rekeyed.kdbx`: that database after a settings change (name
  "Re-keyed by chaveiro", a description, history limits 5 items and 1 MiB), ChaCha20,
  Argon2d with 32 MiB and 3 passes, and `Editor::save_with_new_key` with the password and
  `fixture-other.key`. The password alone no longer opens it, in KeePassXC either.

`source.xml` is the import source, kept so the fixtures can be rebuilt; the KDBX 4 databases
additionally had `<CustomData><Item><Key>fixture</Key><Value>1</Value></Item></CustomData>`
inserted before the first `<History>`.
