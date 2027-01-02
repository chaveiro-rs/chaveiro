// SPDX-License-Identifier: GPL-3.0-or-later

//! What the tests of each device source check a signature with: `ssh-keygen -Y verify` as the
//! judge of what a [`SigningSource`] signs, the way `sshd` and `git` check an SSH signature,
//! and the integers inside an ECDSA one.

use std::io::Write as _;

use base64::Engine as _;
use chaveiro_ssh_parse::SignFlags;
use chaveiro_ssh_parse::wire::{Reader, Writer};
use sha2::{Digest, Sha512};

use super::{ECDSA_P256_ALGORITHM, SigningSource};
use crate::key::PublicKeyInfo;

/// Makes `rounds` `SSHSIG` signatures of git commits with `source` and has `ssh-keygen -Y
/// verify` check each against `public`: it must accept the signature for the message, and
/// refuse it for other data. Several rounds, so signatures of every `mpint` shape are among
/// those OpenSSH reads. `label` names the source in the failure messages.
///
/// Skipped, with a line on standard error, where no OpenSSH is on the path.
pub(crate) fn assert_ssh_keygen_accepts(
    label: &str,
    source: &dyn SigningSource,
    public: &PublicKeyInfo,
    rounds: usize,
) {
    let Ok(version) = std::process::Command::new("ssh").arg("-V").output() else {
        eprintln!("(ssh-keygen interop, {label}): skipped, no OpenSSH on the path");
        return;
    };
    let version = String::from_utf8_lossy(&version.stderr).trim().to_owned();
    let directory = std::env::temp_dir().join(format!(
        "chaveiro-ssh-test-keygen-{}-{}",
        label.replace(' ', "-"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let signers = directory.join("allowed_signers");
    let line = public.authorized_keys_line("").unwrap();
    std::fs::write(&signers, format!("signer@example.com namespaces=\"git\" {line}\n")).unwrap();

    for index in 0..rounds {
        let message = format!("a commit signed with the {label} key, {index}\n");
        let mut signed = b"SSHSIG".to_vec();
        Writer::new(&mut signed)
            .string(b"git")
            .string(b"")
            .string(b"sha512")
            .string(&Sha512::digest(message.as_bytes()));
        let signature = source.sign(&signed, SignFlags(0), &|| false).unwrap();
        let mut blob = b"SSHSIG".to_vec();
        Writer::new(&mut blob)
            .u32(1)
            .string(&public.blob)
            .string(b"git")
            .string(b"")
            .string(b"sha512")
            .string(&signature);
        let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(70)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect();
        let signature_path = directory.join("message.sig");
        std::fs::write(
            &signature_path,
            format!(
                "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
                lines.join("\n")
            ),
        )
        .unwrap();

        let verify = |text: &str| {
            let mut child = std::process::Command::new("ssh-keygen")
                .args(["-Y", "verify", "-I", "signer@example.com", "-n", "git", "-f"])
                .arg(&signers)
                .arg("-s")
                .arg(&signature_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            child.wait_with_output().unwrap()
        };
        let accepted = verify(&message);
        assert!(
            accepted.status.success(),
            "({label}, message {index}, {version}): expected ssh-keygen to accept the signature | received: {}{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            !verify("another message\n").status.success(),
            "({label}, message {index}, {version}): expected ssh-keygen to refuse the signature for other data"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}

/// The `r` and `s` of an SSH ECDSA signature, as the bodies of their two `mpint`s.
pub(crate) fn mpints_of(signature: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut outer = Reader::new(signature);
    assert_eq!(outer.string("name").unwrap(), ECDSA_P256_ALGORITHM.as_bytes());
    let inner = outer.string("signature").unwrap();
    outer.finish("signature").unwrap();
    let mut inner = Reader::new(inner);
    let r = inner.string("r").unwrap().to_vec();
    let s = inner.string("s").unwrap().to_vec();
    inner.finish("r and s").unwrap();
    (r, s)
}
