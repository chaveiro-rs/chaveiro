# ssh logins against a local sshd

`crates/chaveiro-agent/tests/sshd.rs` has OpenSSH's own `ssh` log in to a real `sshd`
through the daemon, once per algorithm the agent signs with: `ssh-ed25519`,
`rsa-sha2-256`, `rsa-sha2-512`, `ecdsa-sha2-nistp256`, `-nistp384` and `-nistp521`. Two
more logins must fail: one with a key whose `origins` leave out this machine, and one
whose dialog the user denies. Each test checks the audit log through `audit-tail`.

The logins run only when `CHAVEIRO_TEST_SSHD` is set; without it they print a note and
pass. With it set, a missing `ssh`, `sshd` or `ssh-keygen` fails them. `sshd` is looked
up on `PATH`, then in `/usr/sbin`, `/usr/local/sbin`, `/sbin` and `/opt/homebrew/sbin`.

```sh
sudo apt-get install openssh-client openssh-server   # Debian and Ubuntu
CHAVEIRO_TEST_SSHD=1 cargo nextest run -p chaveiro-agent --test sshd
```

The package starts a system `sshd` on port 22, which the tests don't need:
`sudo systemctl disable --now ssh.socket ssh.service` stops it.

Two more logins use a FIDO security key, `sk-ssh-ed25519@openssh.com` and
`sk-ecdsa-sha2-nistp256@openssh.com`, with no hardware: the daemon is started with a
fake authenticator in place of the machine's FIDO devices. It holds a real key and
signs as a device does (the application hash, the flags with the touch bit, a counter,
the hash of the session data), so `sshd` verifies the signature as it would a real
key's. The tests check that the fake was asked once for the application `ssh:` with a
touch, that no dialog opened, and the audit record. A login with a real key is still by
hand: see the ignored tests of each system in `crates/chaveiro-ssh`.

On Linux, two more logins use an `ecdsa-sha2-nistp256` key made in a software TPM, one
with a PIN typed in the dialog and one without. They start `swtpm` on a socket in a
temporary directory (no root, no device), make the key in it through the agent's own TPM
code, and give the daemon that TPM in place of `/dev/tpmrm0`; `sshd` then checks the
signature the TPM made. They run when `CHAVEIRO_TEST_SWTPM` is set as well, and with it set a
missing `swtpm` fails them:

```sh
sudo apt-get install swtpm                            # Debian and Ubuntu
CHAVEIRO_TEST_SSHD=1 CHAVEIRO_TEST_SWTPM=1 cargo nextest run -p chaveiro-agent --test sshd
```

Certificates have their own tests. The `sshd` there trusts a throwaway authority
(`TrustedUserCAKeys`) and has no `authorized_keys` line for the user key, so only a
certificate that `ssh-keygen -s` issued, and that the agent offers, gets in. They log in
with a certificate beside the key, with `IdentitiesOnly` and the certificate file as the
identity, and with no certificate (turned away). They also check that an expired
certificate is reported by `status` and refused, that a renewed file is picked up with no
reload and a removed one stops working, and that a certificate valid for 8 seconds works
and then stops while the agent keeps running, which makes that test last about 10 seconds.

Each test runs its own `sshd -D -e` as you, on a free `127.0.0.1` port, with a host key
from `ssh-keygen` and a configuration in a temporary directory. That `sshd` accepts one
signature algorithm, so a signature of the wrong kind fails the login. Running as a
normal user, `sshd` lets only that same user in, so the tests log in as you. A failed
login reports the output of `ssh -v` and the log of `sshd`.

The tests are written for Linux and macOS; CI runs them on both. macOS has `/usr/sbin/sshd`
and `/usr/bin/ssh`, so it needs no install.

## Windows

They don't run on Windows. Win32-OpenSSH's `sshd` has a path for a non-SYSTEM server
that lets in the user it runs as, but Windows ships without `sshd`: installing the
OpenSSH Server feature takes an administrator, and the CI runner is one, so a run there
wouldn't show how `sshd` behaves unprivileged.
