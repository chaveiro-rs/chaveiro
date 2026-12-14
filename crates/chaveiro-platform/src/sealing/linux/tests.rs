// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::process::{Command, Stdio};

use chaveiro_core::seal::{SealingSession, aes256_gcm_open};

use super::*;

/// Set to make the tests that need AF_ALG fail, instead of skipping, on a kernel without
/// it. CI sets it on Linux, whose kernel has it.
const REQUIRE_AF_ALG_VARIABLE: &str = "CHAVEIRO_TEST_AF_ALG";

/// Whether this kernel lets the process use AF_ALG `gcm(aes)`. Without it a test that
/// needs it prints why and passes, unless [`REQUIRE_AF_ALG_VARIABLE`] is set.
fn af_alg_available(test: &str) -> bool {
    match AfAlgSessionKey::generate() {
        Ok(_) => true,
        Err(error) => {
            assert!(
                std::env::var_os(REQUIRE_AF_ALG_VARIABLE).is_none(),
                "({REQUIRE_AF_ALG_VARIABLE} set): expected AF_ALG gcm(aes) | received: {error}"
            );
            eprintln!("{test}: skipped, AF_ALG is not usable here: {error}");
            false
        }
    }
}

#[test]
fn a_session_round_trips_and_its_values_die_with_it() {
    if !af_alg_available("round trip") {
        return;
    }
    let session = SealingSession::with_sealer(&AfAlgSealer).unwrap();
    assert_eq!(session.backend(), BACKEND);
    let sealed = session.seal(b"vault user key").unwrap();
    assert_eq!(sealed.unseal().unwrap().expose(), b"vault user key");
    assert_eq!(session.seal(b"").unwrap().unseal().unwrap().expose(), b"");

    let other = SealingSession::with_sealer(&AfAlgSealer).unwrap();
    assert!(
        matches!(other.unseal(&sealed), Err(SealError::OtherSession { .. })),
        "(a value of another session): expected an OtherSession error"
    );
    drop(session);
    assert_eq!(
        sealed.unseal().unwrap_err(),
        SealError::SessionEnded { session: sealed.session_id() },
        "(a value after its session closed its sockets): expected SessionEnded"
    );
}

#[test]
fn two_keys_in_the_kernel_do_not_open_each_other_s_values() {
    if !af_alg_available("two keys") {
        return;
    }
    let first = AfAlgSessionKey::generate().unwrap();
    let second = AfAlgSessionKey::generate().unwrap();
    let nonce = [3; SEAL_NONCE_LEN];
    let sealed = first.seal(&nonce, &7u64.to_le_bytes(), b"first's").unwrap();
    assert_eq!(
        second.open(&nonce, &7u64.to_le_bytes(), &sealed).unwrap_err(),
        SealError::Unauthentic { backend: BACKEND, session: 7 }
    );
    // The tag failure leaves the socket ready for the next request.
    assert_eq!(first.open(&nonce, &7u64.to_le_bytes(), &sealed).unwrap().expose(), b"first's");
}

#[test]
fn the_kernel_runs_the_same_aes_gcm_as_the_other_backends() {
    if !af_alg_available("interoperability") {
        return;
    }
    let key = [0x42; SESSION_KEY_LEN];
    let kernel = AfAlgSessionKey::with_key(&key).unwrap();
    let nonce = [9; SEAL_NONCE_LEN];
    let sealed = kernel.seal(&nonce, b"aad", b"same cipher").unwrap();
    assert_eq!(sealed.len(), b"same cipher".len() + SEAL_TAG_LEN);
    let opened = aes256_gcm_open("aes-gcm", 0, &key, &nonce, b"aad", &sealed).unwrap();
    assert_eq!(
        opened.expose(),
        b"same cipher",
        "(kernel's sealed value): expected aes-gcm to open it"
    );
}

#[test]
fn values_longer_than_a_request_are_sealed_in_parts() {
    if !af_alg_available("long values") {
        return;
    }
    let session = SealingSession::with_sealer(&AfAlgSealer).unwrap();
    // Past the 208 KiB a default send buffer takes in one request, and the part edges.
    for length in [PART_LEN - 1, PART_LEN, PART_LEN + 1, 2 * PART_LEN, 3 * PART_LEN + 7, 1 << 20] {
        let secret: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let sealed = session.seal(&secret).unwrap();
        assert_eq!(sealed.len(), length);
        assert!(
            sealed.unseal().unwrap().expose() == secret.as_slice(),
            "({length} bytes): expected the value back"
        );
    }
}

#[test]
fn a_batch_seals_each_value_in_the_kernel_long_ones_in_parts() {
    if !af_alg_available("batch") {
        return;
    }
    let session = SealingSession::with_sealer(&AfAlgSealer).unwrap();
    let long = vec![0x3c; 2 * PART_LEN + 1];
    let plaintexts: [&[u8]; 3] = [b"password", &long, b""];
    let sealed = session.seal_all(&plaintexts).unwrap();
    for (value, plaintext) in sealed.iter().zip(plaintexts) {
        assert!(
            value.unseal().unwrap().expose() == plaintext,
            "({} bytes sealed in a batch): expected the value back",
            plaintext.len()
        );
    }
}

#[test]
fn parts_cannot_be_swapped_or_dropped() {
    if !af_alg_available("parts") {
        return;
    }
    let key = AfAlgSessionKey::generate().unwrap();
    let nonce = [5; SEAL_NONCE_LEN];
    let aad = 11u64.to_le_bytes();
    let secret = vec![0x5a; 2 * PART_LEN + 5];
    let sealed = key.seal(&nonce, &aad, &secret).unwrap();
    let unauthentic = SealError::Unauthentic { backend: BACKEND, session: 11 };

    let part = PART_LEN + SEAL_TAG_LEN;
    let mut swapped = sealed.clone();
    let (first, rest) = swapped.split_at_mut(part);
    first.swap_with_slice(&mut rest[..part]);
    assert_eq!(key.open(&nonce, &aad, &swapped).unwrap_err(), unauthentic, "(swapped parts)");

    // Cut after the second part: what is left looks like a whole value, but its second
    // part was not sealed as the last.
    assert_eq!(key.open(&nonce, &aad, &sealed[..2 * part]).unwrap_err(), unauthentic, "(cut)");
    // Cut to the first part: it was sealed as a part, not as a value of one.
    assert_eq!(key.open(&nonce, &aad, &sealed[..part]).unwrap_err(), unauthentic, "(first part)");
    assert_eq!(key.open(&nonce, &aad, &sealed).unwrap().expose(), secret.as_slice());
}

#[test]
fn sealed_and_opened_lengths_are_inverse() {
    for part_len in [PART_LEN, 4016] {
        for secret_len in [0, 1, part_len, part_len + 1, 2 * part_len, 5 * part_len + 3] {
            assert_eq!(
                opened_len(sealed_len(secret_len, part_len), part_len),
                Some(secret_len),
                "({secret_len} bytes in parts of {part_len}): expected the sealed length to \
                 give it back"
            );
        }
        assert_eq!(sealed_len(part_len + 1, part_len), part_len + 1 + 2 * SEAL_TAG_LEN);
        // Shorter than a tag, or a last part that is a tag alone: never sealed.
        assert_eq!(opened_len(SEAL_TAG_LEN - 1, part_len), None);
        assert_eq!(opened_len(part_len + SEAL_TAG_LEN + SEAL_TAG_LEN, part_len), None);
    }
}

#[test]
fn each_part_has_its_own_nonce_and_place() {
    let nonce = [0xf0; SEAL_NONCE_LEN];
    let (first_nonce, first_aad) = part_nonce_and_aad(&nonce, b"id", 0, 3);
    let (second_nonce, _) = part_nonce_and_aad(&nonce, b"id", 1, 3);
    let (last_nonce, last_aad) = part_nonce_and_aad(&nonce, b"id", 2, 3);
    assert_eq!(first_nonce, nonce, "(part 0): expected the value's nonce");
    assert_ne!(second_nonce, first_nonce);
    assert_eq!(last_nonce[SEAL_NONCE_LEN - 1], 0xf2);
    assert_eq!(first_aad, b"id\0\0\0\0\0");
    assert_eq!(last_aad, b"id\0\0\0\x02\x01");
}

#[test]
fn a_seccomp_filter_that_refuses_af_alg_makes_detection_fall_back_and_say_why() {
    // The filter holds for the thread that installs it, so the test's other threads and
    // the other tests keep AF_ALG.
    let detected = std::thread::spawn(|| {
        refuse_af_alg_sockets().unwrap();
        super::super::detect_memory_sealer().map(|sealer| sealer.backend())
    })
    .join()
    .unwrap();
    assert_eq!(
        detected.unwrap_err(),
        "(memory sealing, AF_ALG): expected to open an AF_ALG socket | received: Address \
         family not supported by protocol (os error 97): the kernel has no AF_ALG, or a \
         seccomp filter refuses it"
    );
}

std::thread_local! {
    /// The `SO_SNDBUF` that operation sockets made on this thread get, standing in for a
    /// small `net.core.wmem_default`.
    pub(super) static OPERATION_SEND_BUFFER: std::cell::Cell<Option<libc::c_int>> =
        const { std::cell::Cell::new(None) };
}

/// Detection, and a seal and open of `value_len` bytes, on a thread whose operation
/// sockets have a `send_buffer` byte send buffer. Fails the test instead of hanging.
fn detect_with_send_buffer(
    send_buffer: libc::c_int,
    value_len: usize,
) -> Result<&'static str, String> {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        OPERATION_SEND_BUFFER.set(Some(send_buffer));
        let detected = super::super::detect_memory_sealer().and_then(|sealer| {
            let session = SealingSession::with_sealer(sealer).map_err(|error| error.to_string())?;
            let value = vec![0x3c; value_len];
            let opened = session.seal(&value).and_then(|sealed| sealed.unseal());
            match opened {
                Ok(opened) if opened.expose() == value.as_slice() => Ok(sealer.backend()),
                Ok(_) => Err(format!("({value_len} bytes): expected them back | received: others")),
                Err(error) => Err(error.to_string()),
            }
        });
        let _ = done.send(detected);
    });
    finished.recv_timeout(std::time::Duration::from_secs(30)).unwrap_or_else(|_| {
        panic!(
            "(detection with a {send_buffer} byte send buffer): expected an answer | received: \
             none in 30 s, a request waits for room only its own read would free"
        )
    })
}

#[test]
fn a_small_send_buffer_takes_smaller_parts_instead_of_hanging() {
    if !af_alg_available("small send buffer") {
        return;
    }
    // The kernel doubles the value: a 32 KiB buffer, too small for a 32 KiB part with its
    // associated data and tag.
    assert_eq!(detect_with_send_buffer(16 * 1024, 3 * PART_LEN + 7), Ok(BACKEND));
}

#[test]
fn the_smallest_send_buffer_still_seals_in_page_sized_parts() {
    if !af_alg_available("smallest send buffer") {
        return;
    }
    // The kernel raises 1 to its minimum, a few KiB: one page of room.
    assert_eq!(detect_with_send_buffer(1, 3 * PART_LEN + 7), Ok(BACKEND));
}

#[test]
fn a_request_larger_than_the_send_buffer_fails_instead_of_waiting() {
    if !af_alg_available("oversized request") {
        return;
    }
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        OPERATION_SEND_BUFFER.set(Some(1));
        let key = AfAlgSessionKey::generate().unwrap();
        // One request, past the part length the session chose for this buffer.
        let input = vec![0x11; PART_LEN];
        let mut output = vec![0; PART_LEN + SEAL_TAG_LEN];
        let failure =
            key.request(Direction::Encrypt, &[2; SEAL_NONCE_LEN], b"id", &input, &mut output);
        let _ = done.send(format!("{failure:?}"));
    });
    let failure = finished.recv_timeout(std::time::Duration::from_secs(30)).unwrap_or_else(|_| {
        panic!("(a request past the send buffer): expected a failure | received: none in 30 s")
    });
    assert!(
        failure.contains("System") && failure.contains("send a request"),
        "(a request past the send buffer): expected a System failure to send it | received: \
         {failure}"
    );
}

/// The environment variables that make [`memory_image_child`] the child of
/// [`a_child_holding_a_session_has_no_copy_of_its_key_in_memory`].
const CHILD_KEY_VARIABLE: &str = "CHAVEIRO_TEST_SEALING_CHILD_KEY";
const CHILD_MODE_VARIABLE: &str = "CHAVEIRO_TEST_SEALING_CHILD_MODE";
const CHILD_READY: &str = "chaveiro sealing child ready";
const CHILD_TEST: &str = "sealing::linux::tests::memory_image_child";

/// The child: takes the key from the environment, in hex, and holds it in an AF_ALG
/// session (mode `af-alg`) or in its own memory (`in-process`, the search's control).
/// Says it is ready and waits for its standard input to close. Does nothing when run as
/// an ordinary test.
#[test]
fn memory_image_child() {
    let (Ok(hex), Ok(mode)) =
        (std::env::var(CHILD_KEY_VARIABLE), std::env::var(CHILD_MODE_VARIABLE))
    else {
        return;
    };
    let mut key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
    for (byte, digits) in key.expose_mut().iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
    }
    let held: (Option<AfAlgSessionKey>, Option<SecretBytes>) = match mode.as_str() {
        "af-alg" => {
            let session = AfAlgSessionKey::with_key(key.expose()).unwrap();
            drop(key);
            let sealed = session.seal(&[1; SEAL_NONCE_LEN], b"", b"in use").unwrap();
            assert_eq!(
                session.open(&[1; SEAL_NONCE_LEN], b"", &sealed).unwrap().expose(),
                b"in use"
            );
            (Some(session), None)
        }
        _ => (None, Some(key)),
    };
    println!("{CHILD_READY}");
    io::stdout().flush().unwrap();
    let _ = io::stdin().read_to_end(&mut Vec::new());
    drop(held);
}

/// Whether a child that holds a random key as `mode` says has the key's bytes anywhere in
/// its readable memory, read through `/proc/<pid>/mem` once it is ready.
fn key_in_child_memory(mode: &str) -> bool {
    let mut key = [0u8; SESSION_KEY_LEN];
    getrandom_fill(&mut key);
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD_KEY_VARIABLE, hex)
        .env(CHILD_MODE_VARIABLE, mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    // libtest prints `test <name> ... ` before the test runs, on the same line.
    let ready = lines.any(|line| line.is_ok_and(|line| line.trim_end().ends_with(CHILD_READY)));
    assert!(ready, "(child {mode}): expected {CHILD_READY:?} | received: an end without it");
    let found = memory_contains(child.id(), &key);
    drop(child.stdin.take());
    let status = child.wait().unwrap();
    assert!(status.success(), "(child {mode}): expected success | received: {status}");
    found
}

fn getrandom_fill(buffer: &mut [u8]) {
    random_bytes("test", buffer).unwrap();
}

/// Whether `needle` is in `haystack`, with glibc's `memmem`: a debug build compares
/// hundreds of megabytes of mappings too slowly with `windows`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    // SAFETY: both pointers come from live slices of the lengths given; `memmem` only
    // reads them.
    let found = unsafe {
        libc::memmem(haystack.as_ptr().cast(), haystack.len(), needle.as_ptr().cast(), needle.len())
    };
    !found.is_null()
}

/// Whether `needle` is in a readable mapping of process `pid`. A mapping the kernel will
/// not read (`[vvar]`, `[vsyscall]`) is skipped.
fn memory_contains(pid: u32, needle: &[u8]) -> bool {
    const WINDOW: usize = 1 << 20;
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let memory = File::open(format!("/proc/{pid}/mem"))
        .map_err(|error| format!("(/proc/{pid}/mem): expected it readable | received: {error}"))
        .unwrap();
    let mut buffer = vec![0u8; WINDOW + needle.len()];
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(permissions)) = (fields.next(), fields.next()) else { continue };
        if !permissions.starts_with('r') {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        let mut offset = start;
        while offset < end {
            let length = usize::try_from(end - offset).unwrap_or(usize::MAX).min(buffer.len());
            let Ok(read) = memory.read_at(&mut buffer[..length], offset) else { break };
            if read == 0 {
                break;
            }
            if contains(&buffer[..read], needle) {
                return true;
            }
            if read < needle.len() {
                break;
            }
            // Overlap the windows by less than the needle, so none is cut in two.
            offset += (read - (needle.len() - 1)) as u64;
        }
    }
    false
}

#[test]
fn a_child_holding_a_session_has_no_copy_of_its_key_in_memory() {
    if !af_alg_available("memory image") {
        return;
    }
    assert!(
        key_in_child_memory("in-process"),
        "(control, a key held in the child's memory): expected the search to find it"
    );
    assert!(
        !key_in_child_memory("af-alg"),
        "(a key handed to AF_ALG): expected it nowhere in the child's memory | received: found"
    );
}
