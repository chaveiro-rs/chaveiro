// SPDX-License-Identifier: GPL-3.0-or-later

//! Session keys in a kernel crypto transform, through an AF_ALG `aead` socket.
//!
//! Each session binds a socket to `gcm(aes)`, sets a random key on it with `ALG_SET_KEY`
//! and wipes its own copy: from then on the key lives in the kernel's transform, and the
//! process holds two file descriptors. Sealing and opening are a `sendmsg` (the operation,
//! the nonce and the length of the associated data as control messages, the associated
//! data and the input as the payload) and a `readv` of the result. Closing the sockets
//! frees the transform, whose memory the kernel wipes.
//!
//! The kernel bounds one request by the socket's send buffer (`wmem_default`, 208 KiB on
//! most systems, less in some containers; 64 KiB on kernels older than 4.14). A request
//! that does not fit would wait for room that only its own read frees, so each session
//! sizes its parts to its send buffer, at most [`PART_LEN`], and sends without waiting:
//! a request that still does not fit fails instead of hanging. A longer value is sealed
//! in parts: part `i` takes the value's nonce with `i` mixed into its last four bytes, and
//! the associated data with `i` and whether it is the last part appended, so parts cannot
//! be reordered, dropped or cut short without failing to open. A value that fits in one
//! part is sealed as the other backends seal it.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::{Mutex, PoisonError};

use chaveiro_core::seal::{
    BatchValue, MemorySealer, SEAL_NONCE_LEN, SEAL_TAG_LEN, SESSION_KEY_LEN, SealError, SessionKey,
    random_bytes,
};
use chaveiro_core::secret::SecretBytes;

/// The backend's name in the status and in errors.
pub(super) const BACKEND: &str = "AF_ALG";

/// The algorithm type and name the socket binds to.
const ALGORITHM_TYPE: &[u8] = b"aead";
const ALGORITHM_NAME: &[u8] = b"gcm(aes)";

/// The most plaintext one request carries: well inside the smallest bound a kernel puts
/// on a request, the 64 KiB of `ALG_MAX_PAGES` before 4.14.
pub(super) const PART_LEN: usize = 32 * 1024;

/// Room kept in a request for its associated data: a session id and a part's index.
const AAD_ROOM: usize = 64;

/// The sealer that keeps session keys in an AF_ALG transform.
pub(super) struct AfAlgSealer;

impl MemorySealer for AfAlgSealer {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
        Ok(Box::new(AfAlgSessionKey::generate()?))
    }
}

/// One session key, in the kernel.
struct AfAlgSessionKey {
    /// The socket bound to `gcm(aes)` that holds the key. Each operation socket comes
    /// from it.
    transform: OwnedFd,
    /// The socket requests go through. The lock keeps one request's `sendmsg` and
    /// `readv` together.
    operation: Mutex<OwnedFd>,
    /// The most plaintext one request of this session carries: [`PART_LEN`], or less
    /// when the send buffer is smaller.
    part_len: usize,
}

/// Which way a request runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Encrypt,
    Decrypt,
}

impl Direction {
    const fn operation(self) -> u32 {
        // Both constants are 0 and 1.
        match self {
            Self::Encrypt => libc::ALG_OP_ENCRYPT as u32,
            Self::Decrypt => libc::ALG_OP_DECRYPT as u32,
        }
    }
}

/// Why a request failed: the tag did not verify, or the system refused at `step`.
#[derive(Debug)]
enum RequestFailure {
    Unauthentic,
    System { step: &'static str, error: io::Error },
}

impl AfAlgSessionKey {
    /// A new random key, handed to the kernel and wiped here.
    fn generate() -> Result<Self, SealError> {
        // Pinned by the registered memory guard, and wiped when dropped, also on failure.
        let mut key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
        random_bytes(BACKEND, key.expose_mut())?;
        Self::with_key(key.expose())
    }

    /// A session whose transform holds `key`. The caller wipes its copy.
    fn with_key(key: &[u8]) -> Result<Self, SealError> {
        let transform = bound_transform().map_err(system_error)?;
        set_transform_option(&transform, libc::ALG_SET_KEY, key.as_ptr(), key.len())
            .map_err(|error| backend_error("set the session key", &error))?;
        // `ALG_SET_AEAD_AUTHSIZE` takes the size as the option's length, with no value.
        set_transform_option(&transform, libc::ALG_SET_AEAD_AUTHSIZE, ptr::null(), SEAL_TAG_LEN)
            .map_err(|error| backend_error("set the tag size", &error))?;
        let operation = operation_socket(&transform)
            .map_err(|error| backend_error("start an operation socket", &error))?;
        let part_len = part_len_for(&operation)?;
        Ok(Self { transform, operation: Mutex::new(operation), part_len })
    }

    /// Runs one request on the operation socket. After a failure other than a tag that
    /// does not verify, the socket may hold half a request, so it is replaced by a fresh
    /// one on the same key.
    fn request(
        &self,
        direction: Direction,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), RequestFailure> {
        let mut operation = self.operation.lock().unwrap_or_else(PoisonError::into_inner);
        let result = run_request(&operation, direction, nonce, aad, input, output);
        if matches!(result, Err(RequestFailure::System { .. }))
            && let Ok(fresh) = operation_socket(&self.transform)
        {
            *operation = fresh;
        }
        result
    }
}

impl SessionKey for AfAlgSessionKey {
    fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let part_len = self.part_len;
        let mut sealed = vec![0; sealed_len(plaintext.len(), part_len)];
        if plaintext.len() <= part_len {
            self.request(Direction::Encrypt, nonce, aad, plaintext, &mut sealed)
                .map_err(|failure| request_error(failure, aad))?;
            return Ok(sealed);
        }
        let parts = plaintext.len().div_ceil(part_len);
        let pairs = plaintext.chunks(part_len).zip(sealed.chunks_mut(part_len + SEAL_TAG_LEN));
        for (index, (part, sealed_part)) in pairs.enumerate() {
            let (part_nonce, part_aad) = part_nonce_and_aad(nonce, aad, index, parts);
            self.request(Direction::Encrypt, &part_nonce, &part_aad, part, sealed_part)
                .map_err(|failure| request_error(failure, aad))?;
        }
        Ok(sealed)
    }

    fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, SealError> {
        let part_len = self.part_len;
        let Some(secret_len) = opened_len(sealed.len(), part_len) else {
            return Err(request_error(RequestFailure::Unauthentic, aad));
        };
        let mut opened = SecretBytes::new(vec![0; secret_len]);
        if sealed.len() <= part_len + SEAL_TAG_LEN {
            self.request(Direction::Decrypt, nonce, aad, sealed, opened.expose_mut())
                .map_err(|failure| request_error(failure, aad))?;
            return Ok(opened);
        }
        let parts = sealed.len().div_ceil(part_len + SEAL_TAG_LEN);
        let pairs =
            sealed.chunks(part_len + SEAL_TAG_LEN).zip(opened.expose_mut().chunks_mut(part_len));
        for (index, (sealed_part, part)) in pairs.enumerate() {
            let (part_nonce, part_aad) = part_nonce_and_aad(nonce, aad, index, parts);
            self.request(Direction::Decrypt, &part_nonce, &part_aad, sealed_part, part)
                .map_err(|failure| request_error(failure, aad))?;
        }
        Ok(opened)
    }

    /// The requests of the values one after another: the key never leaves the kernel, so
    /// there is nothing to take out once, and the kernel takes one request at a time.
    fn seal_batch(&self, aad: &[u8], values: &[BatchValue<'_>]) -> Result<Vec<Vec<u8>>, SealError> {
        values.iter().map(|value| self.seal(&value.nonce, aad, value.plaintext)).collect()
    }
}

/// How long the sealed form of `secret_len` bytes is, in parts of `part_len`: a tag per
/// part.
fn sealed_len(secret_len: usize, part_len: usize) -> usize {
    let parts = secret_len.div_ceil(part_len).max(1);
    secret_len + parts * SEAL_TAG_LEN
}

/// How long the secret in `sealed_len` sealed bytes is, in parts of `part_len`; `None`
/// for a length [`sealed_len`] never gives: less than a tag, or a last part with a tag
/// and nothing else.
fn opened_len(sealed_len: usize, part_len: usize) -> Option<usize> {
    if sealed_len <= part_len + SEAL_TAG_LEN {
        return sealed_len.checked_sub(SEAL_TAG_LEN);
    }
    let last_part = sealed_len % (part_len + SEAL_TAG_LEN);
    if last_part != 0 && last_part <= SEAL_TAG_LEN {
        return None;
    }
    Some(sealed_len - sealed_len.div_ceil(part_len + SEAL_TAG_LEN) * SEAL_TAG_LEN)
}

/// The longest part a request on `operation` carries without waiting for room in its
/// send buffer: the buffer in whole pages, which is what the kernel lets one `sendmsg`
/// queue, less the associated data and the tag, and at most [`PART_LEN`].
fn part_len_for(operation: &OwnedFd) -> Result<usize, SealError> {
    let step = "fit a request in the socket's send buffer";
    let send_buffer = socket_option(operation, libc::SO_SNDBUF)
        .map_err(|error| backend_error("read the socket's send buffer size", &error))?;
    // SAFETY: `sysconf` reads a system constant.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
    let queued = usize::try_from(send_buffer).unwrap_or(0) / page * page;
    match queued.checked_sub(AAD_ROOM + SEAL_TAG_LEN) {
        Some(room) if room > 0 => Ok(room.min(PART_LEN)),
        _ => Err(SealError::Backend {
            backend: BACKEND,
            step,
            detail: format!(
                "a {send_buffer} byte send buffer, which holds no part next to {AAD_ROOM} bytes \
                 of associated data and a tag"
            ),
        }),
    }
}

/// `getsockopt(SOL_SOCKET, option)` of an integer option.
fn socket_option(socket: &OwnedFd, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `length` are live and writable, and `length` is `value`'s size.
    let done = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    if done == 0 { Ok(value) } else { Err(io::Error::last_os_error()) }
}

/// The nonce and associated data of part `index` of `parts`: the value's nonce with the
/// index mixed into its last four bytes, and the value's associated data followed by the
/// index and a byte that is 1 on the last part.
fn part_nonce_and_aad(
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    index: usize,
    parts: usize,
) -> ([u8; SEAL_NONCE_LEN], Vec<u8>) {
    // A value would need 128 TiB to have more parts than a u32 counts.
    let counter = u32::try_from(index).unwrap_or(u32::MAX).to_be_bytes();
    let mut part_nonce = *nonce;
    for (byte, mix) in part_nonce.iter_mut().rev().zip(counter.iter().rev()) {
        *byte ^= mix;
    }
    let mut part_aad = Vec::with_capacity(aad.len() + 5);
    part_aad.extend_from_slice(aad);
    part_aad.extend_from_slice(&counter);
    part_aad.push(u8::from(index + 1 == parts));
    (part_nonce, part_aad)
}

/// The error of a failed request, naming the session the associated data starts with.
fn request_error(failure: RequestFailure, aad: &[u8]) -> SealError {
    match failure {
        RequestFailure::Unauthentic => SealError::Unauthentic {
            backend: BACKEND,
            session: aad.get(..8).and_then(|id| id.try_into().ok()).map_or(0, u64::from_le_bytes),
        },
        RequestFailure::System { step, error } => backend_error(step, &error),
    }
}

fn backend_error(step: &'static str, error: &io::Error) -> SealError {
    SealError::Backend { backend: BACKEND, step, detail: error.to_string() }
}

fn system_error((step, error): (&'static str, io::Error)) -> SealError {
    backend_error(step, &error)
}

/// A socket bound to `gcm(aes)`, with no key yet.
fn bound_transform() -> Result<OwnedFd, (&'static str, io::Error)> {
    // SAFETY: `socket` takes three integers and touches no memory of the caller.
    let descriptor =
        unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if descriptor < 0 {
        let error = io::Error::last_os_error();
        let error = if error.raw_os_error() == Some(libc::EAFNOSUPPORT) {
            io::Error::new(
                error.kind(),
                format!("{error}: the kernel has no AF_ALG, or a seccomp filter refuses it"),
            )
        } else {
            error
        };
        return Err(("open an AF_ALG socket", error));
    }
    // SAFETY: `socket` just returned this descriptor, which nothing else owns.
    let transform = unsafe { OwnedFd::from_raw_fd(descriptor) };

    // SAFETY: `sockaddr_alg` is integers and byte arrays, for which zero is valid.
    let mut address: libc::sockaddr_alg = unsafe { std::mem::zeroed() };
    address.salg_family = libc::AF_ALG as libc::sa_family_t;
    copy_into(&mut address.salg_type, ALGORITHM_TYPE);
    copy_into(&mut address.salg_name, ALGORITHM_NAME);
    let address_len = size_of::<libc::sockaddr_alg>() as libc::socklen_t;
    // SAFETY: `address` is a live `sockaddr_alg` of `address_len` bytes, which `bind`
    // reads and does not keep.
    let bound = unsafe {
        libc::bind(
            transform.as_raw_fd(),
            ptr::from_ref(&address).cast::<libc::sockaddr>(),
            address_len,
        )
    };
    if bound != 0 {
        let error = io::Error::last_os_error();
        let error = if error.raw_os_error() == Some(libc::ENOENT) {
            io::Error::new(
                error.kind(),
                format!(
                    "{error}: the kernel has no AEAD interface (CONFIG_CRYPTO_USER_API_AEAD) or \
                     no gcm(aes)"
                ),
            )
        } else {
            error
        };
        return Err(("bind an aead socket to gcm(aes)", error));
    }
    Ok(transform)
}

/// Copies `text` into the start of `field`, which is zeroed and longer.
fn copy_into(field: &mut [u8], text: &[u8]) {
    if let Some(start) = field.get_mut(..text.len()) {
        start.copy_from_slice(text);
    }
}

/// `setsockopt(SOL_ALG, option)` on the transform socket, with `length` bytes at `value`.
fn set_transform_option(
    transform: &OwnedFd,
    option: libc::c_int,
    value: *const u8,
    length: usize,
) -> io::Result<()> {
    let length = libc::socklen_t::try_from(length).map_err(io::Error::other)?;
    // SAFETY: `value` is null with an option that reads none, or points at `length`
    // readable bytes, which the kernel copies and does not keep.
    let done = unsafe {
        libc::setsockopt(transform.as_raw_fd(), libc::SOL_ALG, option, value.cast(), length)
    };
    if done == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// A new operation socket on the transform's key.
fn operation_socket(transform: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: null address and length ask `accept4` to return no peer address.
    let descriptor = unsafe {
        libc::accept4(transform.as_raw_fd(), ptr::null_mut(), ptr::null_mut(), libc::SOCK_CLOEXEC)
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `accept4` just returned this descriptor, which nothing else owns.
    let operation = unsafe { OwnedFd::from_raw_fd(descriptor) };
    #[cfg(test)]
    if let Some(size) = tests::OPERATION_SEND_BUFFER.get() {
        set_socket_option(&operation, libc::SO_SNDBUF, size)?;
    }
    Ok(operation)
}

/// `setsockopt(SOL_SOCKET, option)` with an integer value.
#[cfg(test)]
fn set_socket_option(socket: &OwnedFd, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: `value` is a live integer of the length given, which the kernel copies.
    let done = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if done == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// The bytes of the `af_alg_iv` control message: the nonce's length, then the nonce.
const IV_MESSAGE_LEN: usize = 4 + SEAL_NONCE_LEN;

/// Room for the three control messages of a request, in `u64`s so that the buffer is
/// aligned for `cmsghdr`.
const CONTROL_WORDS: usize = {
    // SAFETY: `CMSG_SPACE` is arithmetic on its argument.
    let four = unsafe { libc::CMSG_SPACE(4) } as usize;
    // SAFETY: as above.
    let iv = unsafe { libc::CMSG_SPACE(IV_MESSAGE_LEN as u32) } as usize;
    (2 * four + iv).div_ceil(8)
};

/// Sends one request and reads its result into `output`: `aad` and `input` in, the
/// associated data and `output.len()` bytes out.
fn run_request(
    operation: &OwnedFd,
    direction: Direction,
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), RequestFailure> {
    let system = |step| move |error| RequestFailure::System { step, error };
    send_request(operation, direction, nonce, aad, input).map_err(system("send a request"))?;

    // The kernel writes the associated data back before the result; it is not secret.
    let mut aad_copy = vec![0u8; aad.len()];
    let vectors = [
        libc::iovec { iov_base: aad_copy.as_mut_ptr().cast(), iov_len: aad_copy.len() },
        libc::iovec { iov_base: output.as_mut_ptr().cast(), iov_len: output.len() },
    ];
    let expected = aad.len() + output.len();
    let read = retry_interrupted(|| {
        // SAFETY: both vectors point at live, writable buffers of their length, which
        // `readv` fills and does not keep.
        unsafe { libc::readv(operation.as_raw_fd(), vectors.as_ptr(), 2) }
    });
    match read {
        Ok(read) if read == expected => Ok(()),
        Ok(read) => Err(RequestFailure::System {
            step: "read a result",
            error: io::Error::other(format!("{read} bytes, expected {expected}")),
        }),
        Err(error) if error.raw_os_error() == Some(libc::EBADMSG) => {
            Err(RequestFailure::Unauthentic)
        }
        Err(error) => Err(RequestFailure::System { step: "read a result", error }),
    }
}

/// The `sendmsg` of a request: the operation, the nonce and the associated data's length
/// as control messages, `aad` and `input` as the payload.
fn send_request(
    operation: &OwnedFd,
    direction: Direction,
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    input: &[u8],
) -> io::Result<()> {
    let aad_len = u32::try_from(aad.len()).map_err(io::Error::other)?;
    let mut iv = [0u8; IV_MESSAGE_LEN];
    let (iv_len, iv_bytes) = iv.split_at_mut(4);
    iv_len.copy_from_slice(&(SEAL_NONCE_LEN as u32).to_ne_bytes());
    iv_bytes.copy_from_slice(nonce);

    let mut control = [0u64; CONTROL_WORDS];
    let vectors = [
        libc::iovec { iov_base: aad.as_ptr().cast_mut().cast(), iov_len: aad.len() },
        libc::iovec { iov_base: input.as_ptr().cast_mut().cast(), iov_len: input.len() },
    ];
    // SAFETY: `msghdr` is integers and pointers (and padding on some libcs), for which
    // zero is valid.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = vectors.as_ptr().cast_mut();
    message.msg_iovlen = 2;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;

    // SAFETY: `message` names a control buffer of `msg_controllen` bytes.
    let header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
    // SAFETY: the buffer has room for the three messages, `CONTROL_WORDS` says so; each
    // header comes from the one before.
    let header = unsafe {
        put_control(&message, header, libc::ALG_SET_OP, &direction.operation().to_ne_bytes())
    };
    // SAFETY: as above.
    let header = unsafe { put_control(&message, header, libc::ALG_SET_IV, &iv) };
    // SAFETY: as above.
    unsafe { put_control(&message, header, libc::ALG_SET_AEAD_ASSOCLEN, &aad_len.to_ne_bytes()) };

    let expected = aad.len() + input.len();
    // Without waiting: room in the send buffer only comes back when this thread reads the
    // result, so a request that does not fit would block for good.
    let sent = retry_interrupted(|| {
        // SAFETY: `message` points at the live vectors and control buffer above, which
        // `sendmsg` reads and does not keep.
        unsafe { libc::sendmsg(operation.as_raw_fd(), &raw const message, libc::MSG_DONTWAIT) }
    })
    .map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                error.kind(),
                format!("{error}: {expected} bytes do not fit in the socket's send buffer"),
            )
        } else {
            error
        }
    })?;
    if sent == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!("{sent} bytes sent, expected {expected}")))
    }
}

/// Writes one `SOL_ALG` control message at `header` and returns where the next one goes.
///
/// # Safety
/// `header` is null or points into `message`'s control buffer with room for
/// `CMSG_SPACE(data.len())` bytes.
unsafe fn put_control(
    message: &libc::msghdr,
    header: *mut libc::cmsghdr,
    kind: libc::c_int,
    data: &[u8],
) -> *mut libc::cmsghdr {
    if header.is_null() {
        return header;
    }
    let data_len = data.len() as u32;
    // SAFETY: `cmsghdr` is integers (and padding on some libcs), for which zero is valid.
    let mut value: libc::cmsghdr = unsafe { std::mem::zeroed() };
    // SAFETY: `CMSG_LEN` is arithmetic on its argument.
    value.cmsg_len = unsafe { libc::CMSG_LEN(data_len) } as _;
    value.cmsg_level = libc::SOL_ALG;
    value.cmsg_type = kind;
    // SAFETY: the caller says `header` has room for a header.
    unsafe { header.write_unaligned(value) };
    // SAFETY: `header` now holds a header whose data follows it in the buffer.
    let data_start = unsafe { libc::CMSG_DATA(header) };
    // SAFETY: the caller says the buffer has room for the data after the header.
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), data_start, data.len()) };
    // SAFETY: `header` is a complete message inside `message`'s buffer.
    unsafe { libc::CMSG_NXTHDR(message, header) }
}

/// Runs `call` again while it fails with `EINTR`, which means it did nothing. Returns
/// what it returned as a byte count.
fn retry_interrupted(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        match usize::try_from(call()) {
            Ok(count) => return Ok(count),
            Err(_) => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// Test support: a seccomp filter on the calling thread, and the children it starts from
/// then on, under which `socket(AF_ALG, …)` fails with `EAFNOSUPPORT`, as in a container
/// or sandbox that refuses AF_ALG. It cannot be undone; run it on a thread of its own or
/// in a child before `exec`.
///
/// It allocates nothing and makes two `prctl` calls, so a `pre_exec` closure may call it.
///
/// # Errors
/// What `prctl` said.
#[cfg(any(test, feature = "test-support"))]
pub fn refuse_af_alg_sockets() -> io::Result<()> {
    // `seccomp_data`: the system call's number at 0, its first argument at 16 (the low
    // half of a little-endian u64). The architecture field is not checked: the filter
    // only has to hold for this native process in a test.
    const NUMBER: u32 = 0;
    #[cfg(target_endian = "little")]
    const FIRST_ARGUMENT: u32 = 16;
    #[cfg(target_endian = "big")]
    const FIRST_ARGUMENT: u32 = 20;
    const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    const JUMP_IF_EQUAL: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    const fn statement(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt: 0, jf: 0, k }
    }
    const fn jump(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter { code: JUMP_IF_EQUAL, jt, jf, k }
    }
    static FILTER: [libc::sock_filter; 6] = [
        statement(LOAD, NUMBER),
        // Not `socket`: on to the last instruction, allow.
        jump(libc::SYS_socket as u32, 0, 3),
        statement(LOAD, FIRST_ARGUMENT),
        // Not AF_ALG: allow.
        jump(libc::AF_ALG as u32, 0, 1),
        statement(RETURN, libc::SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32),
        statement(RETURN, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog { len: FILTER.len() as u16, filter: FILTER.as_ptr().cast_mut() };
    let yes: libc::c_ulong = 1;
    let unused: libc::c_ulong = 0;
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integers and touches no memory of the caller.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, yes, unused, unused, unused) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mode = libc::c_ulong::from(libc::SECCOMP_MODE_FILTER);
    // SAFETY: `program` points at a static filter of `len` instructions, which the kernel
    // copies.
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const program) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
