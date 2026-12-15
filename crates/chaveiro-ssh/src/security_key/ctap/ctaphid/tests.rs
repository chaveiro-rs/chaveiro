// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;

use super::*;
use crate::security_key::ctap::scripted::{
    Event, Fault, ScriptedHidDevice, ScriptedHidHandle, Touch, quick_timing,
};
use crate::security_key::tests::ScriptedAuthenticator;

/// A xorshift walk, so the "random" inputs are the same on every run and a failure names
/// the seed that made it.
struct Walk(u64);

impl Walk {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(limit).unwrap()).unwrap()
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| u8::try_from(self.next() & 0xff).unwrap()).collect()
    }

    fn report(&mut self) -> Report {
        let mut report = [0u8; REPORT_SIZE];
        for byte in &mut report {
            *byte = u8::try_from(self.next() & 0xff).unwrap();
        }
        report
    }
}

fn reassemble(channel: u32, reports: &[Report]) -> Result<Message, FrameError> {
    let mut reassembler = Reassembler::new(channel);
    for report in reports {
        match reassembler.push(report)? {
            Progress::Complete(message) => return Ok(message),
            Progress::Pending | Progress::Ignored => {}
        }
    }
    panic!(
        "(reassembly): expected a complete message | received: {} reports and no end",
        reports.len()
    );
}

#[test]
fn a_short_message_is_one_initialization_packet_padded_with_zeros() {
    let reports = encode_message(0x1234_5678, COMMAND_CBOR, &[1, 2, 3]).unwrap();

    assert_eq!(reports.len(), 1);
    let mut expected = [0u8; REPORT_SIZE];
    expected[..12].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x90, 0x00, 0x03, 1, 2, 3, 0, 0]);
    assert_eq!(reports[0], expected);
}

#[test]
fn an_empty_message_is_one_packet_with_length_zero() {
    let reports = encode_message(0xffff_ffff, COMMAND_CANCEL, &[]).unwrap();

    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0][..7], [0xff, 0xff, 0xff, 0xff, 0x91, 0x00, 0x00]);
    assert!(reports[0][7..].iter().all(|byte| *byte == 0));
}

#[test]
fn a_long_message_continues_in_packets_numbered_from_zero() {
    // 57 bytes fill the first packet, 59 the next, and one more needs a third.
    let payload: Vec<u8> = (0..=u8::MAX).cycle().take(57 + 59 + 1).collect();

    let reports = encode_message(0x0102_0304, COMMAND_MSG, &payload).unwrap();

    assert_eq!(reports.len(), 3);
    assert_eq!(reports[0][..7], [1, 2, 3, 4, 0x83, 0x00, 117]);
    assert_eq!(reports[0][7..], payload[..57]);
    assert_eq!(reports[1][..5], [1, 2, 3, 4, 0]);
    assert_eq!(reports[1][5..], payload[57..116]);
    assert_eq!(reports[2][..5], [1, 2, 3, 4, 1]);
    assert_eq!(reports[2][5], payload[116]);
    assert!(reports[2][6..].iter().all(|byte| *byte == 0));
}

#[test]
fn the_packet_count_changes_exactly_at_the_boundaries() {
    for (length, packets) in [
        (0, 1),
        (57, 1),
        (58, 2),
        (57 + 59, 2),
        (57 + 59 + 1, 3),
        (57 + 59 * 127, 128),
        (57 + 59 * 127 + 1, 129),
        (MAX_MESSAGE, 129),
    ] {
        let reports = encode_message(1, COMMAND_CBOR, &vec![7; length]).unwrap();
        assert_eq!(reports.len(), packets, "(packets for {length} bytes)");
    }
    // The longest message ends on sequence number 127.
    let longest = encode_message(1, COMMAND_CBOR, &vec![7; MAX_MESSAGE]).unwrap();
    assert_eq!(longest.last().unwrap()[4], 127);
    assert_eq!(MAX_MESSAGE, 7609);
}

#[test]
fn a_message_beyond_the_maximum_is_refused_with_its_length() {
    let error = encode_message(1, COMMAND_CBOR, &vec![0; MAX_MESSAGE + 1]).unwrap_err();

    assert_eq!(error, FrameError::TooLong { length: MAX_MESSAGE + 1 });
    assert_eq!(
        error.to_string(),
        "(CTAPHID message): expected at most 7609 bytes | received: 7610 bytes"
    );
}

#[test]
fn every_message_length_up_to_a_few_packets_and_the_maximum_comes_back_whole() {
    let mut walk = Walk(0x1234_5678_9abc_def1);
    let mut lengths: Vec<usize> = (0..=300).collect();
    lengths.extend([MAX_MESSAGE - 1, MAX_MESSAGE]);
    for length in lengths {
        let payload = walk.bytes(length);
        let reports = encode_message(0xdead_beef, COMMAND_CBOR, &payload).unwrap();

        let message = reassemble(0xdead_beef, &reports).unwrap();

        assert_eq!(message, Message { command: COMMAND_CBOR, payload }, "(length {length})");
    }
}

#[test]
fn reports_of_other_channels_in_the_middle_of_a_message_are_skipped() {
    let mut walk = Walk(99);
    let payload = walk.bytes(300);
    let ours = encode_message(0x1111_1111, COMMAND_CBOR, &payload).unwrap();
    let other = encode_message(0x2222_2222, COMMAND_MSG, &walk.bytes(200)).unwrap();
    let mut mixed = Vec::new();
    for (ours, other) in ours.iter().zip(other.iter().cycle()) {
        mixed.push(*other);
        mixed.push(*ours);
    }

    let message = reassemble(0x1111_1111, &mixed).unwrap();

    assert_eq!(message.payload, payload);
    let mut reassembler = Reassembler::new(0x1111_1111);
    assert_eq!(reassembler.push(&other[0]).unwrap(), Progress::Ignored);
    assert!(!reassembler.in_progress(), "(other channel): expected no message begun");
}

#[test]
fn a_length_beyond_the_maximum_is_refused_at_the_first_packet() {
    let mut report = [0u8; REPORT_SIZE];
    report[..4].copy_from_slice(&5u32.to_be_bytes());
    report[4] = 0x90;
    report[5..7].copy_from_slice(&u16::try_from(MAX_MESSAGE + 1).unwrap().to_be_bytes());
    let mut reassembler = Reassembler::new(5);

    let error = reassembler.push(&report).unwrap_err();

    assert_eq!(error, FrameError::DeclaredTooLong { declared: MAX_MESSAGE + 1 });
    assert!(error.to_string().contains("the device announced 7610"), "received: {error}");
    // 65535, the most the field holds.
    report[5..7].copy_from_slice(&[0xff, 0xff]);
    assert!(matches!(
        Reassembler::new(5).push(&report),
        Err(FrameError::DeclaredTooLong { declared: 65535 })
    ));
}

#[test]
fn the_announced_length_alone_allocates_nothing_beyond_the_packets_received() {
    let mut report = [0u8; REPORT_SIZE];
    report[..4].copy_from_slice(&5u32.to_be_bytes());
    report[4] = 0x90;
    report[5..7].copy_from_slice(&u16::try_from(MAX_MESSAGE).unwrap().to_be_bytes());
    let mut reassembler = Reassembler::new(5);

    assert_eq!(reassembler.push(&report).unwrap(), Progress::Pending);

    let partial = reassembler.partial.as_ref().unwrap();
    assert_eq!(partial.data.len(), 57);
    assert!(partial.data.capacity() <= 64, "(capacity): expected one packet's worth");
}

#[test]
fn the_sequence_must_count_up_from_zero() {
    let payload = vec![9u8; 57 + 59 * 3];
    let reports = encode_message(7, COMMAND_CBOR, &payload).unwrap();

    // A packet skipped.
    let skipped = [reports[0], reports[2], reports[3]];
    let mut reassembler = Reassembler::new(7);
    reassembler.push(&skipped[0]).unwrap();
    assert_eq!(
        reassembler.push(&skipped[1]).unwrap_err(),
        FrameError::BadSequence { expected: 0, received: 1 }
    );
    // A packet repeated.
    let mut reassembler = Reassembler::new(7);
    reassembler.push(&reports[0]).unwrap();
    reassembler.push(&reports[1]).unwrap();
    assert_eq!(
        reassembler.push(&reports[1]).unwrap_err(),
        FrameError::BadSequence { expected: 1, received: 0 }
    );
    // A continuation with nothing begun.
    assert_eq!(
        Reassembler::new(7).push(&reports[1]).unwrap_err(),
        FrameError::UnexpectedContinuation { sequence: 0 }
    );
    // A new message before the last is complete.
    let mut reassembler = Reassembler::new(7);
    reassembler.push(&reports[0]).unwrap();
    assert_eq!(
        reassembler.push(&reports[0]).unwrap_err(),
        FrameError::UnexpectedInit { command: COMMAND_CBOR }
    );
}

#[test]
fn every_frame_error_names_what_was_expected_and_received() {
    for error in [
        FrameError::TooLong { length: 1 },
        FrameError::DeclaredTooLong { declared: 1 },
        FrameError::UnexpectedContinuation { sequence: 3 },
        FrameError::UnexpectedInit { command: 0x10 },
        FrameError::BadSequence { expected: 1, received: 2 },
    ] {
        let message = error.to_string();
        assert!(
            message.starts_with("(CTAPHID ")
                && message.contains(": expected ")
                && message.contains(" | received: "),
            "(message): expected the (what): expected X | received: Y form | received: {message}"
        );
    }
}

/// The reassembler never panics on any report, never returns a message longer than it was
/// told, and never holds more than 7609 bytes: random reports on a channel they may or may
/// not be for, in long runs.
#[test]
fn random_reports_never_panic_nor_exceed_the_bound() {
    for seed in 1..=40u64 {
        let mut walk = Walk(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let channel = 0xabcd_0000 + u32::try_from(seed).unwrap();
        let mut reassembler = Reassembler::new(channel);
        for _ in 0..500 {
            let mut report = walk.report();
            // Half the reports are for this channel, so most of them get in.
            if walk.below(2) == 0 {
                report[..4].copy_from_slice(&channel.to_be_bytes());
            }
            match reassembler.push(&report) {
                Ok(Progress::Complete(message)) => {
                    assert!(
                        message.payload.len() <= MAX_MESSAGE,
                        "(seed {seed}): expected at most {MAX_MESSAGE} bytes | received: {}",
                        message.payload.len()
                    );
                }
                Ok(Progress::Pending | Progress::Ignored) => {}
                Err(_) => reassembler = Reassembler::new(channel),
            }
            if let Some(partial) = &reassembler.partial {
                assert!(partial.data.len() <= MAX_MESSAGE && partial.declared <= MAX_MESSAGE);
            }
        }
    }
}

/// What the reassembler gives for valid messages cut and mixed in every way a test can
/// think of: messages of random lengths back to back on one channel, with noise of other
/// channels between the packets.
#[test]
fn random_messages_back_to_back_with_noise_come_back_whole_in_order() {
    let mut walk = Walk(0x00c0_ffee_1234_5678);
    for round in 0..30 {
        let mut reassembler = Reassembler::new(0x7000_0001);
        for _ in 0..10 {
            let length = walk.below(700);
            let payload = walk.bytes(length);
            let mut done = None;
            for report in encode_message(0x7000_0001, COMMAND_CBOR, &payload).unwrap() {
                for _ in 0..walk.below(3) {
                    let mut noise = walk.report();
                    noise[..4].copy_from_slice(&0x7000_0002u32.to_be_bytes());
                    assert_eq!(reassembler.push(&noise).unwrap(), Progress::Ignored);
                }
                if let Progress::Complete(message) = reassembler.push(&report).unwrap() {
                    done = Some(message);
                }
            }
            assert_eq!(
                done,
                Some(Message { command: COMMAND_CBOR, payload }),
                "(round {round}, length {length})"
            );
        }
    }
}

#[test]
fn padding_after_the_declared_length_is_not_part_of_the_message() {
    let mut report = encode_message(3, COMMAND_CBOR, &[1, 2]).unwrap()[0];
    report[20] = 0xee;

    assert_eq!(
        reassemble(3, &[report]).unwrap(),
        Message { command: COMMAND_CBOR, payload: vec![1, 2] }
    );
}

#[test]
fn the_error_names_and_the_unplugged_test_cover_what_a_hidraw_node_reports() {
    for (code, name) in [
        (0x01, "invalid command"),
        (0x02, "invalid parameter"),
        (0x03, "invalid length"),
        (0x04, "invalid sequence"),
        (0x05, "message timeout"),
        (0x0a, "channel lock required"),
        (0x0b, "invalid channel"),
        (0x7f, "unspecified error"),
        (0x55, "unknown"),
    ] {
        assert_eq!(device_error_name(code), name);
    }
    assert!(device_error_name(0x06).starts_with("channel busy"));
    assert!(is_unplugged(&io::Error::from(io::ErrorKind::NotConnected)));
    assert!(is_unplugged(&io::Error::from(io::ErrorKind::BrokenPipe)));
    assert!(is_unplugged(&io::Error::from(io::ErrorKind::UnexpectedEof)));
    assert!(is_unplugged(&io::Error::from_raw_os_error(19)));
    assert!(is_unplugged(&io::Error::from_raw_os_error(5)));
    assert!(!is_unplugged(&io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(!is_unplugged(&io::Error::from(io::ErrorKind::TimedOut)));
}

// The exchange, against a scripted key.

fn key() -> (ScriptedHidDevice, Arc<ScriptedAuthenticator>) {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    (ScriptedHidDevice::holding(&signer), signer)
}

fn open_channel(handle: &mut ScriptedHidHandle) -> Channel<'_> {
    Channel::open(handle, quick_timing(), *b"nonce-01", &|| false).unwrap()
}

fn far() -> Wait<'static> {
    Wait { deadline: Instant::now() + Duration::from_secs(10), cancelled: &|| false }
}

/// A getInfo request, which every scripted key answers at once.
const GET_INFO: &[u8] = &[0x04];

#[test]
fn a_channel_is_the_one_the_device_allocated_with_its_capabilities() {
    let (device, _signer) = key();
    let mut handle = device.handle();

    let channel = open_channel(&mut handle);

    assert_eq!(channel.id(), 0x1000_0001);
    assert!(channel.supports_cbor() && channel.supports_msg());
    assert!(format!("{channel:?}").contains("0x10000001"));
    assert_eq!(device.events(), [Event::Init]);
    // A second request for a channel gets another.
    let mut again = device.handle();
    assert_eq!(open_channel(&mut again).id(), 0x1000_0002);
}

#[test]
fn the_capability_bits_tell_ctap2_from_u2f() {
    let signer = Arc::new(ScriptedAuthenticator::ed25519());
    for (device, cbor, msg) in [
        (ScriptedHidDevice::holding(&signer), true, true),
        (ScriptedHidDevice::holding(&signer).u2f_only(), false, true),
        (ScriptedHidDevice::holding(&signer).ctap2_only(), true, false),
    ] {
        let mut handle = device.handle();
        let channel = open_channel(&mut handle);
        assert_eq!((channel.supports_cbor(), channel.supports_msg()), (cbor, msg));
    }
}

#[test]
fn answers_of_other_programs_and_older_requests_to_the_broadcast_are_skipped() {
    let (device, _signer) = key();
    // Another program's channel answer, with its own nonce, comes first.
    let mut other_answer = b"someone!".to_vec();
    other_answer.extend_from_slice(&0x5555_5555u32.to_be_bytes());
    other_answer.extend_from_slice(&[2, 1, 0, 0, 0x05]);
    let noise = encode_message(BROADCAST_CHANNEL, COMMAND_INIT, &other_answer).unwrap()[0];
    // And a report for a channel that is not the broadcast.
    let other_channel = encode_message(0x4444_4444, COMMAND_CBOR, &[0]).unwrap()[0];
    let device = device.noise_before_init_answers(noise).noise_before_init_answers(other_channel);
    let mut handle = device.handle();

    let channel = open_channel(&mut handle);

    assert_eq!(channel.id(), 0x1000_0001, "(channel): expected the one asked for, not 0x55555555");
}

/// A wedged device: it takes what it is sent and gives nothing back.
struct Wedged;

impl HidDevice for Wedged {
    fn write_report(&mut self, _report: &Report, _timeout: Duration) -> io::Result<()> {
        Ok(())
    }
    fn read_report(&mut self, timeout: Duration) -> io::Result<Option<Report>> {
        thread::sleep(timeout);
        Ok(None)
    }
}

/// How many `CTAPHID_CANCEL` the device was sent.
fn cancels(device: &ScriptedHidDevice) -> usize {
    device.events().iter().filter(|event| **event == Event::Cancel).count()
}

#[test]
fn a_device_that_never_answers_the_channel_request_times_out_within_the_quick_wait() {
    let started = Instant::now();

    let error = Channel::open(&mut Wedged, quick_timing(), [0; 8], &|| false).unwrap_err();

    assert!(matches!(error, ExchangeError::TimedOut), "received: {error:?}");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(250) && waited < Duration::from_secs(5),
        "(wait): expected about 300 ms | received: {waited:?}"
    );
}

#[test]
fn a_client_that_leaves_during_the_channel_request_does_not_wait_for_the_device() {
    // The quick wait of a real device is 5 s; the client leaves after a few looks.
    let timing = Timing { quick: Duration::from_secs(30), ..quick_timing() };
    let looks = std::sync::atomic::AtomicUsize::new(0);
    let leaves_after_a_while = || looks.fetch_add(1, Ordering::SeqCst) >= 3;
    let started = Instant::now();

    let error = Channel::open(&mut Wedged, timing, [0; 8], &leaves_after_a_while).unwrap_err();

    assert!(matches!(error, ExchangeError::Cancelled), "received: {error:?}");
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(5),
        "(wait): expected the client's leaving to end the request at once | received: {waited:?}"
    );
}

#[test]
fn a_client_gone_before_the_channel_request_writes_nothing() {
    let (device, _signer) = key();
    let mut handle = device.handle();

    let error = Channel::open(&mut handle, quick_timing(), *b"nonce-01", &|| true).unwrap_err();

    assert!(matches!(error, ExchangeError::Cancelled), "received: {error:?}");
    assert!(
        device.events().is_empty(),
        "(events): expected nothing sent | received: {:?}",
        device.events()
    );
}

#[test]
fn a_channel_answer_that_is_malformed_is_refused_with_the_reason() {
    for (answer, reason) in [
        // Too short: nonce, channel, and nothing after.
        ([b"nonce-01".as_slice(), &[0, 0, 0, 9]].concat(), "of 12 bytes, expected 17"),
        // Channel 0.
        ([b"nonce-01".as_slice(), &[0, 0, 0, 0, 2, 1, 0, 0, 5]].concat(), "the channel 0x00000000"),
        // The broadcast channel as an allocation.
        (
            [b"nonce-01".as_slice(), &[0xff, 0xff, 0xff, 0xff, 2, 1, 0, 0, 5]].concat(),
            "the channel 0xffffffff",
        ),
        // A protocol version of 1.
        (
            [b"nonce-01".as_slice(), &[0, 0, 0, 9, 1, 1, 0, 0, 5]].concat(),
            "protocol version 1, expected 2",
        ),
    ] {
        struct Replies(Vec<Report>);
        impl HidDevice for Replies {
            fn write_report(&mut self, _report: &Report, _timeout: Duration) -> io::Result<()> {
                Ok(())
            }
            fn read_report(&mut self, _timeout: Duration) -> io::Result<Option<Report>> {
                Ok(self.0.pop())
            }
        }
        let reports = encode_message(BROADCAST_CHANNEL, COMMAND_INIT, &answer).unwrap();

        let error = Channel::open(&mut Replies(reports), quick_timing(), *b"nonce-01", &|| false)
            .unwrap_err();

        assert!(
            matches!(&error, ExchangeError::Protocol(message) if message.contains(reason)),
            "(answer {answer:02x?}): expected {reason} | received: {error:?}"
        );
    }
}

#[test]
fn an_error_in_answer_to_the_channel_request_is_reported_with_its_code() {
    struct Refuses(Vec<Report>);
    impl HidDevice for Refuses {
        fn write_report(&mut self, _report: &Report, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }
        fn read_report(&mut self, _timeout: Duration) -> io::Result<Option<Report>> {
            Ok(self.0.pop())
        }
    }
    let reports = encode_message(BROADCAST_CHANNEL, COMMAND_ERROR, &[0x06]).unwrap();

    let error =
        Channel::open(&mut Refuses(reports), quick_timing(), [0; 8], &|| false).unwrap_err();

    assert!(matches!(error, ExchangeError::Device(0x06)), "received: {error:?}");
    assert!(error.to_string().contains("channel busy"), "received: {error}");
}

#[test]
fn a_request_gets_its_answer_and_nothing_is_cancelled() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);

    let answer = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap();

    assert_eq!(answer.command, COMMAND_CBOR);
    assert_eq!(answer.payload[0], 0, "(status): expected CTAP2_OK");
    assert_eq!(device.events(), [Event::Init, Event::GetInfo]);
}

fn assertion_request(user_presence: bool) -> Vec<u8> {
    use crate::security_key::ctap::ctap2::GetAssertionRequest;
    GetAssertionRequest {
        rp_id: "ssh:",
        client_data_hash: [0x42; 32],
        credential_id: crate::security_key::tests::KEY_HANDLE,
        user_presence,
        user_verification: false,
        pin_uv_auth: None,
    }
    .encode()
}

#[test]
fn keepalives_while_the_device_waits_for_a_touch_do_not_end_the_wait() {
    let (device, _signer) = key();
    let device = device.touched(Touch::After(25));
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);

    let answer = channel.call(COMMAND_CBOR, &assertion_request(true), &far()).unwrap();

    assert_eq!(answer.command, COMMAND_CBOR);
    assert_eq!(answer.payload[0], 0, "(status): expected a signature after the touch");
    assert!(
        !device.events().contains(&Event::Cancel),
        "(events): expected no cancel for a request that was answered"
    );
    assert!(!device.is_waiting_for_a_touch());
}

#[test]
fn a_client_that_leaves_cancels_the_request_and_a_late_signature_is_not_used() {
    let (device, _signer) = key();
    let device = device.touched(Touch::Never);
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    let looks = std::sync::atomic::AtomicUsize::new(0);
    let leaves_after_a_while = || looks.fetch_add(1, Ordering::SeqCst) >= 10;
    let wait = Wait {
        deadline: Instant::now() + Duration::from_secs(10),
        cancelled: &leaves_after_a_while,
    };

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &wait).unwrap_err();

    assert!(matches!(error, ExchangeError::Cancelled), "received: {error:?}");
    assert!(device.events().contains(&Event::Cancel), "(events): expected CTAPHID_CANCEL sent");
    assert!(!device.is_waiting_for_a_touch(), "(device): expected the request ended");
}

#[test]
fn an_answer_that_comes_after_the_cancel_is_discarded_as_cancelled() {
    // The device does not hear the cancel, is touched as the client leaves, and signs: that
    // signature is for nobody.
    let (device, _signer) = key();
    let device = device.touched(Touch::After(30)).ignoring_cancel();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    let looks = std::sync::atomic::AtomicUsize::new(0);
    let gone = || looks.fetch_add(1, Ordering::SeqCst) >= 3;
    let wait = Wait { deadline: Instant::now() + Duration::from_secs(10), cancelled: &gone };

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &wait).unwrap_err();

    assert!(matches!(error, ExchangeError::Cancelled), "received: {error:?}");
    assert!(device.events().contains(&Event::Cancel));
    assert!(
        !device.is_waiting_for_a_touch(),
        "(device): expected it to have signed, which the client discarded"
    );
}

#[test]
fn a_request_past_its_deadline_is_cancelled_and_reported_as_timed_out() {
    let (device, _signer) = key();
    let device = device.touched(Touch::Never);
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    let wait = Wait { deadline: Instant::now() + Duration::from_millis(80), cancelled: &|| false };
    let started = Instant::now();

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &wait).unwrap_err();

    assert!(matches!(error, ExchangeError::TimedOut), "received: {error:?}");
    assert!(started.elapsed() >= Duration::from_millis(70));
    assert!(
        device.events().contains(&Event::Cancel),
        "(events): expected a cancel at the deadline"
    );
}

#[test]
fn a_device_that_ignores_the_cancel_is_left_after_the_grace_period() {
    let (device, _signer) = key();
    // Wedged after the request: no answer, no keepalive, and it hears nothing.
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.fault(Fault::Silence);
    let wait = Wait { deadline: Instant::now() + Duration::from_millis(30), cancelled: &|| false };
    let started = Instant::now();

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &wait).unwrap_err();

    assert!(matches!(error, ExchangeError::TimedOut), "received: {error:?}");
    let waited = started.elapsed();
    // The deadline, then the grace period of 150 ms, and no more.
    assert!(
        waited >= Duration::from_millis(150) && waited < Duration::from_secs(5),
        "(wait): expected the deadline and the grace | received: {waited:?}"
    );
}

#[test]
fn a_hid_error_is_reported_with_its_code() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.fault(Fault::HidError(0x03));

    let error = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap_err();

    assert!(matches!(error, ExchangeError::Device(0x03)), "received: {error:?}");
    assert!(error.to_string().contains("invalid length"), "received: {error}");
}

#[test]
fn a_message_that_stops_after_its_first_packet_stalls() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    // The device announces 200 bytes and sends the first 57, then goes quiet.
    device.fault(Fault::Reports(Box::new(|channel| {
        vec![encode_message(channel, COMMAND_CBOR, &[0; 200]).unwrap()[0]]
    })));

    let error = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap_err();

    assert!(matches!(error, ExchangeError::Stalled), "received: {error:?}");
    assert_eq!(cancels(&device), 1, "(events): expected one CTAPHID_CANCEL for a stalled message");
}

#[test]
fn a_continuation_out_of_order_in_the_answer_is_refused_by_sequence() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.fault(Fault::Reports(Box::new(|channel| {
        let mut reports = encode_message(channel, COMMAND_CBOR, &[5; 200]).unwrap();
        reports.swap(1, 2);
        reports
    })));

    let error = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap_err();

    assert!(
        matches!(error, ExchangeError::Frame(FrameError::BadSequence { expected: 0, received: 1 })),
        "received: {error:?}"
    );
    assert_eq!(cancels(&device), 1, "(events): expected one CTAPHID_CANCEL for a frame error");
}

#[test]
fn an_answer_that_announces_too_much_is_refused() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.fault(Fault::Reports(Box::new(|channel| {
        let mut report = [0u8; REPORT_SIZE];
        report[..4].copy_from_slice(&channel.to_be_bytes());
        report[4] = COMMAND_CBOR | 0x80;
        report[5..7].copy_from_slice(&0xffffu16.to_be_bytes());
        vec![report]
    })));

    let error = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap_err();

    assert!(
        matches!(error, ExchangeError::Frame(FrameError::DeclaredTooLong { declared: 65535 })),
        "received: {error:?}"
    );
    assert_eq!(cancels(&device), 1, "(events): expected one CTAPHID_CANCEL for a frame error");
}

#[test]
fn reports_for_other_channels_while_waiting_are_not_the_answer() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.fault(Fault::Reports(Box::new(|channel| {
        let mut reports = encode_message(channel ^ 0xff, COMMAND_CBOR, &[0x7f]).unwrap();
        reports.extend(encode_message(channel, COMMAND_CBOR, &[0x00, 0xa0]).unwrap());
        reports
    })));

    let answer = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap();

    assert_eq!(answer.payload, [0x00, 0xa0]);
}

#[test]
fn a_device_unplugged_during_the_wait_is_an_unplugged_error_and_nothing_hangs() {
    let (device, _signer) = key();
    let device = device.touched(Touch::Never);
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.unplug_after_reads(5);

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &far()).unwrap_err();

    assert!(matches!(&error, ExchangeError::Io(io) if is_unplugged(io)), "received: {error:?}");
}

#[test]
fn a_read_error_while_the_device_waits_for_a_touch_cancels_the_request() {
    let (device, _signer) = key();
    let device = device.touched(Touch::Never);
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.fail_reads_after(5);

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &far()).unwrap_err();

    assert!(
        matches!(&error, ExchangeError::Io(io) if io.to_string().contains("a read failed")),
        "received: {error:?}"
    );
    assert_eq!(cancels(&device), 1, "(events): expected one CTAPHID_CANCEL after a read error");
    assert!(
        !device.is_waiting_for_a_touch(),
        "(device): expected the request ended, or it would wait for a touch nobody gives"
    );
}

#[test]
fn a_read_error_after_the_cancel_does_not_send_a_second_one() {
    let (device, _signer) = key();
    // Ignores the cancel, so the request goes on until the reads fail.
    let device = device.touched(Touch::Never).ignoring_cancel();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    let looks = std::sync::atomic::AtomicUsize::new(0);
    let gone = || looks.fetch_add(1, Ordering::SeqCst) >= 2;
    let wait = Wait { deadline: Instant::now() + Duration::from_secs(10), cancelled: &gone };
    device.fail_reads_after(8);

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &wait).unwrap_err();

    assert!(matches!(error, ExchangeError::Io(_)), "received: {error:?}");
    assert_eq!(cancels(&device), 1, "(events): expected the cancel of the client leaving only");
}

#[test]
fn a_write_to_a_device_that_went_away_fails_at_once() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    device.unplug();

    let error = channel.call(COMMAND_CBOR, GET_INFO, &far()).unwrap_err();

    assert!(matches!(&error, ExchangeError::Io(io) if is_unplugged(io)), "received: {error:?}");
}

#[test]
fn a_client_gone_before_the_call_starts_still_sends_the_request_then_cancels_it() {
    // The caller checks before it starts one; inside, a client already gone cancels at the
    // first look, so a request does not wait for a touch for nobody.
    let (device, _signer) = key();
    let device = device.touched(Touch::Never);
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);
    let wait = Wait { deadline: Instant::now() + Duration::from_secs(10), cancelled: &|| true };

    let error = channel.call(COMMAND_CBOR, &assertion_request(true), &wait).unwrap_err();

    assert!(matches!(error, ExchangeError::Cancelled), "received: {error:?}");
    assert!(!device.is_waiting_for_a_touch());
}

#[test]
fn a_message_too_long_to_send_is_refused_before_anything_is_written() {
    let (device, _signer) = key();
    let mut handle = device.handle();
    let mut channel = open_channel(&mut handle);

    let error = channel.call(COMMAND_CBOR, &vec![0; MAX_MESSAGE + 1], &far()).unwrap_err();

    assert!(
        matches!(error, ExchangeError::Frame(FrameError::TooLong { .. })),
        "received: {error:?}"
    );
    assert_eq!(device.events(), [Event::Init], "(events): expected nothing sent after the channel");
}

#[test]
fn every_exchange_error_names_what_was_expected_and_received() {
    for error in [
        ExchangeError::Io(io::Error::from(io::ErrorKind::TimedOut)),
        ExchangeError::Frame(FrameError::TooLong { length: 1 }),
        ExchangeError::Device(0x06),
        ExchangeError::Protocol("x".into()),
        ExchangeError::Stalled,
        ExchangeError::TimedOut,
        ExchangeError::Cancelled,
    ] {
        let message = error.to_string();
        assert!(
            message.contains(": expected ") && message.contains(" | received: "),
            "(message): expected the (what): expected X | received: Y form | received: {message}"
        );
    }
}

#[test]
fn the_default_timing_waits_as_long_as_a_device_may_need() {
    let timing = Timing::default();

    assert_eq!(timing.poll, Duration::from_millis(50));
    assert!(
        timing.quick >= Duration::from_secs(1) && timing.cancel_grace >= Duration::from_secs(1)
    );
    assert!(
        timing.continuation >= Duration::from_millis(500),
        "(continuation): CTAPHID allows 500 ms"
    );
}

#[test]
fn all_channels_the_scripted_device_gives_are_distinct() {
    let (device, _signer) = key();
    let mut seen = HashSet::new();
    for _ in 0..20 {
        let mut handle = device.handle();
        assert!(seen.insert(open_channel(&mut handle).id()));
    }
}
