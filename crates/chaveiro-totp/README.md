# chaveiro-totp

TOTP codes (RFC 6238) from what password managers store: a base32 secret, an
`otpauth://totp/…` URI, or a `steam://` secret for Steam Guard's 5-character codes.

Parsing is lenient the way the Bitwarden and KeePassXC clients are. Base32 ignores case,
padding and characters outside the alphabet; URI parameters that do not parse fall back to
SHA-1, 6 digits and 30 seconds. KeePassXC's spelling of Steam, an `otpauth://` URI with
`encoder=steam`, is read too.

No clock and no I/O: the caller passes the Unix time. The secret and each code are wiped
when dropped.

```rust
use chaveiro_totp::Totp;

let totp = Totp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")?;
assert_eq!(totp.generate(59).as_str(), "94287082");
assert_eq!(totp.seconds_remaining(59), 1);
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
