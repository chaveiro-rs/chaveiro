// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn an_http_address_that_reads_back_as_itself_is_opened() {
    for (text, opened) in [
        ("https://example.com", "https://example.com/"),
        ("https://example.com/", "https://example.com/"),
        ("http://example.com:8080", "http://example.com:8080/"),
        ("https://example.com/a?b=1&c=%20#d", "https://example.com/a?b=1&c=%20#d"),
        ("https://xn--exmple-cua.com/", "https://xn--exmple-cua.com/"),
        ("https://[::1]:8443/x", "https://[::1]:8443/x"),
    ] {
        let parsed = WebAddress::parse(text);
        assert_eq!(
            parsed.as_ref().map(WebAddress::as_str),
            Some(opened),
            "(address {text:?}): expected it opened"
        );
    }
}

#[test]
fn any_other_scheme_credentials_or_a_rewritten_address_is_refused() {
    for text in [
        "",
        "example.com",
        "//example.com/",
        "file:///etc/passwd",
        "ssh://example.com",
        "javascript:alert(1)",
        "ms-msdt:/id",
        "androidapp://com.example",
        r"C:\Windows\System32\calc.exe",
        r"\\host\share",
        // Credentials in the authority.
        "https://user@example.com/",
        "https://user:password@example.com/",
        "https://bank.example@evil.example/",
        "https://@example.com/",
        // Control characters and spaces.
        "https://example.com/\n",
        "https://exa\tmple.com/",
        "https://example.com/\u{202e}fdp",
        " https://example.com/",
        "https://example.com/a b",
        // Written otherwise by a parser.
        "HTTPS://example.com/",
        "https://EXAMPLE.com/",
        "https://exämple.com/",
        "https://example.com:443/",
        "https:/example.com/",
        r"https:\\example.com\",
        "https://example.com/a/../b",
        "https://example.com?q",
        "https://example.com/\"quoted\"",
        "https://127.1/",
    ] {
        let parsed = WebAddress::parse(text);
        assert_eq!(parsed, None, "(address {text:?}): expected it refused");
    }
}
