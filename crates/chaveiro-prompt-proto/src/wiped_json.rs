// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON decoding that leaves no unwiped copy of an escaped string.
//!
//! `serde_json` decodes a string with an escape (`\"`, `\\`, `\n`, `\uXXXX`) into a scratch
//! buffer of its own and frees it without wiping it, so a secret with a quote, a backslash
//! or a control character leaves a copy in freed memory. [`from_slice`] reads the same JSON
//! without that buffer: `serde_json` only finds where each value starts and ends, and an
//! escaped string is decoded here, into a buffer wiped once the value has taken its copy.
//!
//! A string without escapes is handed to the value straight from the input, as
//! `serde_json::from_slice` does. Object keys still go through `serde_json`; they are
//! field names, not secrets.

use std::fmt;

use serde::Deserialize;
use serde::de::value::{BorrowedStrDeserializer, StrDeserializer};
use serde::de::{self, DeserializeSeed, Deserializer as _, Visitor};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

/// Decodes `bytes`, one JSON value, into a `T`, like `serde_json::from_slice`, without
/// leaving an unwiped copy of an escaped string in freed memory.
///
/// Map keys must be strings: a key `serde_json` would read as a number is not read as one.
///
/// # Errors
///
/// `bytes` is not JSON, or not the JSON of a `T`. Like `serde_json`'s, the message names a
/// line and a column, and names a string's text only when the string has the wrong type.
pub fn from_slice<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> serde_json::Result<T> {
    // Checks the whole text and finds the value without decoding any string in it.
    let raw: &'de RawValue = serde_json::from_slice(bytes)?;
    T::deserialize(WipedJsonValue { raw })
}

/// Decodes `raw`, the JSON text of a string with its quotes, into a buffer wiped when it is
/// dropped.
///
/// The buffer is sized for the encoded text up front: decoding never makes text longer, so
/// it does not grow and leave a copy behind either.
///
/// # Errors
///
/// What is wrong with `raw` when it is not a JSON string. The message never holds `raw`.
pub fn decode_string(raw: &str) -> Result<Zeroizing<String>, String> {
    let Some(mut rest) = raw.strip_prefix('"').and_then(|text| text.strip_suffix('"')) else {
        return Err(
            "(JSON string): expected a JSON string | received: another JSON value".to_owned()
        );
    };
    // Wiped on every return, the failed ones included.
    let mut decoded = Zeroizing::new(String::with_capacity(rest.len()));
    while let Some(backslash) = rest.find('\\') {
        let (plain, escape) = rest.split_at(backslash);
        decoded.push_str(plain);
        let mut escaped = escape.chars().skip(1);
        let (character, used) = match escaped.next() {
            Some('"') => ('"', 2),
            Some('\\') => ('\\', 2),
            Some('/') => ('/', 2),
            Some('b') => ('\u{8}', 2),
            Some('f') => ('\u{c}', 2),
            Some('n') => ('\n', 2),
            Some('r') => ('\r', 2),
            Some('t') => ('\t', 2),
            Some('u') => decode_unicode_escape(escape)?,
            _ => {
                return Err("(JSON string): expected a JSON escape after \\ | received: \
                            another character or the end"
                    .to_owned());
            }
        };
        decoded.push(character);
        rest = escape.get(used..).unwrap_or_default();
    }
    decoded.push_str(rest);
    Ok(decoded)
}

/// Decodes the `\uXXXX` escape, or the `\uXXXX\uXXXX` surrogate pair, at the start of
/// `escape`. Returns the character and how many bytes of `escape` it took.
fn decode_unicode_escape(escape: &str) -> Result<(char, usize), String> {
    const HIGH_SURROGATES: std::ops::Range<u32> = 0xD800..0xDC00;
    const LOW_SURROGATES: std::ops::Range<u32> = 0xDC00..0xE000;
    // The code unit of the `\uXXXX` that starts at `start`. `from_str_radix` would also
    // take a sign, so the digits are checked first.
    let unit_at = |start: usize| {
        let digits = escape.get(start..)?.get(..6)?.strip_prefix("\\u")?;
        digits.bytes().all(|byte| byte.is_ascii_hexdigit()).then_some(())?;
        u32::from_str_radix(digits, 16).ok()
    };
    let Some(high) = unit_at(0) else {
        return Err("(JSON string): expected \\u and four hex digits | received: fewer".to_owned());
    };
    if !HIGH_SURROGATES.contains(&high) {
        // A lone low surrogate is no character.
        return char::from_u32(high).map(|decoded| (decoded, 6)).ok_or_else(|| {
            "(JSON string): expected a character in \\u | received: a lone low surrogate".to_owned()
        });
    }
    let Some(low) = unit_at(6).filter(|low| LOW_SURROGATES.contains(low)) else {
        return Err(
            "(JSON string): expected a low surrogate after a high one | received: none".to_owned()
        );
    };
    let code_point =
        0x1_0000 + ((high - HIGH_SURROGATES.start) << 10) + (low - LOW_SURROGATES.start);
    char::from_u32(code_point).map(|decoded| (decoded, 12)).ok_or_else(|| {
        "(JSON string): expected a character in \\u | received: an invalid surrogate pair"
            .to_owned()
    })
}

/// One JSON value of the input, found but not decoded.
#[derive(Clone, Copy)]
struct WipedJsonValue<'de> {
    raw: &'de RawValue,
}

/// What [`WipedJsonValue`] does with a value of each shape.
enum ValueShape {
    /// Walked here, so the strings in it are found.
    Object,
    /// Walked here too.
    Array,
    /// Decoded here, into a wiped buffer.
    EscapedString,
    /// A number, `true`, `false`, `null` or a string without escapes: `serde_json` reads it
    /// without a buffer of its own.
    Plain,
}

impl<'de> WipedJsonValue<'de> {
    fn shape(self) -> ValueShape {
        let text = self.raw.get().trim_start();
        match text.as_bytes().first() {
            Some(b'{') => ValueShape::Object,
            Some(b'[') => ValueShape::Array,
            Some(b'"') if text.contains('\\') => ValueShape::EscapedString,
            _ => ValueShape::Plain,
        }
    }

    fn visit_object<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        let ObjectEntries(entries) = serde_json::from_str(self.raw.get())?;
        visitor.visit_map(WipedJsonObject { entries: entries.into_iter(), value: None })
    }

    fn visit_array<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        let elements: Vec<&'de RawValue> = serde_json::from_str(self.raw.get())?;
        visitor.visit_seq(WipedJsonArray { elements: elements.into_iter() })
    }

    /// Hands the visitor the decoded text, which it copies; the decoded buffer is wiped.
    fn visit_escaped_string<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        let decoded = decode_string(self.raw.get()).map_err(de::Error::custom)?;
        visitor.visit_str(&decoded)
    }

    /// Walks an object or an array, decodes an escaped string, or hands anything else to
    /// `serde_json` through `plain`.
    fn walk_or<V: Visitor<'de>>(
        self,
        visitor: V,
        plain: impl FnOnce(&'de RawValue, V) -> serde_json::Result<V::Value>,
    ) -> serde_json::Result<V::Value> {
        match self.shape() {
            ValueShape::Object => self.visit_object(visitor),
            ValueShape::Array => self.visit_array(visitor),
            ValueShape::EscapedString => self.visit_escaped_string(visitor),
            ValueShape::Plain => plain(self.raw, visitor),
        }
    }
}

/// Declares `deserialize_*` methods that walk or decode as [`WipedJsonValue::walk_or`] does
/// and hand a plain value to the same method of `serde_json`.
macro_rules! walk_or_forward {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
            self.walk_or(visitor, |raw, visitor| raw.$method(visitor))
        }
    )*};
}

impl<'de> de::Deserializer<'de> for WipedJsonValue<'de> {
    type Error = serde_json::Error;

    walk_or_forward! {
        deserialize_any deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32
        deserialize_i64 deserialize_i128 deserialize_u8 deserialize_u16 deserialize_u32
        deserialize_u64 deserialize_u128 deserialize_f32 deserialize_f64 deserialize_char
        deserialize_str deserialize_string deserialize_bytes deserialize_byte_buf
        deserialize_unit deserialize_seq deserialize_map deserialize_identifier
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        match self.shape() {
            ValueShape::Plain => self.raw.deserialize_option(visitor),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.walk_or(visitor, |raw, visitor| raw.deserialize_unit_struct(name, visitor))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        match self.shape() {
            ValueShape::Plain => self.raw.deserialize_newtype_struct(name, visitor),
            _ => visitor.visit_newtype_struct(self),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.walk_or(visitor, |raw, visitor| raw.deserialize_tuple(len, visitor))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.walk_or(visitor, |raw, visitor| raw.deserialize_tuple_struct(name, len, visitor))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.walk_or(visitor, |raw, visitor| raw.deserialize_struct(name, fields, visitor))
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        match self.shape() {
            // `{"variant": content}`: the content may hold a secret.
            ValueShape::Object => {
                let ObjectEntries(entries) = serde_json::from_str(self.raw.get())?;
                let [(variant, content)] = <[_; 1]>::try_from(entries).map_err(|entries| {
                    de::Error::custom(format!(
                        "(JSON enum {name}): expected an object with one key | received: {} \
                         keys",
                        entries.len()
                    ))
                })?;
                visitor.visit_enum(WipedJsonVariant {
                    variant,
                    content: WipedJsonValue { raw: content },
                })
            }
            ValueShape::Array => self.visit_array(visitor),
            // A unit variant: its name is no secret, so `serde_json` may decode it.
            ValueShape::EscapedString | ValueShape::Plain => {
                self.raw.deserialize_enum(name, variants, visitor)
            }
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> serde_json::Result<V::Value> {
        // `serde_json` skips a value without decoding its strings.
        self.raw.deserialize_ignored_any(visitor)
    }
}

/// An object key: borrowed from the input, or decoded by `serde_json` when it has an
/// escape. Keys are field names and variant names, not secrets.
enum ObjectKey<'de> {
    Borrowed(&'de str),
    Decoded(String),
}

impl<'de> Deserialize<'de> for ObjectKey<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectKeyVisitor;

        impl<'de> Visitor<'de> for ObjectKeyVisitor {
            type Value = ObjectKey<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object key")
            }

            fn visit_borrowed_str<E: de::Error>(self, key: &'de str) -> Result<Self::Value, E> {
                Ok(ObjectKey::Borrowed(key))
            }

            fn visit_str<E: de::Error>(self, key: &str) -> Result<Self::Value, E> {
                Ok(ObjectKey::Decoded(key.to_owned()))
            }
        }

        deserializer.deserialize_str(ObjectKeyVisitor)
    }
}

impl<'de> ObjectKey<'de> {
    fn deserialize_with<S: DeserializeSeed<'de>>(self, seed: S) -> serde_json::Result<S::Value> {
        match self {
            ObjectKey::Borrowed(key) => seed.deserialize(BorrowedStrDeserializer::new(key)),
            ObjectKey::Decoded(key) => {
                seed.deserialize(StrDeserializer::<serde_json::Error>::new(&key))
            }
        }
    }
}

/// The entries of one object, in order, their values not decoded.
struct ObjectEntries<'de>(Vec<(ObjectKey<'de>, &'de RawValue)>);

impl<'de> Deserialize<'de> for ObjectEntries<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectEntriesVisitor;

        impl<'de> Visitor<'de> for ObjectEntriesVisitor {
            type Value = ObjectEntries<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(ObjectEntries(entries))
            }
        }

        deserializer.deserialize_map(ObjectEntriesVisitor)
    }
}

struct WipedJsonObject<'de> {
    entries: std::vec::IntoIter<(ObjectKey<'de>, &'de RawValue)>,
    /// The value of the key last handed out.
    value: Option<&'de RawValue>,
}

impl<'de> de::MapAccess<'de> for WipedJsonObject<'de> {
    type Error = serde_json::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> serde_json::Result<Option<K::Value>> {
        let Some((key, value)) = self.entries.next() else { return Ok(None) };
        self.value = Some(value);
        key.deserialize_with(seed).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> serde_json::Result<V::Value> {
        let raw = self.value.take().ok_or_else(|| {
            de::Error::custom("(JSON object): expected a key before its value | received: none")
        })?;
        seed.deserialize(WipedJsonValue { raw })
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}

struct WipedJsonArray<'de> {
    elements: std::vec::IntoIter<&'de RawValue>,
}

impl<'de> de::SeqAccess<'de> for WipedJsonArray<'de> {
    type Error = serde_json::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> serde_json::Result<Option<T::Value>> {
        self.elements.next().map(|raw| seed.deserialize(WipedJsonValue { raw })).transpose()
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.elements.len())
    }
}

/// The variant of an externally tagged enum, `{"variant": content}`.
struct WipedJsonVariant<'de> {
    variant: ObjectKey<'de>,
    content: WipedJsonValue<'de>,
}

impl<'de> de::EnumAccess<'de> for WipedJsonVariant<'de> {
    type Error = serde_json::Error;
    type Variant = WipedJsonValue<'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> serde_json::Result<(V::Value, Self::Variant)> {
        Ok((self.variant.deserialize_with(seed)?, self.content))
    }
}

impl<'de> de::VariantAccess<'de> for WipedJsonValue<'de> {
    type Error = serde_json::Error;

    fn unit_variant(self) -> serde_json::Result<()> {
        Deserialize::deserialize(self)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> serde_json::Result<T::Value> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.deserialize_tuple(len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> serde_json::Result<V::Value> {
        self.deserialize_struct("", fields, visitor)
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    /// Every escape JSON has, two of them (`\/` and `\u`) ones serde_json never writes.
    const EVERY_ESCAPE: &str = r#""q\" b\\ s\/ \b\f\n\r\t \u0001 \u00e9 \ud83d\ude00 end""#;

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(tag = "kind", rename_all = "kebab-case")]
    enum InternallyTagged {
        Login { user: String, password: Option<String>, fields: Vec<Field> },
        Empty,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct Field {
        name: String,
        value: String,
        hidden: bool,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum ExternallyTagged {
        Unit,
        Newtype(String),
        Tuple(u8, String),
        Struct { text: String },
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct Everything {
        tagged: InternallyTagged,
        empty: InternallyTagged,
        external: Vec<ExternallyTagged>,
        number: i64,
        float: f64,
        flag: bool,
        nothing: Option<String>,
        tuple: (u32, String),
        character: char,
        #[serde(rename = "k\u{e9}y")]
        escaped_key: String,
    }

    #[test]
    fn every_json_escape_is_decoded_into_a_buffer_sized_up_front() {
        let decoded = decode_string(EVERY_ESCAPE).unwrap();
        assert_eq!(*decoded, serde_json::from_str::<String>(EVERY_ESCAPE).unwrap());
        assert_eq!(*decoded, "q\" b\\ s/ \u{8}\u{c}\n\r\t \u{1} é 😀 end");
        assert!(
            decoded.capacity() <= EVERY_ESCAPE.len(),
            "(decoded string): expected the buffer sized up front, at most {} bytes | \
             received: {}",
            EVERY_ESCAPE.len(),
            decoded.capacity()
        );
    }

    #[test]
    fn a_broken_escape_is_an_error() {
        for encoded in [
            r#""\udc00""#,
            r#""\ud83d""#,
            r#""\ud83dA""#,
            r#""\u12""#,
            r#""\u+123""#,
            r#""\x""#,
            r#""\""#,
            "5",
        ] {
            let error = decode_string(encoded).map(|_| ()).unwrap_err();
            assert!(
                error.starts_with("(JSON string): expected "),
                "(JSON string {encoded}): expected an error naming what was expected | \
                 received: {error}"
            );
        }
    }

    #[test]
    fn every_shape_reads_as_serde_json_reads_it() {
        let json = format!(
            r#"{{
                "tagged": {{"kind": "login", "user": "ann", "password": {EVERY_ESCAPE},
                    "fields": [{{"name": "pin", "value": {EVERY_ESCAPE}, "hidden": true}}],
                    "unknown": {{"ignored": [1, {EVERY_ESCAPE}]}}}},
                "empty": {{"kind": "empty"}},
                "external": ["unit", {{"newtype": {EVERY_ESCAPE}}}, {{"tuple": [7, "x\ty"]}},
                    {{"struct": {{"text": {EVERY_ESCAPE}}}}}],
                "number": -12, "float": 1.5, "flag": false, "nothing": null,
                "tuple": [3, "plain"], "character": "\n", "k\u00e9y": "v"
            }}"#
        );
        let read: Everything = from_slice(json.as_bytes()).unwrap();
        let expected: Everything = serde_json::from_slice(json.as_bytes()).unwrap();
        assert_eq!(read, expected);
        let InternallyTagged::Login { password, .. } = &read.tagged else {
            panic!("(tagged): expected a login | received: {:?}", read.tagged)
        };
        assert_eq!(password.as_deref(), Some(decode_string(EVERY_ESCAPE).unwrap().as_str()));
    }

    #[test]
    fn text_that_is_not_json_is_a_serde_json_error() {
        for (json, expected) in [
            ("{\"a\":", "EOF while parsing"),
            ("{\"kind\":\"login\"} trailing", "trailing characters"),
            ("{\"kind\":\"login\",\"user\":\"\\x\"}", "invalid escape"),
        ] {
            let error = from_slice::<InternallyTagged>(json.as_bytes()).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "(JSON {json}): expected an error with {expected:?} | received: {error}"
            );
        }
    }

    #[test]
    fn a_value_of_the_wrong_shape_is_an_error() {
        let wrong = [
            r#"{"kind":"login","user":"a\"b","password":null,"fields":{"name":"x"}}"#,
            r#"{"kind":"login","user":7,"password":null,"fields":[]}"#,
            r#"{"kind":"nope"}"#,
        ];
        for json in wrong {
            let error = from_slice::<InternallyTagged>(json.as_bytes()).map(|_| ());
            assert!(error.is_err(), "(JSON {json}): expected an error | received: Ok");
        }
        let two_keys = from_slice::<ExternallyTagged>(br#"{"unit":null,"tuple":[1,"a"]}"#);
        let error = two_keys.map(|_| ()).unwrap_err().to_string();
        assert!(
            error.starts_with("(JSON enum ExternallyTagged): expected an object with one key"),
            "(two-key enum): expected the one-key error | received: {error}"
        );
    }
}
