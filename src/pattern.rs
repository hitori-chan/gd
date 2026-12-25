//! `find bytes`: hex bytes with wildcards, as the bridge matches them.

use serde_json::{Value as Json, json};

use crate::error::{Code, Error};

/// Bytes that match where `byte & mask == value`.
#[derive(Debug, PartialEq, Eq)]
pub struct Pattern {
    value: Vec<u8>,
    mask: Vec<u8>,
}

impl Pattern {
    /// `value` and `mask` of one length.
    #[must_use]
    pub fn new(value: &[u8], mask: &[u8]) -> Self {
        Self {
            value: value.to_vec(),
            mask: mask.to_vec(),
        }
    }

    /// `48 8b ?? 05`, `488b??05`, `e8 ? ? ? ?`, `4? 8b`, `\x48\x8b`: `??`
    /// (alone, also `?`) is any byte, `?` in a byte any of its halves.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let bad = |what: String| {
            let tip = r#"hex bytes, ?? for any byte, ? for a half: "48 8b ?? 4?""#;
            Error::hinted(Code::BadArgs, format!("{s:?}: {what}"), [tip.to_string()])
        };
        let text = s.replace("\\x", " ");
        let (mut value, mut mask) = (Vec::new(), Vec::new());
        for word in text.split(|c: char| c.is_whitespace() || c == ',') {
            let word = word.strip_prefix("0x").unwrap_or(word);
            let halves: Vec<char> = match word {
                "?" => vec!['?', '?'],
                w => w.chars().collect(),
            };
            if !halves.len().is_multiple_of(2) {
                return Err(bad(format!("{word} is not whole bytes")));
            }
            for pair in halves.chunks(2) {
                let (mut v, mut m) = (0, 0);
                for c in pair {
                    let digit = c.to_digit(16);
                    if digit.is_none() && *c != '?' {
                        return Err(bad(format!("{c:?} is not a hex digit")));
                    }
                    v = v << 4 | digit.unwrap_or(0) as u8;
                    m = m << 4 | if digit.is_some() { 0xf } else { 0 };
                }
                value.push(v);
                mask.push(m);
            }
        }
        if mask.iter().all(|m| *m == 0) {
            return Err(bad("no byte to look for".into()));
        }
        Ok(Self { value, mask })
    }

    /// As the bridge's `find_bytes` takes it.
    #[must_use]
    pub fn to_json(&self) -> Json {
        use crate::bridge::hex_of as hex;
        json!({ "value": hex(&self.value), "mask": hex(&self.mask) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_with_wildcards() {
        let p = |s: &str| {
            let j = Pattern::parse(s).unwrap().to_json();
            format!(
                "{}/{}",
                j["value"].as_str().unwrap(),
                j["mask"].as_str().unwrap()
            )
        };
        for s in [
            "48 8b ?? 05",
            "488b??05",
            "48,8B,?,05",
            r"\x48\x8b ??\x05",
            "0x488b ?? 05",
        ] {
            assert_eq!(p(s), "488b0005/ffff00ff", "{s}");
        }
        assert_eq!(p("4? ?4 00"), "400400/f00fff");
        assert_eq!(p("e8 ? ? ? ?"), "e800000000/ff00000000");
        for (s, why) in [
            ("48 8", "8 is not whole bytes"),
            ("4g", "'g' is not a hex digit"),
            ("", "no byte to look for"),
            ("?? ??", "no byte to look for"),
        ] {
            let e = Pattern::parse(s).unwrap_err().to_string();
            assert!(e.contains(why), "{s}: {e}");
        }
    }
}
