//! Lossless dotenv parser & serializer that preserves comments, blank lines, order,
//! `export `, quotes, escaped `\n`, multiline double-quoted values, and CRLF line endings.
//!
//! Unedited entries serialize byte-identically to the source file.
//! Every type holding values implements `Debug` by hand to redact secrets as `"***"`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuoteStyle {
    None,
    Single,
    Double,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DotenvEntry {
    pub key: String,
    #[serde(with = "zeroize_serde")]
    pub value: Zeroizing<String>,
}

impl fmt::Debug for DotenvEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DotenvEntry")
            .field("key", &self.key)
            .field("value", &"***")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DotenvItem {
    /// Comment, blank line, or non-assignment line (stored verbatim with its line ending).
    Raw { text: String },
    /// Parsed assignment line(s). `raw_original` keeps exact bytes for untouched entries.
    Entry {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_original: Option<String>,
        export_prefix: String,
        eq_sep: String,
        quote: QuoteStyle,
        suffix: String,
        eol: String,
    },
}

impl fmt::Debug for DotenvItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DotenvItem::Raw { text } => f.debug_struct("Raw").field("len", &text.len()).finish(),
            DotenvItem::Entry { key, quote, .. } => f
                .debug_struct("Entry")
                .field("key", key)
                .field("quote", quote)
                .field("raw_original", &"***")
                .finish(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DotenvLayout {
    pub bom: bool,
    pub default_eol: String,
    pub items: Vec<DotenvItem>,
}

impl fmt::Debug for DotenvLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DotenvLayout")
            .field("bom", &self.bom)
            .field("default_eol", &self.default_eol)
            .field("items", &self.items.len())
            .finish()
    }
}

#[derive(Clone)]
pub struct DotenvDoc {
    pub entries: Vec<DotenvEntry>,
    pub layout: DotenvLayout,
}

impl fmt::Debug for DotenvDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DotenvDoc")
            .field("keys", &self.entries.iter().map(|e| &e.key).collect::<Vec<_>>())
            .finish()
    }
}

mod zeroize_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        let raw = String::deserialize(d)?;
        Ok(Zeroizing::new(raw))
    }
}

impl DotenvDoc {
    /// Parse a dotenv string (preserving UTF-8 BOM, CRLF/LF, comments, multiline quotes, etc.).
    pub fn parse(input: &str) -> Self {
        let (bom, s) = match input.strip_prefix('\u{FEFF}') {
            Some(rest) => (true, rest),
            None => (false, input),
        };
        let default_eol = if s.contains("\r\n") { "\r\n".to_string() } else { "\n".to_string() };

        let mut items: Vec<DotenvItem> = Vec::new();
        let mut entries_map: HashMap<String, usize> = HashMap::new();
        let mut entries: Vec<DotenvEntry> = Vec::new();

        let bytes = s.as_bytes();
        let len = bytes.len();
        let mut pos = 0usize;

        while pos < len {
            let line_start = pos;
            let (line_end, eol) = find_eol(s, pos);
            let line = &s[line_start..line_end];
            let trimmed = line.trim();

            if trimmed.is_empty() || trimmed.starts_with('#') {
                let raw_end = line_end + eol.len();
                items.push(DotenvItem::Raw {
                    text: s[line_start..raw_end].to_string(),
                });
                pos = raw_end;
                continue;
            }

            if let Some(parsed) = try_parse_assignment_header(line) {
                let val_start_in_s = line_start + parsed.val_offset;
                let (val, next_pos, end_eol, suffix, quote) = match parsed.first_char {
                    Some('"') => parse_quoted(s, val_start_in_s, '"', true),
                    Some('\'') => parse_quoted(s, val_start_in_s, '\'', false),
                    _ => {
                        let (v, suf) = parse_unquoted(parsed.val_slice);
                        (v, line_end + eol.len(), eol.to_string(), suf, QuoteStyle::None)
                    }
                };

                let raw_original = s[line_start..next_pos].to_string();
                let key = parsed.key.to_string();
                if let Some(&idx) = entries_map.get(&key) {
                    entries[idx].value = Zeroizing::new(val);
                } else {
                    entries_map.insert(key.clone(), entries.len());
                    entries.push(DotenvEntry {
                        key: key.clone(),
                        value: Zeroizing::new(val),
                    });
                }
                items.push(DotenvItem::Entry {
                    key,
                    raw_original: Some(raw_original),
                    export_prefix: parsed.export_prefix.to_string(),
                    eq_sep: parsed.eq_sep.to_string(),
                    quote,
                    suffix,
                    eol: end_eol,
                });
                pos = next_pos;
            } else {
                let raw_end = line_end + eol.len();
                items.push(DotenvItem::Raw {
                    text: s[line_start..raw_end].to_string(),
                });
                pos = raw_end;
            }
        }

        Self {
            entries,
            layout: DotenvLayout {
                bom,
                default_eol,
                items,
            },
        }
    }

    pub fn from_parts(entries: Vec<DotenvEntry>, layout: DotenvLayout) -> Self {
        Self { entries, layout }
    }

    /// Serialize back to string (wrapped in `Zeroizing<String>`).
    pub fn serialize(&self) -> Zeroizing<String> {
        let map: HashMap<&str, &str> = self
            .entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.as_str()))
            .collect();

        let mut out = String::new();
        if self.layout.bom {
            out.push('\u{FEFF}');
        }
        for item in &self.layout.items {
            match item {
                DotenvItem::Raw { text } => out.push_str(text),
                DotenvItem::Entry {
                    key,
                    raw_original,
                    export_prefix,
                    eq_sep,
                    quote,
                    suffix,
                    eol,
                } => {
                    let Some(&val) = map.get(key.as_str()) else {
                        continue;
                    };
                    if let Some(raw) = raw_original {
                        out.push_str(raw);
                    } else {
                        out.push_str(export_prefix);
                        out.push_str(key);
                        out.push_str(eq_sep);
                        out.push_str(&format_value(val, *quote));
                        out.push_str(suffix);
                        out.push_str(eol);
                    }
                }
            }
        }
        Zeroizing::new(out)
    }

    /// Set or add a key. Keeps existing layout/comments and invalidates only that key's `raw_original`.
    pub fn set(&mut self, key: &str, value: String) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.key == key) {
            e.value = Zeroizing::new(value);
            for item in &mut self.layout.items {
                if let DotenvItem::Entry {
                    key: ik,
                    raw_original,
                    ..
                } = item
                {
                    if ik == key {
                        *raw_original = None;
                    }
                }
            }
            return;
        }

        // Ensure previous last item terminates with an EOL before appending.
        let default_eol = self.layout.default_eol.clone();
        if let Some(last) = self.layout.items.last_mut() {
            match last {
                DotenvItem::Raw { text } => {
                    if !text.ends_with('\n') && !text.ends_with('\r') {
                        text.push_str(&default_eol);
                    }
                }
                DotenvItem::Entry {
                    raw_original, eol, ..
                } => {
                    if eol.is_empty() {
                        *eol = default_eol.clone();
                        if let Some(raw) = raw_original {
                            raw.push_str(&default_eol);
                        }
                    }
                }
            }
        }

        self.entries.push(DotenvEntry {
            key: key.to_string(),
            value: Zeroizing::new(value),
        });
        self.layout.items.push(DotenvItem::Entry {
            key: key.to_string(),
            raw_original: None,
            export_prefix: String::new(),
            eq_sep: "=".into(),
            quote: QuoteStyle::None,
            suffix: String::new(),
            eol: default_eol,
        });
    }

    pub fn delete(&mut self, key: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.key != key);
        self.layout.items.retain(|item| match item {
            DotenvItem::Entry { key: ik, .. } => ik != key,
            DotenvItem::Raw { .. } => true,
        });
        self.entries.len() != before
    }
}

fn find_eol(s: &str, from: usize) -> (usize, &'static str) {
    let bytes = s.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                return (i, "\r\n");
            }
            return (i, "\r");
        }
        if bytes[i] == b'\n' {
            return (i, "\n");
        }
        i += 1;
    }
    (bytes.len(), "")
}

struct ParsedHeader<'a> {
    export_prefix: &'a str,
    key: &'a str,
    eq_sep: &'a str,
    val_offset: usize,
    val_slice: &'a str,
    first_char: Option<char>,
}

fn try_parse_assignment_header(line: &str) -> Option<ParsedHeader<'_>> {
    let trimmed_start_len = line.len() - line.trim_start().len();
    let leading = &line[..trimmed_start_len];
    let rest = &line[trimmed_start_len..];

    let (export_prefix, after_export) = if let Some(r) = rest.strip_prefix("export") {
        let ws_len = r.len() - r.trim_start_matches([' ', '\t']).len();
        if ws_len > 0 {
            (&line[..trimmed_start_len + 6 + ws_len], &r[ws_len..])
        } else {
            (leading, rest)
        }
    } else {
        (leading, rest)
    };

    let eq_idx = after_export.find('=')?;
    let key_raw = &after_export[..eq_idx];
    let key = key_raw.trim_end();
    if key.is_empty()
        || !key
            .chars()
            .enumerate()
            .all(|(i, c)| (i == 0 && (c.is_ascii_alphabetic() || c == '_')) || (i > 0 && (c.is_ascii_alphanumeric() || c == '_')))
    {
        return None;
    }

    let eq_start_in_line = export_prefix.len() + eq_idx;
    let after_eq = &line[eq_start_in_line + 1..];
    let ws_after_eq = after_eq.len() - after_eq.trim_start_matches([' ', '\t']).len();
    let eq_sep = &line[export_prefix.len() + key.len()..eq_start_in_line + 1 + ws_after_eq];
    let val_offset = eq_start_in_line + 1 + ws_after_eq;
    let val_slice = &line[val_offset..];

    Some(ParsedHeader {
        export_prefix,
        key,
        eq_sep,
        val_offset,
        val_slice,
        first_char: val_slice.chars().next(),
    })
}

fn parse_quoted(s: &str, start: usize, quote: char, allow_escapes: bool) -> (String, usize, String, String, QuoteStyle) {
    let mut val = String::new();
    let mut i = start + quote.len_utf8();
    let bytes = s.as_bytes();
    let mut closed = false;

    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if allow_escapes && ch == '\\' {
            let next_i = i + 1;
            if next_i < bytes.len() {
                let esc = s[next_i..].chars().next().unwrap();
                match esc {
                    'n' => val.push('\n'),
                    'r' => val.push('\r'),
                    't' => val.push('\t'),
                    '\\' => val.push('\\'),
                    '"' => val.push('"'),
                    '\'' => val.push('\''),
                    other => {
                        val.push('\\');
                        val.push(other);
                    }
                }
                i = next_i + esc.len_utf8();
                continue;
            }
        }
        if ch == quote {
            i += ch.len_utf8();
            closed = true;
            break;
        }
        val.push(ch);
        i += ch.len_utf8();
    }

    let style = if quote == '"' { QuoteStyle::Double } else { QuoteStyle::Single };
    if !closed {
        return (val, s.len(), String::new(), String::new(), style);
    }

    let (line_end, eol) = find_eol(s, i);
    let suffix = s[i..line_end].to_string();
    (val, line_end + eol.len(), eol.to_string(), suffix, style)
}

fn parse_unquoted(slice: &str) -> (String, String) {
    let bytes = slice.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            let raw_val = &slice[..i];
            let trimmed = raw_val.trim_end();
            let ws_before = &raw_val[trimmed.len()..];
            return (trimmed.to_string(), format!("{ws_before}{}", &slice[i..]));
        }
    }
    let trimmed = slice.trim_end();
    let suf = slice[trimmed.len()..].to_string();
    (trimmed.to_string(), suf)
}

fn format_value(val: &str, preferred: QuoteStyle) -> String {
    let needs_double = val.contains('\n')
        || val.contains('\r')
        || val.contains('#')
        || val.starts_with([' ', '\t'])
        || val.ends_with([' ', '\t'])
        || val.contains('\'');

    let style = match preferred {
        QuoteStyle::Double => QuoteStyle::Double,
        QuoteStyle::Single if !val.contains('\'') && !val.contains('\n') && !val.contains('\r') => QuoteStyle::Single,
        _ if needs_double || val.contains('"') => QuoteStyle::Double,
        _ => QuoteStyle::None,
    };

    match style {
        QuoteStyle::None => val.to_string(),
        QuoteStyle::Single => format!("'{val}'"),
        QuoteStyle::Double => {
            let mut out = String::with_capacity(val.len() + 2);
            out.push('"');
            for ch in val.chars() {
                match ch {
                    '\\' => out.push_str(r"\\"),
                    '"' => out.push_str(r#"\""#),
                    '\n' => out.push_str(r"\n"),
                    '\r' => out.push_str(r"\r"),
                    '\t' => out.push_str(r"\t"),
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossless_round_trip_preserves_bytes_exactly() {
        let sample = concat!(
            "# Header comment\r\n",
            "\r\n",
            "PLAIN=hello_world # inline comment\r\n",
            "export EXPORTED='single quoted \\n literal'\r\n",
            "ESCAPED=\"line1\\nline2\"\r\n",
            "MULTILINE=\"first line\r\n",
            "second line\"\r\n",
            "NO_TRAILING=final_value"
        );
        let doc = DotenvDoc::parse(sample);
        let map: HashMap<&str, &str> = doc
            .entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(map["PLAIN"], "hello_world");
        assert_eq!(map["EXPORTED"], r"single quoted \n literal");
        assert_eq!(map["ESCAPED"], "line1\nline2");
        assert_eq!(map["MULTILINE"], "first line\r\nsecond line");
        assert_eq!(map["NO_TRAILING"], "final_value");

        let out = doc.serialize();
        assert_eq!(out.as_str(), sample, "unmodified round-trip must be byte-identical");
    }

    #[test]
    fn set_and_delete_preserve_other_lines() {
        let sample = "# keep me\nA=1\nexport B=\"two\"\n";
        let mut doc = DotenvDoc::parse(sample);
        doc.set("B", "updated\nline".into());
        doc.set("C", "three".into());
        doc.delete("A");
        let out = doc.serialize();
        assert_eq!(out.as_str(), "# keep me\nexport B=\"updated\\nline\"\nC=three\n");
    }

    #[test]
    fn debug_redacts_values() {
        let doc = DotenvDoc::parse("MY_SECRET=super_secret_12345\n");
        let dbg = format!("{doc:?}");
        assert!(!dbg.contains("super_secret_12345"));
    }
}
