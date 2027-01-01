//! Stateful chunk-boundary secret scrubber and control-sequence sanitizer (`ADR-0014` §6.1).
//!
//! Ensures secrets split across chunk boundaries (`Bearer <token>`, PEM private key blocks,
//! known provider prefixes, and dynamic `profile.env` / tracker / OTLP header secrets) are
//! never flushed partially and never leak secret-derived lengths in `byte_offset`/`byte_length`.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::harness::is_sensitive_env_key;

/// Known secret token prefixes scrubbed across all observability surfaces.
pub const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sdt_",
    "sbt_",
    "spt_",
    "sk-ant-",
    "sk-",
    "github_pat_",
    "ghp_",
    "ghs_",
    "gho_",
    "ghu_",
    "glpat-",
    "gloas-",
    "gldt-",
];

const PRIVATE_KEY_BEGIN_PREFIX: &str = "-----BEGIN ";
const PRIVATE_KEY_END_PREFIX: &str = "-----END ";
const PRIVATE_KEY_END_SUFFIX: &str = "PRIVATE KEY-----";
const BEARER_PREFIX: &str = "Bearer ";
const MAX_PRIVATE_KEY_BUFFER: usize = 64 * 1024;
const MAX_TOKEN_BUFFER: usize = 8 * 1024;
const REDACTED_MARKER: &str = "[REDACTED]";
const REDACTED_BEARER_MARKER: &str = "Bearer [REDACTED]";
const REDACTED_PRIVATE_KEY_MARKER: &str = "[REDACTED_PRIVATE_KEY]";

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScrubberState {
    Normal,
    InToken { marker: &'static str, len: usize },
    InPrivateKey { buf: String },
}

/// Stateful per-`(step_id, field)` streaming scrubber.
#[derive(Debug, Clone)]
pub struct StreamingScrubber {
    state: ScrubberState,
    pending_utf8: Vec<u8>,
    pending_text: String,
    dynamic_secrets: Vec<String>,
    max_dynamic_len: usize,
}

impl StreamingScrubber {
    /// Creates a new scrubber configured with dynamic secret values (`len >= 4`).
    pub fn new(mut dynamic_secrets: Vec<String>) -> Self {
        dynamic_secrets.retain(|s| s.len() >= 4);
        dynamic_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        dynamic_secrets.dedup();
        let max_dynamic_len = dynamic_secrets.iter().map(String::len).max().unwrap_or(0);
        Self {
            state: ScrubberState::Normal,
            pending_utf8: Vec::new(),
            pending_text: String::new(),
            dynamic_secrets,
            max_dynamic_len,
        }
    }

    /// Creates a scrubber seeded with sensitive values from an environment map.
    pub fn from_env(env: &BTreeMap<String, String>) -> Self {
        let secrets = env
            .iter()
            .filter(|(k, v)| is_sensitive_env_key(k) && v.len() >= 4)
            .map(|(_, v)| v.clone())
            .collect();
        Self::new(secrets)
    }

    /// Registers an additional dynamic secret value at runtime (e.g. resolved OTLP header).
    pub fn add_secret(&mut self, secret: impl Into<String>) {
        let s = secret.into();
        if s.len() < 4 || self.dynamic_secrets.iter().any(|existing| existing == &s) {
            return;
        }
        self.max_dynamic_len = self.max_dynamic_len.max(s.len());
        self.dynamic_secrets.push(s);
        self.dynamic_secrets
            .sort_by_key(|item| std::cmp::Reverse(item.len()));
    }

    /// Feeds raw bytes into the scrubber and returns newly committed sanitized UTF-8 text.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> String {
        self.pending_utf8.extend_from_slice(bytes);
        let valid = match std::str::from_utf8(&self.pending_utf8) {
            Ok(s) => {
                let owned = s.to_owned();
                self.pending_utf8.clear();
                owned
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                let prefix = String::from_utf8_lossy(&self.pending_utf8[..valid_up_to]).into_owned();
                match err.error_len() {
                    None => {
                        // Incomplete trailing UTF-8 codepoint: buffer until next chunk or finish.
                        let tail = self.pending_utf8[valid_up_to..].to_vec();
                        self.pending_utf8 = tail;
                        prefix
                    }
                    Some(invalid_len) => {
                        // Replace invalid byte sequence and continue decoding remainder.
                        let mut out = prefix;
                        out.push('\u{FFFD}');
                        let rest = self.pending_utf8[valid_up_to + invalid_len..].to_vec();
                        self.pending_utf8 = rest;
                        let tail_out = self.push_bytes(&[]);
                        if !tail_out.is_empty() {
                            return format!("{}{}", self.push_str(&out), tail_out);
                        }
                        out
                    }
                }
            }
        };
        if valid.is_empty() {
            String::new()
        } else {
            self.push_str(&valid)
        }
    }

    /// Feeds UTF-8 text into the scrubber and returns newly committed sanitized UTF-8 text.
    pub fn push_str(&mut self, input: &str) -> String {
        self.pending_text.push_str(input);
        self.drain(false)
    }

    /// Flushes all buffered prefixes/tokens/incomplete UTF-8 sequences at step completion.
    pub fn finish(&mut self) -> String {
        let mut out = String::new();
        if !self.pending_utf8.is_empty() {
            let lossy = String::from_utf8_lossy(&self.pending_utf8).into_owned();
            self.pending_utf8.clear();
            self.pending_text.push_str(&lossy);
        }
        out.push_str(&self.drain(true));
        out
    }

    fn drain(&mut self, eof: bool) -> String {
        let mut out = String::new();
        let mut input = std::mem::take(&mut self.pending_text);
        let mut cursor = 0usize;

        while cursor < input.len() {
            match &mut self.state {
                ScrubberState::InToken { marker, len } => {
                    let rest = &input[cursor..];
                    let end_rel = rest.find(|c: char| !is_token_char(c));
                    if let Some(rel) = end_rel {
                        out.push_str(marker);
                        cursor += rel;
                        self.state = ScrubberState::Normal;
                    } else if *len + rest.len() >= MAX_TOKEN_BUFFER || eof {
                        out.push_str(marker);
                        cursor = input.len();
                        self.state = ScrubberState::Normal;
                    } else {
                        *len += rest.len();
                        cursor = input.len();
                    }
                }
                ScrubberState::InPrivateKey { buf } => {
                    let rest = &input[cursor..];
                    buf.push_str(rest);
                    cursor = input.len();
                    if let Some(end_start) = buf.find(PRIVATE_KEY_END_PREFIX)
                        && let Some(end_rel) = buf[end_start..].find(PRIVATE_KEY_END_SUFFIX)
                    {
                        let after = end_start + end_rel + PRIVATE_KEY_END_SUFFIX.len();
                        let leftover = buf[after..].to_owned();
                        out.push_str(REDACTED_PRIVATE_KEY_MARKER);
                        self.state = ScrubberState::Normal;
                        input = leftover;
                        cursor = 0;
                    } else if buf.len() >= MAX_PRIVATE_KEY_BUFFER || eof {
                        out.push_str(REDACTED_PRIVATE_KEY_MARKER);
                        self.state = ScrubberState::Normal;
                    }
                }
                ScrubberState::Normal => {
                    let rest = &input[cursor..];
                    if let Some((offset, kind)) = find_next_match(rest, &self.dynamic_secrets) {
                        let prefix_slice = &rest[..offset];
                        out.push_str(&sanitize_controls(prefix_slice));
                        cursor += offset;
                        match kind {
                            MatchKind::PrivateKeyBegin => {
                                self.state = ScrubberState::InPrivateKey {
                                    buf: PRIVATE_KEY_BEGIN_PREFIX.to_owned(),
                                };
                                cursor += PRIVATE_KEY_BEGIN_PREFIX.len();
                            }
                            MatchKind::Bearer => {
                                cursor += BEARER_PREFIX.len();
                                // Skip whitespace between Bearer and token.
                                let after_ws = input[cursor..]
                                    .find(|c: char| c != ' ' && c != '\t')
                                    .unwrap_or(input[cursor..].len());
                                cursor += after_ws;
                                if cursor == input.len() && !eof {
                                    self.state = ScrubberState::InToken {
                                        marker: REDACTED_BEARER_MARKER,
                                        len: 0,
                                    };
                                } else {
                                    let tok_end = input[cursor..]
                                        .find(|c: char| !is_token_char(c))
                                        .unwrap_or(input[cursor..].len());
                                    if tok_end == 0 {
                                        out.push_str(BEARER_PREFIX);
                                    } else if cursor + tok_end == input.len() && !eof {
                                        self.state = ScrubberState::InToken {
                                            marker: REDACTED_BEARER_MARKER,
                                            len: tok_end,
                                        };
                                        cursor = input.len();
                                    } else {
                                        out.push_str(REDACTED_BEARER_MARKER);
                                        cursor += tok_end;
                                    }
                                }
                            }
                            MatchKind::Prefix(prefix) => {
                                cursor += prefix.len();
                                let tok_end = input[cursor..]
                                    .find(|c: char| !is_token_char(c))
                                    .unwrap_or(input[cursor..].len());
                                if tok_end == 0 {
                                    if cursor == input.len() && !eof {
                                        self.state = ScrubberState::InToken {
                                            marker: REDACTED_MARKER,
                                            len: 0,
                                        };
                                    } else {
                                        out.push_str(prefix);
                                    }
                                } else if cursor + tok_end == input.len() && !eof {
                                    self.state = ScrubberState::InToken {
                                        marker: REDACTED_MARKER,
                                        len: tok_end,
                                    };
                                    cursor = input.len();
                                } else {
                                    out.push_str(REDACTED_MARKER);
                                    cursor += tok_end;
                                }
                            }
                            MatchKind::Dynamic(secret_len) => {
                                out.push_str(REDACTED_MARKER);
                                cursor += secret_len;
                            }
                        }
                    } else if !eof {
                        // Hold back any ambiguous suffix that could start a secret pattern or ANSI escape.
                        let hold =
                            suffix_holdback_len(rest, &self.dynamic_secrets, self.max_dynamic_len);
                        let safe_len = rest.len().saturating_sub(hold);
                        let safe_slice = &rest[..safe_len];
                        out.push_str(&sanitize_controls(safe_slice));
                        self.pending_text = rest[safe_len..].to_owned();
                        return out;
                    } else {
                        out.push_str(&sanitize_controls(rest));
                        cursor = input.len();
                    }
                }
            }
        }

        if eof {
            match std::mem::replace(&mut self.state, ScrubberState::Normal) {
                ScrubberState::Normal => {}
                ScrubberState::InToken { marker, .. } => {
                    out.push_str(marker);
                }
                ScrubberState::InPrivateKey { .. } => {
                    out.push_str(REDACTED_PRIVATE_KEY_MARKER);
                }
            }
        }

        out
    }
}

/// One-shot sanitization helper for complete strings (names, errors, summaries, console lines).
pub fn scrub_text(input: &str, dynamic_secrets: &[String]) -> String {
    let mut scrubber = StreamingScrubber::new(dynamic_secrets.to_vec());
    let mut out = scrubber.push_str(input);
    out.push_str(&scrubber.finish());
    out
}

/// Recursively scrubs a JSON value while preserving valid JSON structure.
///
/// Sensitive object keys have their values replaced with `"[REDACTED]"` (keeping key names intact).
/// All string leaves pass through [`scrub_text`].
pub fn scrub_json_value(value: &Value, dynamic_secrets: &[String]) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_text(s, dynamic_secrets)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| scrub_json_value(v, dynamic_secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_key = scrub_text(k, dynamic_secrets);
                if is_sensitive_env_key(k) {
                    out.insert(clean_key, Value::String(REDACTED_MARKER.to_owned()));
                } else {
                    out.insert(clean_key, scrub_json_value(v, dynamic_secrets));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Returns `true` if `c` can continue a secret token or JWT/API credential.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '=' | '/' | '+')
}

#[derive(Debug, Clone, Copy)]
enum MatchKind {
    PrivateKeyBegin,
    Bearer,
    Prefix(&'static str),
    Dynamic(usize),
}

fn find_next_match(text: &str, dynamic_secrets: &[String]) -> Option<(usize, MatchKind)> {
    let mut best: Option<(usize, MatchKind)> = None;
    let consider = |best: &mut Option<(usize, MatchKind)>, pos: usize, kind: MatchKind| {
        match best {
            None => *best = Some((pos, kind)),
            Some((best_pos, _)) if pos < *best_pos => *best = Some((pos, kind)),
            _ => {}
        }
    };

    if let Some(pos) = text.find(PRIVATE_KEY_BEGIN_PREFIX) {
        consider(&mut best, pos, MatchKind::PrivateKeyBegin);
    }
    if let Some(pos) = text.find(BEARER_PREFIX) {
        consider(&mut best, pos, MatchKind::Bearer);
    }
    for prefix in KNOWN_SECRET_PREFIXES {
        if let Some(pos) = text.find(prefix) {
            consider(&mut best, pos, MatchKind::Prefix(prefix));
        }
    }
    for secret in dynamic_secrets {
        if let Some(pos) = text.find(secret.as_str()) {
            consider(&mut best, pos, MatchKind::Dynamic(secret.len()));
        }
    }
    best
}

fn suffix_holdback_len(text: &str, dynamic_secrets: &[String], max_dynamic_len: usize) -> usize {
    let mut max_pattern = PRIVATE_KEY_BEGIN_PREFIX
        .len()
        .max(BEARER_PREFIX.len())
        .max(max_dynamic_len);
    for p in KNOWN_SECRET_PREFIXES {
        max_pattern = max_pattern.max(p.len());
    }
    let window_start = {
        let raw = text.len().saturating_sub(max_pattern);
        floor_char_boundary(text, raw)
    };
    let tail = &text[window_start..];
    for (rel_idx, _) in tail.char_indices() {
        let suffix = &tail[rel_idx..];
        if suffix.is_empty() {
            continue;
        }
        // Hold back incomplete ANSI escape sequences at chunk end.
        if suffix.starts_with('\x1b') {
            return suffix.len();
        }
        if PRIVATE_KEY_BEGIN_PREFIX.starts_with(suffix)
            || BEARER_PREFIX.starts_with(suffix)
            || KNOWN_SECRET_PREFIXES.iter().any(|p| p.starts_with(suffix))
            || dynamic_secrets.iter().any(|s| s.starts_with(suffix))
        {
            return suffix.len();
        }
    }
    0
}

/// Floors a byte index to the nearest valid UTF-8 scalar boundary `<= idx`.
pub fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Strips ANSI CSI/OSC escape sequences and neutralizes C0/C1 control characters
/// while preserving `\n` and `\t`.
pub fn sanitize_controls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c == '\n' || c == '\t' {
            out.push(c);
        } else if c.is_control() {
            // Drop C0/C1 controls so terminal/UI rendering stays inert.
            continue;
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_chunk_bearer_prefix_and_private_key_are_redacted_without_length_leak() {
        let mut s = StreamingScrubber::new(vec!["super_secret_env_val".to_owned()]);
        let mut out = String::new();
        out.push_str(&s.push_str("auth: Bea"));
        out.push_str(&s.push_str("rer eyJhbGciOiJIUzI1NiJ9."));
        out.push_str(&s.push_str("payload.sig next gh"));
        out.push_str(&s.push_str("p_FIRSTHALFSECONDHALF done "));
        out.push_str(&s.push_str("super_sec"));
        out.push_str(&s.push_str("ret_env_val "));
        out.push_str(&s.push_str("-----BEGIN OPEN"));
        out.push_str(&s.push_str("SSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n"));
        out.push_str(&s.push_str("-----END OPENSSH PRIVATE KEY----- end"));
        out.push_str(&s.finish());

        assert!(!out.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!out.contains("FIRSTHALF"));
        assert!(!out.contains("SECONDHALF"));
        assert!(!out.contains("super_secret_env_val"));
        assert!(!out.contains("b3BlbnNzaC1rZXk="));
        assert!(out.contains("Bearer [REDACTED]"));
        assert!(out.contains("[REDACTED]"));
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(out.ends_with(" end"));
    }

    #[test]
    fn json_scrub_preserves_structure_and_redacts_sensitive_keys() {
        let val = serde_json::json!({
            "command": "echo sk-ant-secret12345",
            "api_key": "totally-hidden",
            "nested": { "auth": "Bearer abc.def.ghi" }
        });
        let clean = scrub_json_value(&val, &[]);
        assert_eq!(clean["command"], "echo [REDACTED]");
        assert_eq!(clean["api_key"], "[REDACTED]");
        assert_eq!(clean["nested"]["auth"], "[REDACTED]");
    }

    #[test]
    fn sanitize_controls_strips_ansi_and_preserves_newlines_and_tabs() {
        let raw = "hello\t\x1b[31mred\x1b[0m\nworld\x07";
        assert_eq!(sanitize_controls(raw), "hello\tred\nworld");
    }
}
