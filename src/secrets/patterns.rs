//! Secret pattern matching, entropy checks, placeholder filtering and masking.
//!
//! No real-looking tokens appear as literals in this file: test fixtures build
//! synthetic tokens at runtime or use AWS's documented example key ID.

use base64::Engine as _;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::LazyLock;
use zeroize::Zeroizing;

use crate::rules::Severity;

/// Wrapper for sensitive text in memory. Backed by `Zeroizing<String>` and prints `"***"` in `Debug`.
pub struct SensitiveText(Zeroizing<String>);

impl SensitiveText {
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SensitiveText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"***\"")
    }
}

pub struct PatternSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub regex: Regex,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretHit {
    pub key_name: String,
    pub pattern_id: String,
    pub pattern_name: String,
    pub severity: Severity,
    pub masked: String,
}

static PATTERNS: LazyLock<Vec<PatternSpec>> = LazyLock::new(|| {
    let p = |id, name, severity, pat| PatternSpec {
        id,
        name,
        severity,
        regex: Regex::new(pat).expect("invalid secret pattern regex"),
    };
    vec![
        p("github-token", "GitHub token", Severity::High, r"\b(ghp_[A-Za-z0-9]{36,}|gho_[A-Za-z0-9]{36,}|ghs_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        p("gitlab-token", "GitLab token", Severity::High, r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
        p("slack-token", "Slack token", Severity::High, r"\bxox[abpr]-[A-Za-z0-9\-]{10,}\b"),
        p("stripe-live-key", "Stripe live key", Severity::High, r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        p("stripe-test-key", "Stripe test key", Severity::Low, r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b"),
        p("anthropic-key", "Anthropic API key", Severity::High, r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
        p("openai-key", "OpenAI API key", Severity::High, r"\b(?:sk-proj-[A-Za-z0-9\-_]{20,}|sk-[A-Za-z0-9]{20,})\b"),
        p("google-api-key", "Google API key", Severity::High, r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        p("twilio-key", "Twilio API key", Severity::High, r"\bSK[0-9a-fA-F]{32}\b"),
        p("sendgrid-key", "SendGrid API key", Severity::High, r"\bSG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}\b"),
        p("npm-token", "npm access token", Severity::High, r"\bnpm_[A-Za-z0-9]{30,}\b"),
        p("jwt", "JSON Web Token", Severity::Medium, r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
    ]
});

static AWS_KEY_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap());
static AWS_SECRET_CANDIDATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|[=:\s"'])([A-Za-z0-9/+=]{40})(?:$|[;\s"'])"#).unwrap());
static DB_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(postgres(?:ql)?|mongodb(?:\+srv)?|mysql|mariadb|redis|rediss|amqp|amqps)://[^:\s/@"']+:([^@\s"']+)@[^\s"']+"#).unwrap()
});
static BEGIN_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----").unwrap());
static ENV_ASSIGN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[:=]\s*(.+?)\s*$"#).unwrap());
static JSON_KV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*"([^"]+)"\s*:\s*"([^"]*)"\s*,?\s*$"#).unwrap());
static SECRET_KEY_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_|-)(SECRET|TOKEN|KEY|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL|CREDENTIALS|APIKEY|SIGNING|PRIVATE)$|(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|AUTH_KEY|ACCESS_KEY|PRIVATE_KEY|CLIENT_SECRET)").unwrap()
});
static NON_SECRET_KEY_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(PUBLIC_KEY|PUBLISHABLE_KEY|KEY_ID|TOKEN_TYPE|TOKEN_EXP|TOKEN_TTL|CACHE_KEY|PRIMARY_KEY|FOREIGN_KEY|SORT_KEY|PARTITION_KEY|LOCALE_KEY|I18N_KEY|KEYBOARD|HOTKEY)").unwrap()
});

pub fn patterns() -> &'static [PatternSpec] {
    &PATTERNS
}

/// Mask a secret value: never reveal more than first 4 and last 4 chars, and never > 25% of length.
pub fn mask_value(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    let len = chars.len();
    let max_show = (len / 4).min(8);
    if len < 8 || max_show < 2 {
        return "••••••••".to_string();
    }
    let prefix = (max_show / 2).min(4);
    let suffix = (max_show - prefix).min(4);
    let pre: String = chars[..prefix].iter().collect();
    let suf: String = chars[len - suffix..].iter().collect();
    format!("{pre}••••••••{suf}")
}

/// Shannon entropy in bits per byte.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let bytes = s.as_bytes();
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .fold(0.0, |acc, &c| {
            let p = c as f64 / len;
            acc - p * p.log2()
        })
}

/// Strip matching quotes and optional inline `# comment` for unquoted env values.
pub fn clean_value(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        return t[1..t.len() - 1].trim().to_string();
    }
    // Strip trailing inline comment for unquoted values.
    if let Some((before, _)) = t.split_once(" #") {
        return before.trim().to_string();
    }
    t.to_string()
}

/// True when `val` looks like an empty value, template reference, or placeholder.
pub fn is_placeholder(val: &str) -> bool {
    let v = clean_value(val);
    if v.is_empty() {
        return true;
    }
    if (v.starts_with('<') && v.ends_with('>')) || v.contains("${") || v.contains("{{") {
        return true;
    }
    if v.starts_with('$')
        && v.len() > 1
        && v[1..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return true;
    }
    let lower = v.to_lowercase();
    const SUBSTRINGS: &[&str] = &[
        "changeme",
        "change_me",
        "change-me",
        "your-key-here",
        "your_key_here",
        "your-token-here",
        "your_token_here",
        "your-secret-here",
        "your_secret_here",
        "your-api-key",
        "your_api_key",
        "replace-me",
        "replace_me",
        "insert-here",
        "insert_here",
        "placeholder",
        "redacted",
        "***",
        "•••",
        "xxx",
    ];
    if SUBSTRINGS.iter().any(|s| lower.contains(s)) {
        return true;
    }
    if matches!(
        lower.as_str(),
        "none" | "null" | "undefined" | "true" | "false" | "empty" | "todo" | "pass" | "password" | "secret"
    ) {
        return true;
    }
    false
}

/// True when a key name suggests it holds a secret/token/password.
pub fn is_secret_key_name(key: &str) -> bool {
    let k = key.trim();
    !k.is_empty() && SECRET_KEY_NAME_RE.is_match(k) && !NON_SECRET_KEY_NAME_RE.is_match(k)
}

/// Extract `(key_name, value)` from a `.env`, `.ini`, `.yml`, `.tfvars`, or single-line JSON entry.
pub fn parse_kv_line(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with("//") || t.starts_with(';') {
        return None;
    }
    if let Some(c) = JSON_KV_RE.captures(t) {
        return Some((c[1].trim().to_string(), c[2].trim().to_string()));
    }
    if let Some(c) = ENV_ASSIGN_RE.captures(t) {
        let k = c[1].trim().to_string();
        let v = clean_value(&c[2]);
        return Some((k, v));
    }
    None
}

/// Check whether a PEM / OpenSSH private key block starting at `slice` is passphrase-protected.
pub fn is_private_key_encrypted(slice: &str) -> bool {
    if slice.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return true;
    }
    let window: String = slice.lines().take(40).collect::<Vec<_>>().join("\n");
    if window.contains("Proc-Type: 4,ENCRYPTED") || window.contains("DEK-Info:") {
        return true;
    }
    if let Some(start) = slice.find("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let rest = &slice[start + "-----BEGIN OPENSSH PRIVATE KEY-----".len()..];
        let body: String = rest
            .lines()
            .take_while(|l| !l.contains("-----END"))
            .map(str::trim)
            .collect();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&body) {
            const MAGIC: &[u8] = b"openssh-key-v1\0";
            if bytes.starts_with(MAGIC) && bytes.len() >= MAGIC.len() + 4 {
                let off = MAGIC.len();
                let len = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
                if bytes.len() >= off + 4 + len {
                    let cipher = &bytes[off + 4..off + 4 + len];
                    return cipher != b"none";
                }
            }
        }
    }
    false
}

/// Scan text content for secret patterns. Never returns raw secret values.
pub fn scan_text(text: &str) -> Vec<SecretHit> {
    let mut hits: Vec<SecretHit> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let lines: Vec<&str> = text.lines().collect();

    let mut push = |key_name: String, pattern_id: &str, pattern_name: &str, severity: Severity, raw: &str| {
        let masked = mask_value(raw);
        let dedup = (key_name.clone(), pattern_id.to_string(), masked.clone());
        if seen.insert(dedup) {
            hits.push(SecretHit {
                key_name,
                pattern_id: pattern_id.to_string(),
                pattern_name: pattern_name.to_string(),
                severity,
                masked,
            });
        }
    };

    // 1. Private key blocks (multiline).
    for m in BEGIN_KEY_RE.find_iter(text) {
        let slice = &text[m.start()..text.len().min(m.start() + 4096)];
        if !is_private_key_encrypted(slice) {
            push(
                "PRIVATE_KEY".into(),
                "private-key",
                "Unprotected private key",
                Severity::High,
                m.as_str(),
            );
        }
    }

    // 2. Line-by-line scan (skips comments).
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with(';') {
            continue;
        }
        let kv = parse_kv_line(line);
        let key_name = kv.as_ref().map(|(k, _)| k.clone()).unwrap_or_else(|| format!("line:{}", idx + 1));

        // If the entire line's value is a placeholder, skip regex hits on that value.
        let kv_val_placeholder = kv.as_ref().map(|(_, v)| is_placeholder(v)).unwrap_or(false);

        let mut line_matched_specific = false;

        // Specific token patterns.
        for spec in PATTERNS.iter() {
            for m in spec.regex.find_iter(line) {
                let raw = m.as_str();
                if is_placeholder(raw) || kv_val_placeholder {
                    continue;
                }
                // Avoid double-matching sk-ant-... as openai-key.
                if spec.id == "openai-key" && raw.starts_with("sk-ant-") {
                    continue;
                }
                line_matched_specific = true;
                push(key_name.clone(), spec.id, spec.name, spec.severity, raw);
            }
        }

        // Database connection URLs with embedded password.
        for c in DB_URL_RE.captures_iter(line) {
            let full = c.get(0).map(|m| m.as_str()).unwrap_or("");
            let pass = c.get(2).map(|m| m.as_str()).unwrap_or("");
            if is_placeholder(pass) || kv_val_placeholder {
                continue;
            }
            line_matched_specific = true;
            push(key_name.clone(), "db-url", "Database URL with password", Severity::Medium, full);
        }

        // AWS access key ID + secret near it (within +-5 lines).
        for m in AWS_KEY_ID_RE.find_iter(line) {
            let key_id = m.as_str();
            if kv_val_placeholder {
                continue;
            }
            let start = idx.saturating_sub(5);
            let end = (idx + 5).min(lines.len().saturating_sub(1));
            let has_secret_nearby = (start..=end).any(|j| {
                let nl = lines[j].trim();
                if nl.is_empty() || nl.starts_with('#') || nl.starts_with(';') {
                    return false;
                }
                if let Some((nk, nv)) = parse_kv_line(nl) {
                    let nl_k = nk.to_lowercase();
                    if (nl_k.contains("secret") || nl_k.contains("aws_secret_access_key"))
                        && nv.len() >= 20
                        && !is_placeholder(&nv)
                    {
                        return true;
                    }
                }
                AWS_SECRET_CANDIDATE_RE.captures_iter(nl).any(|cap| {
                    let cand = cap.get(1).map(|x| x.as_str()).unwrap_or("");
                    !cand.starts_with("AKIA") && !cand.starts_with("ASIA") && !is_placeholder(cand)
                })
            });
            if has_secret_nearby {
                line_matched_specific = true;
                push(key_name.clone(), "aws-access-key", "AWS access & secret key", Severity::High, key_id);
            }
        }

        // Generic *_SECRET / *_TOKEN / *_KEY / PASSWORD with high entropy (>= 3.5, len >= 16).
        if !line_matched_specific {
            if let Some((k, v)) = kv {
                if is_secret_key_name(&k)
                    && !is_placeholder(&v)
                    && !v.chars().any(char::is_whitespace)
                    && v.len() >= 16
                    && shannon_entropy(&v) >= 3.5
                {
                    push(k, "generic-high-entropy", "High-entropy secret", Severity::Medium, &v);
                }
            }
        }
    }

    hits
}

/// Static key rotation guidance (never performs network calls; maps pattern ID or key name to official provider console).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationTarget {
    pub provider: String,
    pub console_url: String,
}

pub fn rotation_target(key_or_pattern: &str) -> Option<RotationTarget> {
    let k = key_or_pattern.to_lowercase();
    let table: &[(&[&str], &str, &str)] = &[
        (&["github", "ghp_", "github_pat"], "GitHub", "https://github.com/settings/tokens"),
        (&["gitlab", "glpat"], "GitLab", "https://gitlab.com/-/user_settings/personal_access_tokens"),
        (&["stripe", "sk_live", "sk_test", "rk_live"], "Stripe", "https://dashboard.stripe.com/apikeys"),
        (&["openai", "sk-proj"], "OpenAI", "https://platform.openai.com/api-keys"),
        (&["anthropic", "sk-ant"], "Anthropic", "https://console.anthropic.com/settings/keys"),
        (&["aws_", "aws-", "akia", "asia"], "AWS IAM", "https://console.aws.amazon.com/iam/home#/security_credentials"),
        (&["google", "gemini", "aiza"], "Google Cloud", "https://console.cloud.google.com/apis/credentials"),
        (&["slack", "xox"], "Slack", "https://api.slack.com/apps"),
        (&["npm"], "npm", "https://www.npmjs.com/settings/~/tokens"),
        (&["sendgrid", "sg."], "SendGrid", "https://app.sendgrid.com/settings/api_keys"),
        (&["twilio"], "Twilio", "https://console.twilio.com/"),
    ];
    for (needles, provider, url) in table {
        if needles.iter().any(|n| k.contains(n)) {
            return Some(RotationTarget {
                provider: (*provider).to_string(),
                console_url: (*url).to_string(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_github() -> String {
        format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0".repeat(2))
    }

    fn syn_stripe_live() -> String {
        format!("{}{}", "sk_live_", "9f2aB8c7D6e5F4g3H2i1")
    }

    fn syn_stripe_test() -> String {
        format!("{}{}", "sk_test_", "9f2aB8c7D6e5F4g3H2i1")
    }

    #[test]
    fn pattern_hits_and_misses() {
        let gh = syn_github();
        let st_live = syn_stripe_live();
        let st_test = syn_stripe_test();
        let aws_secret = format!("{}{}", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
        let text = format!(
            "\
GITHUB_TOKEN={gh}
STRIPE_KEY={st_live}
STRIPE_TEST={st_test}
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY={aws_secret}
DB_URL=postgres://appuser:sup3rS3cretPw@db.internal:5432/prod
# COMMENTED_TOKEN={gh}
EMPTY_KEY=
PLACEHOLDER_1=changeme
PLACEHOLDER_2=your-key-here
PLACEHOLDER_3=xxx_not_real_xxx
PLACEHOLDER_4=<insert-token-here>
PLACEHOLDER_5=${{STRIPE_KEY}}
"
        );
        let hits = scan_text(&text);
        let ids: Vec<&str> = hits.iter().map(|h| h.pattern_id.as_str()).collect();
        assert!(ids.contains(&"github-token"), "expected github-token in {ids:?}");
        assert!(ids.contains(&"stripe-live-key"), "expected stripe-live-key in {ids:?}");
        assert!(ids.contains(&"stripe-test-key"), "expected stripe-test-key in {ids:?}");
        assert!(ids.contains(&"aws-access-key"), "expected aws-access-key in {ids:?}");
        assert!(ids.contains(&"db-url"), "expected db-url in {ids:?}");

        // Placeholders and comments must never be reported.
        for k in ["EMPTY_KEY", "PLACEHOLDER_1", "PLACEHOLDER_2", "PLACEHOLDER_3", "PLACEHOLDER_4", "PLACEHOLDER_5", "COMMENTED_TOKEN"] {
            assert!(!hits.iter().any(|h| h.key_name == k), "placeholder/comment {k} leaked into hits");
        }
        // Stripe test key is Low, Stripe live key is High.
        let test_hit = hits.iter().find(|h| h.pattern_id == "stripe-test-key").unwrap();
        let live_hit = hits.iter().find(|h| h.pattern_id == "stripe-live-key").unwrap();
        assert_eq!(test_hit.severity, Severity::Low);
        assert_eq!(live_hit.severity, Severity::High);
    }

    #[test]
    fn entropy_rule_respects_threshold_and_length() {
        let high = "aB3xK9mP2qR7zW4nL8vT5y";
        assert!(shannon_entropy(high) >= 3.5);
        let low = "aaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(shannon_entropy(low) < 3.5);

        let text = format!(
            "CUSTOM_API_SECRET={high}\nLOW_ENTROPY_SECRET={low}\nSHORT_SECRET=aB3xK9mP\nPUBLIC_KEY={high}\n"
        );
        let hits = scan_text(&text);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].key_name, "CUSTOM_API_SECRET");
        assert_eq!(hits[0].pattern_id, "generic-high-entropy");
        assert_eq!(hits[0].severity, Severity::Medium);
    }

    #[test]
    fn private_key_encrypted_vs_plain() {
        let plain = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n";
        let encrypted_pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,1234\n\nMIIE...\n-----END RSA PRIVATE KEY-----\n";
        let encrypted_pkcs8 = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF...\n-----END ENCRYPTED PRIVATE KEY-----\n";

        assert_eq!(scan_text(plain).len(), 1);
        assert_eq!(scan_text(plain)[0].severity, Severity::High);
        assert!(scan_text(encrypted_pem).is_empty());
        assert!(scan_text(encrypted_pkcs8).is_empty());
    }

    #[test]
    fn masking_limits_revealed_characters() {
        for len in [0, 3, 7, 8, 12, 16, 20, 32, 48] {
            let val: String = (0..len).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
            let m = mask_value(&val);
            let revealed: usize = m.chars().filter(|&c| c != '•').count();
            assert!(revealed <= 8, "len={len} revealed {revealed} > 8 in {m}");
            assert!(revealed * 4 <= len, "len={len} revealed {revealed} > 25% in {m}");
            if len >= 16 {
                assert!(m.contains("••••••••"));
            }
        }
    }

    #[test]
    fn sensitive_text_debug_redacts() {
        let s = SensitiveText::new("super_secret_value".to_string());
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super_secret_value"));
        assert_eq!(dbg, "\"***\"");
    }
}
