//! `secret-core` — pure, dependency-free primitives shared by every host that
//! wants "the agent uses a secret without the plaintext entering its transcript".
//!
//! An agent references a secret as `secret://<scheme>/<id>` inline in a command.
//! This crate:
//!   - [`parse_refs`] finds those reference tokens in a command string,
//!   - [`parse_ref`] splits one token into `(scheme, id)`,
//!   - [`substitute`] swaps a reference for its resolved plaintext in the
//!     EXECUTED command (never the recorded/echoed one),
//!   - [`Scrubber`] redacts resolved plaintext back out of command output before
//!     it is returned to the agent.
//!
//! Threat model (keychain-like): the ONLY guarantee is "plaintext never enters
//! the agent transcript / LLM context". A resolved secret DOES land in the child
//! argv/env (ps-visible to the same user) and CAN be transform-exfiltrated by an
//! authorized agent — both explicitly OUT of scope. The scrubber is
//! defense-in-depth (like every CI log masker), NOT a boundary: it fails open on
//! arbitrary transforms (base64-of-reversed, hashed, split, …).

/// Parse `secret://<scheme>/<id>` reference tokens out of a command string.
/// Returns each distinct full token (e.g. `secret://vault/github-token`).
pub fn parse_refs(command: &str) -> Vec<String> {
    const NEEDLE: &[u8] = b"secret://";
    let bytes = command.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(pos) = find_from(bytes, NEEDLE, i) {
        let mut end = pos + NEEDLE.len();
        while end < bytes.len() && is_ref_char(bytes[end]) {
            end += 1;
        }
        // Require at least one id char after `secret://`.
        if end > pos + NEEDLE.len() {
            let token = command[pos..end].to_string();
            if !out.contains(&token) {
                out.push(token);
            }
        }
        i = end.max(pos + NEEDLE.len());
    }
    out
}

/// Split a single `secret://<scheme>/<id>` token into `(scheme, id)`.
/// `id` may itself contain `/` (e.g. `secret://vault/group/name`).
pub fn parse_ref(reference: &str) -> Option<(String, String)> {
    let rest = reference.strip_prefix("secret://")?;
    let (scheme, id) = rest.split_once('/')?;
    if scheme.is_empty() || id.is_empty() {
        return None;
    }
    Some((scheme.to_string(), id.to_string()))
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() || needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn is_ref_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.' | b':' | b'@')
}

/// Replace each resolved reference with its plaintext in the command string.
/// Used ONLY on the executed copy; the recorded/echoed copy keeps the refs.
pub fn substitute(command: &str, resolved: &[(String, String)]) -> String {
    let mut out = command.to_string();
    for (reference, value) in resolved {
        out = out.replace(reference.as_str(), value.as_str());
    }
    out
}

/// Redacts resolved plaintext values out of command output before it is returned
/// to the agent (and thus persisted + sent to the LLM). Substring-based, longest
/// match first, with a low-entropy floor so trivial short strings aren't masked.
pub struct Scrubber {
    needles: Vec<String>,
}

impl Scrubber {
    pub fn new(values: &[String]) -> Self {
        let mut needles: Vec<String> = Vec::new();
        for v in values {
            if v.len() < 4 {
                continue; // low-entropy floor
            }
            needles.push(v.clone());
            // Cheap common encodings (free defense-in-depth, like every CI
            // masker). NOT complete — fails open on arbitrary transforms.
            needles.push(base64_std(v.as_bytes()));
            needles.push(hex_lower(v.as_bytes()));
            needles.push(url_encode(v));
        }
        needles.sort_by(|a, b| b.len().cmp(&a.len()));
        needles.dedup();
        needles.retain(|s| s.len() >= 4);
        Self { needles }
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    pub fn scrub(&self, text: &str) -> String {
        if self.needles.is_empty() {
            return text.to_string();
        }
        let mut out = text.to_string();
        for needle in &self.needles {
            if out.contains(needle.as_str()) {
                out = out.replace(needle.as_str(), "***");
            }
        }
        out
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(char::from_digit((b >> 4) as u32, 16).unwrap().to_ascii_uppercase());
            out.push(char::from_digit((b & 0xf) as u32, 16).unwrap().to_ascii_uppercase());
        }
    }
    out
}

fn base64_std(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_distinct_refs() {
        let cmd = "curl -H 'x: secret://vault/gh' secret://vault/gh secret://kms/other";
        let refs = parse_refs(cmd);
        assert_eq!(
            refs,
            vec!["secret://vault/gh".to_string(), "secret://kms/other".to_string()]
        );
    }

    #[test]
    fn splits_scheme_and_id() {
        assert_eq!(parse_ref("secret://vault/gh"), Some(("vault".into(), "gh".into())));
        assert_eq!(
            parse_ref("secret://vault/group/name"),
            Some(("vault".into(), "group/name".into()))
        );
        assert_eq!(parse_ref("secret://vault/"), None);
        assert_eq!(parse_ref("not-a-ref"), None);
    }

    #[test]
    fn substitutes_executed_only() {
        let resolved = vec![("secret://vault/gh".to_string(), "ghp_REALVALUE".to_string())];
        assert_eq!(substitute("echo secret://vault/gh", &resolved), "echo ghp_REALVALUE");
    }

    #[test]
    fn scrubs_value_and_respects_floor() {
        let s = Scrubber::new(&["ghp_REALVALUE".to_string(), "ab".to_string()]);
        assert_eq!(s.scrub("token=ghp_REALVALUE done"), "token=*** done");
        assert_eq!(s.scrub("x=ab"), "x=ab");
    }

    #[test]
    fn scrubs_common_encodings() {
        let secret = "ghp_REALVALUE123";
        let s = Scrubber::new(&[secret.to_string()]);
        assert_eq!(s.scrub(&format!("b={}", base64_std(secret.as_bytes()))), "b=***");
        assert_eq!(s.scrub(&format!("h={}", hex_lower(secret.as_bytes()))), "h=***");
        let special = "p@ss w/ordvalue";
        let s2 = Scrubber::new(&[special.to_string()]);
        assert_eq!(s2.scrub(&format!("u={}", url_encode(special))), "u=***");
    }
}
