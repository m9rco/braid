use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct SecretFinding {
    pub rule: &'static str,
    pub snippet: String,
}

struct RuleDef {
    name: &'static str,
    pattern: &'static str,
}

const RULES: &[RuleDef] = &[
    RuleDef {
        name: "openai_or_anthropic_key",
        pattern: r"\bsk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_\-]{20,}\b",
    },
    RuleDef {
        name: "github_token",
        pattern: r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
    },
    RuleDef {
        name: "aws_access_key",
        pattern: r"\bAKIA[0-9A-Z]{16}\b",
    },
    RuleDef {
        name: "pem_private_key",
        pattern: r"-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----",
    },
    RuleDef {
        name: "generic_secret_assignment",
        pattern: r#"(?i)\b(?:api_key|secret_key|access_token|password|passwd)\s*[:=]\s*["']?[A-Za-z0-9_\-/+=]{16,}["']?"#,
    },
];

fn compiled_rules() -> &'static Vec<(&'static str, Regex)> {
    static COMPILED: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|r| Regex::new(r.pattern).ok().map(|re| (r.name, re)))
            .collect()
    })
}

/// Prevents API keys, tokens, and private keys from ever entering shared memory or WAN logs.
pub struct SecretGuard;

impl SecretGuard {
    pub fn scan(input: &str) -> Vec<SecretFinding> {
        let mut findings = Vec::new();
        for (name, re) in compiled_rules() {
            if let Some(m) = re.find(input) {
                let raw = m.as_str();
                let masked = if raw.len() > 10 {
                    format!("{}…{}", &raw[..4], &raw[raw.len() - 4..])
                } else {
                    "***".to_string()
                };
                findings.push(SecretFinding {
                    rule: name,
                    snippet: masked,
                });
            }
        }
        findings
    }

    pub fn is_clean(input: &str) -> bool {
        Self::scan(input).is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_guard_blocks_credentials_and_allows_normal_notes() {
        assert!(SecretGuard::is_clean(
            "Home Mac has 64GB unified memory and runs MLX Qwen 32B."
        ));
        let f1 = SecretGuard::scan(&format!("sk-proj-{}", "TEST".repeat(9)));
        assert!(!f1.is_empty());
        let f2 = SecretGuard::scan("-----BEGIN OPENSSH PRIVATE KEY-----\nabc");
        assert!(!f2.is_empty());
    }
}
