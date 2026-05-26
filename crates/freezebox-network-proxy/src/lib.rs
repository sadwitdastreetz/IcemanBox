use freezebox_protocol::{NetworkPolicy, ReasonCode, SecretSpec};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretPlaceholder {
    pub key: String,
    pub placeholder: String,
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretStore {
    entries: BTreeMap<String, SecretEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecretEntry {
    value: String,
    placeholder: String,
    hosts: Vec<String>,
}

impl SecretStore {
    pub fn new(secrets: &[SecretSpec]) -> Self {
        let entries = secrets
            .iter()
            .map(|secret| {
                let placeholder = placeholder_for(&secret.key, &secret.value);
                (
                    secret.key.clone(),
                    SecretEntry {
                        value: secret.value.clone(),
                        placeholder,
                        hosts: secret.hosts.clone(),
                    },
                )
            })
            .collect();
        Self { entries }
    }

    pub fn env_overrides(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .map(|(key, entry)| (key.clone(), entry.placeholder.clone()))
            .collect()
    }

    pub fn placeholders(&self) -> Vec<SecretPlaceholder> {
        self.entries
            .iter()
            .map(|(key, entry)| SecretPlaceholder {
                key: key.clone(),
                placeholder: entry.placeholder.clone(),
                hosts: entry.hosts.clone(),
            })
            .collect()
    }

    pub fn substitute_for_host(&self, host: &str, value: &str) -> Result<String, ReasonCode> {
        let mut output = value.to_string();
        for entry in self.entries.values() {
            if !output.contains(&entry.placeholder) {
                continue;
            }
            if !entry.hosts.is_empty()
                && !entry
                    .hosts
                    .iter()
                    .any(|allowed| host_matches(allowed, host))
            {
                return Err(ReasonCode::SecretHostDenied);
            }
            output = output.replace(&entry.placeholder, &entry.value);
        }
        Ok(output)
    }
}

pub fn network_allows(policy: &NetworkPolicy, host: &str) -> bool {
    match policy {
        NetworkPolicy::Deny => false,
        NetworkPolicy::AllowAll => true,
        NetworkPolicy::AllowDomains { allow, deny } => {
            if deny.iter().any(|pattern| host_matches(pattern, host)) {
                return false;
            }
            allow.iter().any(|pattern| host_matches(pattern, host))
        }
    }
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().trim_start_matches("*.").to_ascii_lowercase();
    let host = host.trim().to_ascii_lowercase();
    host == pattern || host.ends_with(&format!(".{pattern}"))
}

fn placeholder_for(key: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.update(b"\0");
    hasher.update(value.as_bytes());
    format!("FREEZEBOX_SECRET_{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_allow_and_deny_precedence() {
        let policy = NetworkPolicy::AllowDomains {
            allow: vec!["example.com".to_string()],
            deny: vec!["blocked.example.com".to_string()],
        };
        assert!(network_allows(&policy, "api.example.com"));
        assert!(!network_allows(&policy, "blocked.example.com"));
        assert!(!network_allows(&policy, "other.test"));
    }

    #[test]
    fn secrets_are_placeholder_backed_and_host_scoped() {
        let store = SecretStore::new(&[SecretSpec {
            key: "TOKEN".to_string(),
            value: "real".to_string(),
            hosts: vec!["api.example.com".to_string()],
        }]);
        let placeholder = store.env_overrides()["TOKEN"].clone();
        assert!(placeholder.starts_with("FREEZEBOX_SECRET_"));
        assert_eq!(
            store.substitute_for_host("api.example.com", &format!("Bearer {placeholder}")),
            Ok("Bearer real".to_string())
        );
        assert_eq!(
            store.substitute_for_host("evil.example.com", &placeholder),
            Err(ReasonCode::SecretHostDenied)
        );
    }
}
