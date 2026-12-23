//! The AI service catalogue: which domains belong to which service. Shipped as data, taken only
//! from domains the vendors publish, and marked `draft`.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// How a service is used. API traffic usually means tools, scripts or agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Chat in a browser or app.
    Chat,
    /// Programmatic API.
    Api,
    /// Coding assistant or agent.
    Coding,
    /// Anything else.
    Other,
}

/// One AI service and the domains that identify it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Stable id, `<vendor>.<product>`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Who runs it. Only one vendor's services may have nested domains.
    pub vendor: String,
    /// How it is used.
    pub kind: Kind,
    /// Domain suffixes, lower-case.
    pub domains: Vec<String>,
    /// The vendor's own page the domains come from.
    pub source: String,
}

/// The whole catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalogue {
    /// Catalogue version, for example `2026.1`.
    pub version: String,
    /// `draft` until reviewed.
    pub status: String,
    /// All services.
    pub services: Vec<Service>,
}

impl Catalogue {
    /// The service a host name belongs to: the name equals one of its domains or is below it.
    /// The longest matching domain wins.
    pub fn match_name(&self, name: &str) -> Option<&Service> {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        self.services
            .iter()
            .flat_map(|s| s.domains.iter().map(move |d| (s, d)))
            .filter(|(_, d)| {
                name.strip_suffix(d.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
            .max_by_key(|(_, d)| d.len())
            .map(|(s, _)| s)
    }

    /// Looks a service up by id.
    pub fn get(&self, id: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.id == id)
    }
}

/// The shipped catalogue, parsed once. Panics only on a malformed shipped file, which the tests
/// catch.
pub fn catalogue() -> &'static Catalogue {
    static CATALOGUE: OnceLock<Catalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        serde_json::from_str(include_str!("ai-services.json")).expect("shipped ai-services.json")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(id: &str, domains: &[&str]) -> Service {
        Service {
            id: id.into(),
            name: id.into(),
            vendor: "v".into(),
            kind: Kind::Other,
            domains: domains.iter().map(|d| d.to_string()).collect(),
            source: "https://example.ai".into(),
        }
    }

    fn is_under(name: &str, domain: &str) -> bool {
        name == domain || name.ends_with(&format!(".{domain}"))
    }

    #[test]
    fn version_and_status() {
        let c = catalogue();
        assert_eq!(c.version, "2026.1");
        assert_eq!(c.status, "draft");
    }

    #[test]
    fn ids_unique_and_every_entry_sourced() {
        let c = catalogue();
        assert!(!c.services.is_empty());
        let mut ids = std::collections::HashSet::new();
        let mut domains = std::collections::HashSet::new();
        for s in &c.services {
            assert!(ids.insert(&s.id), "duplicate id {}", s.id);
            assert_eq!(s.id, s.id.to_lowercase());
            assert!(s.id.contains('.'), "id not dotted: {}", s.id);
            assert!(!s.name.is_empty() && !s.vendor.is_empty(), "{}", s.id);
            assert!(s.source.starts_with("https://"), "no source: {}", s.id);
            assert!(!s.domains.is_empty(), "no domains: {}", s.id);
            for d in &s.domains {
                assert_eq!(d, &d.to_lowercase(), "{d}");
                assert!(!d.starts_with('.') && !d.ends_with('.'), "{d}");
                assert!(
                    !d.contains('*') && !d.contains('/') && d.contains('.'),
                    "{d}"
                );
                assert!(domains.insert(d), "domain listed twice: {d}");
            }
        }
    }

    #[test]
    fn no_domain_is_a_suffix_of_another_services_domain() {
        // One vendor may split a parent domain (chat) from a subdomain (API): longest wins.
        let services = &catalogue().services;
        for a in services {
            for b in services.iter().filter(|b| b.vendor != a.vendor) {
                for (x, y) in a
                    .domains
                    .iter()
                    .flat_map(|x| b.domains.iter().map(move |y| (x, y)))
                {
                    assert!(!is_under(x, y), "{} {x} overlaps {} {y}", a.id, b.id);
                }
            }
        }
    }

    #[test]
    fn match_is_by_suffix_on_label_boundary() {
        let c = Catalogue {
            version: "t".into(),
            status: "t".into(),
            services: vec![
                svc("a.api", &["api.example.ai"]),
                svc("a.chat", &["example.ai"]),
            ],
        };
        assert_eq!(c.match_name("api.example.ai").unwrap().id, "a.api");
        assert_eq!(c.match_name("v1.api.example.ai").unwrap().id, "a.api");
        assert_eq!(c.match_name("X.Example.AI.").unwrap().id, "a.chat");
        assert!(c.match_name("notexample.ai").is_none());
        assert!(c.match_name("example.ai.evil.test").is_none());
        assert!(c.match_name("").is_none());
    }

    #[test]
    fn get_finds_by_id() {
        let c = catalogue();
        assert_eq!(c.get("openai.api").unwrap().kind, Kind::Api);
        assert!(c.get("nobody.chat").is_none());
    }

    #[test]
    fn shipped_names_tell_chat_from_api() {
        let id = |name| catalogue().match_name(name).map(|s| s.id.as_str());
        assert_eq!(id("chatgpt.com"), Some("openai.chat"));
        assert_eq!(id("api.openai.com"), Some("openai.api"));
        assert_eq!(id("openai.com"), None);
        assert_eq!(id("api.anthropic.com"), Some("anthropic.api"));
        assert_eq!(id("claude.ai"), Some("anthropic.chat"));
        assert_eq!(id("api.grok.com"), Some("xai.api"));
        assert_eq!(id("api.x.ai"), Some("xai.api"));
        assert_eq!(id("grok.com"), Some("xai.chat"));
        assert_eq!(id("router.huggingface.co"), Some("huggingface.api"));
    }
}
