/// What to do with one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// Answer NXDOMAIN without asking an upstream.
    Block {
        rule_id: u64,
    },
    /// A rule matches but is not enforced: forward normally.
    WouldBlock {
        rule_id: u64,
    },
}

/// Decides per query name. Called on the hot path: must not block.
pub trait Policy: Send + Sync {
    /// `qname` is lower-case without a trailing dot.
    fn decide(&self, qname: &str) -> Decision;
}
