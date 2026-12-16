use std::net::IpAddr;

/// Direction-independent 5-tuple: endpoint `a` is always the smaller one, so
/// both directions of a conversation hash to the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub a: (IpAddr, u16),
    pub b: (IpAddr, u16),
}

impl FlowKey {
    /// Returns the key and whether `src` is endpoint `a`.
    #[inline]
    pub fn new(proto: u8, src: (IpAddr, u16), dst: (IpAddr, u16)) -> (Self, bool) {
        if src <= dst {
            (
                FlowKey {
                    proto,
                    a: src,
                    b: dst,
                },
                true,
            )
        } else {
            (
                FlowKey {
                    proto,
                    a: dst,
                    b: src,
                },
                false,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric() {
        let x: IpAddr = "10.0.0.1".parse().unwrap();
        let y: IpAddr = "10.0.0.2".parse().unwrap();
        let (k1, s1) = FlowKey::new(6, (x, 5000), (y, 443));
        let (k2, s2) = FlowKey::new(6, (y, 443), (x, 5000));
        assert_eq!(k1, k2);
        assert_ne!(s1, s2);
    }
}
