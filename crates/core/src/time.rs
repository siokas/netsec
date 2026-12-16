/// Microseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub const fn from_micros(us: i64) -> Self {
        Self(us)
    }
    pub const fn from_secs_micros(sec: i64, usec: i64) -> Self {
        Self(sec * 1_000_000 + usec)
    }
    pub const fn as_millis(self) -> i64 {
        self.0 / 1000
    }
    pub const fn micros_since(self, earlier: Timestamp) -> i64 {
        self.0 - earlier.0
    }
    pub const fn plus_secs(self, s: i64) -> Self {
        Self(self.0 + s * 1_000_000)
    }
    pub fn now() -> Self {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Self(d.as_micros() as i64)
    }
}
