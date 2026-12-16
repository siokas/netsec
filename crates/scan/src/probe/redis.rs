//! Redis `PING`: an unauthenticated server answers `+PONG`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedisAuth {
    Open,
    Required,
}

/// The only command ever sent to Redis.
pub fn redis_request() -> Vec<u8> {
    b"PING\r\n".to_vec()
}

pub fn parse_redis(resp: &[u8]) -> Option<RedisAuth> {
    let r = resp.trim_ascii_start();
    if r.starts_with(b"+PONG") {
        return Some(RedisAuth::Open);
    }
    let lower = r.to_ascii_lowercase();
    if lower.starts_with(b"-noauth")
        || lower.starts_with(b"-err operation not permitted")
        || (lower.starts_with(b"-") && lower.windows(23).any(|w| w == b"authentication required"))
    {
        return Some(RedisAuth::Required);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_open() {
        let b = include_bytes!("../../tests/fixtures/redis_open");
        assert_eq!(parse_redis(b), Some(RedisAuth::Open));
    }

    #[test]
    fn redis_noauth() {
        let b = include_bytes!("../../tests/fixtures/redis_noauth");
        assert_eq!(parse_redis(b), Some(RedisAuth::Required));
    }

    #[test]
    fn other_replies() {
        assert_eq!(
            parse_redis(b"-ERR operation not permitted\r\n"),
            Some(RedisAuth::Required)
        );
        assert_eq!(parse_redis(b"+PONG"), Some(RedisAuth::Open));
        assert_eq!(parse_redis(b""), None);
        assert_eq!(parse_redis(b"+PON"), None);
        assert_eq!(parse_redis(b"HTTP/1.1 400 Bad Request\r\n"), None);
        assert_eq!(
            parse_redis(b"-DENIED Redis is running in protected mode\r\n"),
            None
        );
        assert_eq!(parse_redis(&[0xff, 0x00, 0x80]), None);
    }

    #[test]
    fn request_is_ping_only() {
        assert_eq!(redis_request(), b"PING\r\n");
    }
}
