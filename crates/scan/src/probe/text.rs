//! Text sanitising for everything read off the wire. Works on bytes; never assumes UTF-8.

/// Replacement for any byte that is not printable ASCII.
const REPLACEMENT: char = '·';

/// Printable ASCII (0x20..=0x7e) is kept; every other byte becomes `·`. The output is at most
/// `max` bytes long and is cut at a char boundary (`·` is two bytes in UTF-8).
pub fn sanitize(bytes: &[u8], max: usize) -> String {
    let mut out = String::with_capacity(max.min(bytes.len()));
    for &b in bytes {
        let c = if (0x20..=0x7e).contains(&b) {
            char::from(b)
        } else {
            REPLACEMENT
        };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_control_and_caps() {
        assert_eq!(
            sanitize(b"abc\x00\x1b[31mX\xff\xfe\r\n", 64),
            "abc··[31mX····"
        );
        assert_eq!(sanitize(b"plain text 123", 64), "plain text 123");
        assert_eq!(sanitize(&[b'a'; 5000], 1024).len(), 1024);
        assert_eq!(sanitize(b"abc", 0), "");
        assert_eq!(sanitize(b"", 10), "");
    }

    #[test]
    fn sanitize_cap_respects_char_boundary() {
        // `·` is 2 bytes: three of them would be 6 bytes > 5.
        assert_eq!(sanitize(&[0u8; 10], 5), "··");
        assert_eq!(sanitize(&[0u8; 10], 1), "");
        // Never splits a multi-byte char, whatever the cap.
        for max in 0..20 {
            let s = sanitize(&[0xff; 40], max);
            assert!(s.len() <= max);
            assert!(s.chars().all(|c| c == '·'));
        }
    }

    #[test]
    fn sanitize_handles_huge_input() {
        let big = vec![0x80u8; 4 << 20];
        assert_eq!(sanitize(&big, 8), "····");
    }

    #[test]
    fn sanitize_output_is_ascii_or_dot_only() {
        let all: Vec<u8> = (0..=255u8).collect();
        let s = sanitize(&all, 4096);
        assert!(s.chars().all(|c| c == '·' || (' '..='~').contains(&c)));
    }
}
