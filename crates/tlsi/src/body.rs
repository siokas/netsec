//! Body preview: bounded decompression and text/binary classification.

use std::io::Read;

/// Default preview cap per direction (also the decompression output cap).
pub const CAP: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preview {
    None,
    Text(String),
    Binary { content_type: Option<String> },
    Compressed { encoding: String },
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Read at most `cap + 1` bytes from a decoder. Returns (bytes, hit_error).
fn read_capped<R: Read>(r: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let res = r.take(cap as u64 + 1).read_to_end(&mut out);
    (out, res.is_err())
}

enum Decoded {
    Ok(Vec<u8>, bool),
    Failed,
}

fn finish_decode(out: Vec<u8>, errored: bool, cap: usize) -> Decoded {
    if out.is_empty() && errored {
        return Decoded::Failed;
    }
    let over = out.len() > cap;
    let mut out = out;
    out.truncate(cap);
    // An error after some output (e.g. truncated input) still yields a partial preview.
    Decoded::Ok(out, over || errored)
}

fn decode(encoding: &str, body: &[u8], cap: usize) -> Option<Decoded> {
    match encoding {
        "gzip" | "x-gzip" => {
            let (o, e) = read_capped(flate2::read::GzDecoder::new(body), cap);
            Some(finish_decode(o, e, cap))
        }
        "deflate" => {
            let (o, e) = read_capped(flate2::read::ZlibDecoder::new(body), cap);
            match finish_decode(o, e, cap) {
                Decoded::Failed => {
                    let (o, e) = read_capped(flate2::read::DeflateDecoder::new(body), cap);
                    Some(finish_decode(o, e, cap))
                }
                ok => Some(ok),
            }
        }
        "br" => {
            let (o, e) = read_capped(brotli::Decompressor::new(body, 4096), cap);
            Some(finish_decode(o, e, cap))
        }
        _ => None,
    }
}

fn classify(mut bytes: Vec<u8>, truncated: bool, headers: &[(String, String)]) -> Preview {
    if bytes.is_empty() {
        return Preview::None;
    }
    let text = match std::str::from_utf8(&bytes) {
        Ok(_) => true,
        Err(e) if truncated && e.error_len().is_none() => {
            bytes.truncate(e.valid_up_to());
            true
        }
        Err(_) => false,
    };
    let texty = text
        && !bytes
            .iter()
            .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f);
    if texty {
        // Validated above; lossy never substitutes here.
        Preview::Text(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        Preview::Binary {
            content_type: header(headers, "content-type").map(str::to_string),
        }
    }
}

/// Build a preview from the (already de-chunked, raw) body bytes. Decompresses
/// gzip/deflate/br with output capped at `cap`; the decoder is never read past it.
/// The returned flag is true when the preview is shorter than the full content.
pub fn preview(body: &[u8], headers: &[(String, String)], cap: usize) -> (Preview, bool) {
    if body.is_empty() {
        return (Preview::None, false);
    }
    let enc = header(headers, "content-encoding")
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let (bytes, truncated) = match enc.as_str() {
        "" | "identity" => {
            let over = body.len() > cap;
            (body[..body.len().min(cap)].to_vec(), over)
        }
        other => match decode(other, body, cap) {
            Some(Decoded::Ok(b, t)) => (b, t),
            Some(Decoded::Failed) | None => {
                return (
                    Preview::Compressed {
                        encoding: other.to_string(),
                    },
                    false,
                );
            }
        },
    };
    (classify(bytes, truncated, headers), truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn h(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn plain_text_preview() {
        let (p, t) = preview(b"hello", &[h("Content-Type", "text/plain")], CAP);
        assert_eq!(p, Preview::Text("hello".into()));
        assert!(!t);
    }

    #[test]
    fn empty_body_is_none() {
        assert_eq!(preview(b"", &[], CAP), (Preview::None, false));
    }

    #[test]
    fn plain_text_over_cap_is_truncated() {
        let body = vec![b'a'; 100];
        let (p, t) = preview(&body, &[], 10);
        assert_eq!(p, Preview::Text("a".repeat(10)));
        assert!(t);
    }

    #[test]
    fn gzip_preview_text() {
        let z = gzip(b"hello gzip world");
        let (p, t) = preview(&z, &[h("content-encoding", "gzip")], CAP);
        assert_eq!(p, Preview::Text("hello gzip world".into()));
        assert!(!t);
    }

    #[test]
    fn deflate_preview_text() {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"zlib body").unwrap();
        let z = e.finish().unwrap();
        let (p, _) = preview(&z, &[h("Content-Encoding", "deflate")], CAP);
        assert_eq!(p, Preview::Text("zlib body".into()));
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"raw body").unwrap();
        let z = e.finish().unwrap();
        let (p, _) = preview(&z, &[h("Content-Encoding", "deflate")], CAP);
        assert_eq!(p, Preview::Text("raw body".into()));
    }

    #[test]
    fn brotli_preview_text() {
        let mut out = Vec::new();
        let params = brotli::enc::BrotliEncoderParams::default();
        brotli::BrotliCompress(&mut &b"hello brotli world"[..], &mut out, &params).unwrap();
        let (p, t) = preview(&out, &[h("Content-Encoding", "br")], CAP);
        assert_eq!(p, Preview::Text("hello brotli world".into()));
        assert!(!t);
    }

    #[test]
    fn bomb_is_capped() {
        let z = gzip(&vec![0u8; 10_000_000]);
        assert!(z.len() < 100_000);
        let (p, t) = preview(&z, &[h("content-encoding", "gzip")], CAP);
        assert!(t);
        if let Preview::Text(s) = &p {
            assert!(s.len() <= CAP);
        }
        let z = gzip(&vec![b'a'; 10_000_000]);
        let (p, t) = preview(&z, &[h("content-encoding", "gzip")], CAP);
        assert!(t);
        match p {
            Preview::Text(s) => assert_eq!(s.len(), CAP),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unknown_encoding_is_compressed() {
        let (p, _) = preview(b"\x28\xb5\x2f\xfd", &[h("Content-Encoding", "zstd")], CAP);
        assert_eq!(
            p,
            Preview::Compressed {
                encoding: "zstd".into()
            }
        );
    }

    #[test]
    fn corrupt_gzip_is_compressed() {
        let (p, _) = preview(b"not gzip at all", &[h("Content-Encoding", "gzip")], CAP);
        assert_eq!(
            p,
            Preview::Compressed {
                encoding: "gzip".into()
            }
        );
    }

    #[test]
    fn binary_preview() {
        let (p, _) = preview(
            &[0x89, b'P', b'N', b'G', 0, 1, 2],
            &[h("Content-Type", "image/png")],
            CAP,
        );
        assert_eq!(
            p,
            Preview::Binary {
                content_type: Some("image/png".into())
            }
        );
        let (p, _) = preview(&[0xff, 0xfe, 0x00], &[], CAP);
        assert_eq!(p, Preview::Binary { content_type: None });
    }

    #[test]
    fn truncation_on_char_boundary_stays_text() {
        let body = "é".repeat(10); // 20 bytes
        let (p, t) = preview(body.as_bytes(), &[], 5);
        assert_eq!(p, Preview::Text("éé".into()));
        assert!(t);
    }
}
