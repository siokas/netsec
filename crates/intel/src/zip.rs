//! Just enough ZIP to read ThreatFox's `full.csv.zip`: one entry, stored or
//! deflated, read by hand (end-of-central-directory, central directory, local
//! header) with flate2's raw deflate. Anything else is refused: more than one
//! entry, ZIP64, encryption, other methods. The decompressed size is capped
//! while inflating, so a small bomb cannot use up memory.

use std::io::Read;

const EOCD_SIG: u32 = 0x0605_4b50;
const CDH_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;

/// Why an archive was refused (no file names or paths in the text).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZipError {
    #[error("not a ZIP archive")]
    NotZip,
    #[error("the archive is damaged")]
    Damaged,
    #[error("the archive holds {0} files, expected one")]
    Entries(u64),
    #[error("the archive uses a feature that is not supported")]
    Unsupported,
    #[error("the unpacked file is larger than {0} bytes")]
    TooLarge(usize),
    #[error("the unpacked file does not match its checksum")]
    Checksum,
}

/// Starts with a local file header (`PK\x03\x04`).
pub fn is_zip(b: &[u8]) -> bool {
    b.len() >= 4 && u32le(b, 0) == Some(LFH_SIG)
}

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The one file in `zip`, at most `max` bytes once unpacked.
pub fn extract_single(zip: &[u8], max: usize) -> Result<Vec<u8>, ZipError> {
    if zip.len() < EOCD_LEN {
        return Err(ZipError::NotZip);
    }
    // The end record is the last 22 bytes plus a comment of up to 65535 bytes.
    let lowest = zip.len().saturating_sub(EOCD_LEN + 0xffff);
    let eocd = (lowest..=zip.len() - EOCD_LEN)
        .rev()
        .find(|&i| u32le(zip, i) == Some(EOCD_SIG))
        .ok_or(ZipError::NotZip)?;
    let d = ZipError::Damaged;
    let disk = u16le(zip, eocd + 4).ok_or(d.clone())?;
    let cd_disk = u16le(zip, eocd + 6).ok_or(d.clone())?;
    let here = u16le(zip, eocd + 8).ok_or(d.clone())?;
    let total = u16le(zip, eocd + 10).ok_or(d.clone())?;
    let cd_size = u32le(zip, eocd + 12).ok_or(d.clone())?;
    let cd_off = u32le(zip, eocd + 16).ok_or(d.clone())?;
    if total == 0xffff || cd_size == u32::MAX || cd_off == u32::MAX {
        return Err(ZipError::Unsupported); // ZIP64
    }
    if disk != 0 || cd_disk != 0 || here != total {
        return Err(ZipError::Unsupported); // split archives
    }
    if total != 1 {
        return Err(ZipError::Entries(u64::from(total)));
    }
    let cd = cd_off as usize;
    if cd
        .checked_add(cd_size as usize)
        .is_none_or(|end| end > eocd)
    {
        return Err(d);
    }
    if u32le(zip, cd) != Some(CDH_SIG) {
        return Err(d);
    }
    let flags = u16le(zip, cd + 8).ok_or(d.clone())?;
    let method = u16le(zip, cd + 10).ok_or(d.clone())?;
    let crc = u32le(zip, cd + 16).ok_or(d.clone())?;
    let csize = u32le(zip, cd + 20).ok_or(d.clone())?;
    let usize_ = u32le(zip, cd + 24).ok_or(d.clone())?;
    let lfh = u32le(zip, cd + 42).ok_or(d.clone())?;
    if flags & 0x0001 != 0 || flags & 0x0040 != 0 {
        return Err(ZipError::Unsupported); // encrypted
    }
    if csize == u32::MAX || usize_ == u32::MAX || lfh == u32::MAX {
        return Err(ZipError::Unsupported); // ZIP64
    }
    let lfh = lfh as usize;
    if u32le(zip, lfh) != Some(LFH_SIG) {
        return Err(d);
    }
    let name_len = u16le(zip, lfh + 26).ok_or(d.clone())? as usize;
    let extra_len = u16le(zip, lfh + 28).ok_or(d.clone())? as usize;
    let start = lfh + 30 + name_len + extra_len;
    let end = start.checked_add(csize as usize).ok_or(d.clone())?;
    if end > cd {
        return Err(d);
    }
    let data = &zip[start..end];
    let out = match method {
        0 => {
            if data.len() > max {
                return Err(ZipError::TooLarge(max));
            }
            data.to_vec()
        }
        8 => inflate(data, max)?,
        _ => return Err(ZipError::Unsupported),
    };
    let mut c = flate2::Crc::new();
    c.update(&out);
    if c.sum() != crc {
        return Err(ZipError::Checksum);
    }
    Ok(out)
}

fn inflate(data: &[u8], max: usize) -> Result<Vec<u8>, ZipError> {
    let mut dec = flate2::read::DeflateDecoder::new(data);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = dec.read(&mut buf).map_err(|_| ZipError::Damaged)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n > max {
            return Err(ZipError::TooLarge(max));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// Builds a ZIP in memory (tests only): `(name, method, data)` per entry.
#[cfg(test)]
pub(crate) fn build(entries: &[(&str, u16, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, method, data) in entries {
        let mut c = flate2::Crc::new();
        c.update(data);
        let packed = if *method == 8 {
            let mut e =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        } else {
            data.to_vec()
        };
        let off = out.len() as u32;
        out.extend_from_slice(&LFH_SIG.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0]);
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&c.sum().to_le_bytes());
        out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&packed);
        cd.extend_from_slice(&CDH_SIG.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0]);
        cd.extend_from_slice(&c.sum().to_le_bytes());
        cd.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 12]);
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deflated_and_stored_single_entry() {
        let text = b"hello, threat intel\n".repeat(100);
        for method in [8u16, 0] {
            let z = build(&[("full.csv", method, &text)]);
            assert!(is_zip(&z));
            assert_eq!(extract_single(&z, 1 << 20).unwrap(), text);
        }
    }

    #[test]
    fn refuses_two_entries() {
        let z = build(&[("a.csv", 8, b"a"), ("b.csv", 8, b"b")]);
        assert_eq!(extract_single(&z, 1 << 20), Err(ZipError::Entries(2)));
    }

    #[test]
    fn cap_is_enforced_while_inflating() {
        let big = vec![b'a'; 1 << 20];
        let z = build(&[("full.csv", 8, &big)]);
        assert!(z.len() < 16 << 10, "a small bomb");
        assert_eq!(extract_single(&z, 4096), Err(ZipError::TooLarge(4096)));
        let z = build(&[("full.csv", 0, &big)]);
        assert_eq!(extract_single(&z, 4096), Err(ZipError::TooLarge(4096)));
    }

    #[test]
    fn other_methods_and_damage_are_refused() {
        let mut z = build(&[("full.csv", 8, b"data")]);
        // Method 12 (bzip2) in the central directory.
        let cd = z.len() - EOCD_LEN - (46 + "full.csv".len());
        z[cd + 10] = 12;
        assert_eq!(extract_single(&z, 1 << 20), Err(ZipError::Unsupported));
        let mut z = build(&[("full.csv", 0, b"data")]);
        let n = z.len();
        z[30 + "full.csv".len()] ^= 0xff; // flip a data byte
        assert_eq!(extract_single(&z, 1 << 20), Err(ZipError::Checksum));
        assert_eq!(extract_single(&z[..n - 30], 1 << 20), Err(ZipError::NotZip));
        assert_eq!(
            extract_single(b"PK\x03\x04", 1 << 20),
            Err(ZipError::NotZip)
        );
    }

    #[test]
    fn encrypted_is_refused() {
        let mut z = build(&[("full.csv", 8, b"data")]);
        let cd = z.len() - EOCD_LEN - (46 + "full.csv".len());
        z[cd + 8] |= 1;
        assert_eq!(extract_single(&z, 1 << 20), Err(ZipError::Unsupported));
    }
}
