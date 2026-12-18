//! The maker of a MAC address, from the IEEE registry (MA-L 24 bits, MA-M
//! 28 bits, MA-S 36 bits). The table is `data/oui.tsv`, embedded at build
//! time and refreshed by hand with `scripts/update-oui.sh`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Prefix lengths the registry assigns, longest first.
const BITS: [u8; 3] = [36, 28, 24];
/// Longest organisation name kept.
const NAME_MAX: usize = 64;

/// A parsed table borrowing its text.
#[derive(Debug, Default)]
pub struct Table<'a> {
    /// One sorted list per entry of [`BITS`]: (prefix, name).
    lists: [Vec<(u64, &'a str)>; 3],
}

fn mac48(mac: [u8; 6]) -> u64 {
    mac.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

impl<'a> Table<'a> {
    /// Reads `<hex prefix>/<bits>\t<name>` lines. Blank lines, `#` comments
    /// and malformed lines are skipped.
    pub fn parse(text: &'a str) -> Self {
        let mut t = Table::default();
        for line in text.lines() {
            let Some((key, name)) = line.split_once('\t') else {
                continue;
            };
            let Some((hex, bits)) = key.split_once('/') else {
                continue;
            };
            let Some(idx) = BITS.iter().position(|b| bits.parse() == Ok(*b)) else {
                continue;
            };
            if hex.len() != usize::from(BITS[idx]) / 4 || name.is_empty() {
                continue;
            }
            let Ok(prefix) = u64::from_str_radix(hex, 16) else {
                continue;
            };
            t.lists[idx].push((prefix, name));
        }
        for l in &mut t.lists {
            l.sort_unstable_by_key(|e| e.0);
            l.dedup_by_key(|e| e.0);
        }
        t
    }

    pub fn len(&self) -> usize {
        self.lists.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The organisation with the longest registered prefix of `mac`.
    pub fn lookup(&self, mac: [u8; 6]) -> Option<&'a str> {
        if is_private(mac) {
            return None;
        }
        let m = mac48(mac);
        BITS.iter().zip(&self.lists).find_map(|(bits, list)| {
            let prefix = m >> (48 - u32::from(*bits));
            list.binary_search_by_key(&prefix, |e| e.0)
                .ok()
                .map(|i| list[i].1)
        })
    }
}

/// A locally administered address: randomised by the device (phones and
/// laptops on Wi-Fi) or set by software (virtual machines). It names no
/// maker.
pub fn is_private(mac: [u8; 6]) -> bool {
    mac[0] & 0x02 != 0
}

fn embedded() -> &'static Table<'static> {
    static TABLE: OnceLock<Table<'static>> = OnceLock::new();
    TABLE.get_or_init(|| Table::parse(include_str!("../data/oui.tsv")))
}

/// The maker of `mac` according to the bundled table.
pub fn vendor(mac: [u8; 6]) -> Option<&'static str> {
    embedded().lookup(mac)
}

/// Entries in the bundled table (0 until `scripts/update-oui.sh` was run).
pub fn bundled_entries() -> usize {
    embedded().len()
}

/// Splits CSV text into records of fields. Fields may be quoted, with `""`
/// for a quote and line breaks inside quotes.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => record.push(std::mem::take(&mut field)),
            '\n' if !quoted => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            '\r' if !quoted => {}
            c => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

/// Adds the assignments of one IEEE CSV file (`oui.csv`, `mam.csv` or
/// `oui36.csv`: `Registry,Assignment,Organization Name,Organization Address`)
/// to `out`, keyed by (prefix, bits). Returns how many were added.
///
/// Skipped: the header, malformed rows, "Private" registrations, and the
/// "IEEE Registration Authority" blocks, which only say that the block is
/// split into smaller assignments.
pub fn import(csv: &str, out: &mut BTreeMap<(u64, u8), String>) -> usize {
    let mut added = 0;
    for rec in csv_records(csv) {
        let [_, assignment, name, ..] = rec.as_slice() else {
            continue;
        };
        let hex = assignment.trim();
        let bits = match hex.len() {
            6 => 24u8,
            7 => 28,
            9 => 36,
            _ => continue,
        };
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(prefix) = u64::from_str_radix(hex, 16) else {
            continue;
        };
        let name = crate::clean(name.as_bytes(), NAME_MAX);
        if name.is_empty()
            || name.eq_ignore_ascii_case("private")
            || name.eq_ignore_ascii_case("IEEE Registration Authority")
        {
            continue;
        }
        if out.insert((prefix, bits), name).is_none() {
            added += 1;
        }
    }
    added
}

/// The table text for `entries`, in the form [`Table::parse`] reads.
pub fn render(entries: &BTreeMap<(u64, u8), String>) -> String {
    let mut s = String::from(
        "# IEEE MAC address block assignments (MA-L, MA-M, MA-S): <hex prefix>/<bits><TAB><organisation>.\n\
         # Written by scripts/update-oui.sh. Never fetched at build or run time.\n",
    );
    for ((prefix, bits), name) in entries {
        let width = usize::from(*bits) / 4;
        s.push_str(&format!("{prefix:0width$X}/{bits}\t{name}\n"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# comment\n\nA8BBCC/24\tWide Corp\nA8BBCCD/28\tMedium Ltd\nA8BBCCDEF/36\tSmall GmbH\n001122/24\tOther Inc\nbad line\nZZZZZZ/24\tNot hex\n0011/24\tShort\n";

    #[test]
    fn lookup_prefers_longest_prefix() {
        let t = Table::parse(SAMPLE);
        assert_eq!(t.len(), 4);
        assert_eq!(
            t.lookup([0xa8, 0xbb, 0xcc, 0xde, 0xf1, 0x23]),
            Some("Small GmbH")
        );
        assert_eq!(
            t.lookup([0xa8, 0xbb, 0xcc, 0xd0, 0x00, 0x01]),
            Some("Medium Ltd")
        );
        assert_eq!(
            t.lookup([0xa8, 0xbb, 0xcc, 0x10, 0x00, 0x01]),
            Some("Wide Corp")
        );
        assert_eq!(
            t.lookup([0x00, 0x11, 0x22, 0xff, 0xff, 0xff]),
            Some("Other Inc")
        );
        assert_eq!(t.lookup([0x00, 0x11, 0x23, 0, 0, 0]), None);
    }

    #[test]
    fn local_admin_is_private() {
        // 0xAA has the locally-administered bit set, 0xA8 does not.
        let t = Table::parse("AABBCC/24\tWide Corp\nA8BBCC/24\tReal Corp\n");
        assert!(is_private([0xaa, 0xbb, 0xcc, 0, 0, 1]));
        assert_eq!(t.lookup([0xaa, 0xbb, 0xcc, 0, 0, 1]), None);
        assert!(!is_private([0xa8, 0xbb, 0xcc, 0, 0, 1]));
        assert_eq!(t.lookup([0xa8, 0xbb, 0xcc, 0, 0, 1]), Some("Real Corp"));
    }

    #[test]
    fn empty_table_is_valid() {
        let t = Table::parse("# nothing\n");
        assert!(t.is_empty());
        assert_eq!(t.lookup([0, 1, 2, 3, 4, 5]), None);
        // The bundled table parses whatever it holds.
        let _ = vendor([0, 1, 2, 3, 4, 5]);
        let _ = bundled_entries();
    }

    #[test]
    fn import_handles_quoted_names() {
        let csv = "Registry,Assignment,Organization Name,Organization Address\r\n\
                   MA-L,002272,American Micro-Fuel Device Corp.,\"2181 Buchanan Loop Ferndale WA US 98248 \"\r\n\
                   MA-L,00D0EF,\"IGT, a \"\"quoted\"\" name\",\"line one\nline two\"\r\n\
                   MA-M,8C1F64A,Medium Ltd,addr\r\n\
                   MA-S,70B3D5001,Small GmbH,addr\r\n\
                   MA-L,0050C2,IEEE Registration Authority,addr\r\n\
                   MA-L,000001,Private,addr\r\n\
                   MA-L,XYZ123,Bad Hex,addr\r\n\
                   MA-L,12345,Short,addr\r\n\
                   garbage\r\n";
        let mut out = BTreeMap::new();
        assert_eq!(import(csv, &mut out), 4);
        assert_eq!(out[&(0x002272, 24)], "American Micro-Fuel Device Corp.");
        assert_eq!(out[&(0x00D0EF, 24)], "IGT, a \"quoted\" name");
        assert_eq!(out[&(0x8C1F64A, 28)], "Medium Ltd");
        assert_eq!(out[&(0x70B3D5001, 36)], "Small GmbH");
    }

    #[test]
    fn render_parse_round_trip() {
        let mut out = BTreeMap::new();
        import(
            "MA-L,002272,A Corp,x\nMA-M,8C1F64A,B Ltd,x\nMA-S,70B3D5001,C GmbH,x\n",
            &mut out,
        );
        let text = render(&out);
        assert!(text.contains("002272/24\tA Corp\n"));
        let t = Table::parse(&text);
        assert_eq!(t.len(), 3);
        assert_eq!(t.lookup([0x00, 0x22, 0x72, 1, 2, 3]), Some("A Corp"));
        assert_eq!(t.lookup([0x8c, 0x1f, 0x64, 0xa1, 2, 3]), Some("B Ltd"));
        assert_eq!(t.lookup([0x70, 0xb3, 0xd5, 0x00, 0x1f, 3]), Some("C GmbH"));
    }
}
