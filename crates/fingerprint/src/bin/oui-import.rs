//! Converts IEEE registry CSV files into the bundled table format:
//!   oui-import oui.csv mam.csv oui36.csv > crates/fingerprint/data/oui.tsv
//! Used by `scripts/update-oui.sh`. Reads local files only.

use std::collections::BTreeMap;
use std::process::ExitCode;

fn main() -> ExitCode {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: oui-import <ieee csv>...");
        return ExitCode::FAILURE;
    }
    let mut entries = BTreeMap::new();
    for p in &paths {
        let text = match std::fs::read(p) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                eprintln!("{p}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let n = netsec_fingerprint::oui::import(&text, &mut entries);
        if n == 0 {
            eprintln!("{p}: no assignments found");
            return ExitCode::FAILURE;
        }
        eprintln!("{p}: {n} assignments");
    }
    print!("{}", netsec_fingerprint::oui::render(&entries));
    ExitCode::SUCCESS
}
