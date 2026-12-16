//! Writes `schema/v1.json` and `schema/fixtures/*.json`.
//! Usage: `cargo run -p netsec-proto --bin export-schema [schema-dir]`

use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schema"));
    std::fs::create_dir_all(dir.join("fixtures"))?;
    std::fs::write(dir.join("v1.json"), netsec_proto::v1::schema_json())?;
    for (name, body) in netsec_proto::fixtures::rendered() {
        std::fs::write(dir.join("fixtures").join(name), body)?;
    }
    println!("wrote schema and fixtures to {}", dir.display());
    Ok(())
}
