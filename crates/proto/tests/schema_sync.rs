//! Fails when the committed schema or fixtures drift from the Rust types.
//! Fix with `make schema` (runs the export-schema binary) and commit the result.

use netsec_proto::v1::{ClientMessage, ServerMessage};
use std::path::PathBuf;

fn schema_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schema")
}

#[test]
fn schema_file_is_current() {
    let on_disk = std::fs::read_to_string(schema_dir().join("v1.json")).unwrap_or_default();
    assert!(
        on_disk == netsec_proto::v1::schema_json(),
        "schema/v1.json is stale: run `make schema`"
    );
}

#[test]
fn fixtures_are_current_and_round_trip() {
    for (name, body) in netsec_proto::fixtures::rendered() {
        let on_disk =
            std::fs::read_to_string(schema_dir().join("fixtures").join(&name)).unwrap_or_default();
        assert!(
            on_disk == body,
            "schema/fixtures/{name} is stale: run `make schema`"
        );
        if name.starts_with("client_") {
            let m: ClientMessage = serde_json::from_str(&body).unwrap();
            m.validate().unwrap();
        } else {
            let _: ServerMessage = serde_json::from_str(&body).unwrap();
        }
    }
}
