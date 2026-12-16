use netsec_proto::v1::ClientMessage;

fn parse(s: &str) -> Result<ClientMessage, serde_json::Error> {
    serde_json::from_str(s)
}

#[test]
fn rejects_unknown_fields() {
    assert!(parse(r#"{"type":"ping","id":1,"evil":true}"#).is_err());
    assert!(parse(r#"{"type":"get_flows","limit":10,"filter":{"text":"a","x":1}}"#).is_err());
}

#[test]
fn rejects_unknown_type_and_topic() {
    assert!(parse(r#"{"type":"exec","cmd":"rm"}"#).is_err());
    assert!(parse(r#"{"type":"subscribe","topics":["everything"]}"#).is_err());
}

#[test]
fn range_checks() {
    let bad = [
        r#"{"type":"get_flows","limit":0}"#,
        r#"{"type":"get_flows","limit":5001}"#,
        r#"{"type":"get_apps","window_secs":5}"#,
        r#"{"type":"get_dns","limit":100000}"#,
        r#"{"type":"subscribe","topics":[]}"#,
        r#"{"type":"hello","protocol":1,"encodings":[],"client":"x"}"#,
    ];
    for b in bad {
        let m = parse(b).unwrap();
        assert!(m.validate().is_err(), "{b} should fail validation");
    }
    let long = "a".repeat(200);
    let m = parse(&format!(
        r#"{{"type":"get_flows","limit":1,"filter":{{"text":"{long}"}}}}"#
    ))
    .unwrap();
    assert!(m.validate().is_err());
    let ctl = parse(r#"{"type":"get_flows","limit":1,"filter":{"text":"a\u0000b"}}"#).unwrap();
    assert!(ctl.validate().is_err());
}

#[test]
fn accepts_valid() {
    let m =
        parse(r#"{"type":"get_flows","id":7,"limit":10,"filter":{"text":"safari","proto":"tcp"}}"#)
            .unwrap();
    m.validate().unwrap();
    assert_eq!(m.id(), Some(7));
    parse(r#"{"type":"ping"}"#).unwrap().validate().unwrap();
}

#[test]
fn rule_validation() {
    let ok = [
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"host":"*.example.com"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":false,"action":"alert","severity":"high","match":{"ip":"198.51.100.0/24","port":22,"proto":"tcp"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"alert","severity":"info","match":{"ja4":"t13d1516h2_8daaf6152771_b186095e22b6"}}}"#,
        r#"{"type":"ack_findings","all":true}"#,
        r#"{"type":"delete_findings","finding_ids":[1,2,3]}"#,
    ];
    for s in ok {
        parse(s)
            .unwrap()
            .validate()
            .unwrap_or_else(|e| panic!("{s}: {e}"));
    }
    let bad = [
        // nothing that identifies traffic
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"proto":"tcp"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"","enabled":true,"action":"block","severity":"low","match":{"port":22}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"host":"bad host"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"ip":"0.0.0.0/0"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"ip":"127.0.0.1"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"ip":"10.0.0.0/33"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"port":0}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"port":1,"proto":"icmp"}}}"#,
        r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"alert","severity":"low","match":{"ja4":"nope"}}}"#,
        r#"{"type":"ack_findings"}"#,
        r#"{"type":"ack_findings","finding_ids":[1],"all":true}"#,
        r#"{"type":"get_findings","limit":0}"#,
    ];
    for b in bad {
        let m = parse(b).unwrap();
        assert!(m.validate().is_err(), "{b} should be rejected");
    }
    // Unknown field inside a rule is a parse error.
    assert!(parse(r#"{"type":"save_rule","rule":{"name":"x","enabled":true,"action":"block","severity":"low","match":{"port":22,"cmd":"x"}}}"#).is_err());
}

#[test]
fn device_messages_validate() {
    let key = "192.168.1.0/24@aa:bb:cc:dd:ee:01";
    let ok = [
        r#"{"type":"get_networks","id":1}"#.to_string(),
        r#"{"type":"start_scan","id":2,"target":"192.168.1.0/24","interface":"en0","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","id":2,"target":"192.168.1.64/26","interface":"en12","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.7/32","interface":"en0","profile":"full"}"#.to_string(),
        r#"{"type":"cancel_scan","id":3,"scan_id":4}"#.to_string(),
        format!(r#"{{"type":"get_devices","id":5,"network":"{key}"}}"#),
        format!(r#"{{"type":"get_device","id":6,"network":"{key}","mac":"aa:bb:cc:dd:ee:02"}}"#),
        format!(r#"{{"type":"get_device","id":6,"network":"{key}","mac":"ip:192.168.1.20"}}"#),
        format!(r#"{{"type":"forget_device","id":7,"network":"{key}","mac":"0a:1b:2c:3d:4e:5f"}}"#),
        format!(r#"{{"type":"rename_network","id":8,"network":"{key}","name":"Office"}}"#),
        r#"{"type":"subscribe","topics":["devices"]}"#.to_string(),
        format!(r#"{{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"quick","expected_network":"{key}"}}"#),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"quick","expected_network":"192.168.1.0/24@en0"}"#.to_string(),
    ];
    for s in &ok {
        let m = parse(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        m.validate().unwrap_or_else(|e| panic!("{s}: {e}"));
    }
    assert_eq!(parse(&ok[1]).unwrap().id(), Some(2));
    assert_eq!(parse(&ok[9]).unwrap().id(), Some(8));

    let long_key = "k".repeat(65);
    let bad = [
        // expected_network must be a network key
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"quick","expected_network":"home"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"quick","expected_network":""}"#.to_string(),
        format!(r#"{{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"quick","expected_network":"{long_key}"}}"#),
        // CIDR
        r#"{"type":"start_scan","target":"192.168.1.0","interface":"en0","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/33","interface":"en0","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"fd00::/64","interface":"en0","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"not a net","interface":"en0","profile":"quick"}"#.to_string(),
        // full needs one host
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"full"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en0","profile":"deep"}"#.to_string(),
        // interface
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"EN0","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en0;rm","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"en1234","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"abcdefghi0","profile":"quick"}"#.to_string(),
        r#"{"type":"start_scan","target":"192.168.1.0/24","interface":"","profile":"quick"}"#.to_string(),
        // mac
        format!(r#"{{"type":"get_device","network":"{key}","mac":"AA:BB:CC:DD:EE:02"}}"#),
        format!(r#"{{"type":"get_device","network":"{key}","mac":"aa:bb:cc:dd:ee"}}"#),
        format!(r#"{{"type":"forget_device","network":"{key}","mac":"aa-bb-cc-dd-ee-02"}}"#),
        format!(r#"{{"type":"forget_device","network":"{key}","mac":"ip:not-an-ip"}}"#),
        // name
        format!(r#"{{"type":"rename_network","network":"{key}","name":""}}"#),
        format!(r#"{{"type":"rename_network","network":"{key}","name":"   "}}"#),
        format!(r#"{{"type":"rename_network","network":"{key}","name":"{}"}}"#, "n".repeat(33)),
        format!(r#"{{"type":"rename_network","network":"{key}","name":"a\u0007b"}}"#),
        // network key
        format!(r#"{{"type":"get_devices","network":"{long_key}"}}"#),
        r#"{"type":"get_devices","network":""}"#.to_string(),
    ];
    for b in &bad {
        let m = parse(b).unwrap_or_else(|e| panic!("{b}: {e}"));
        assert!(m.validate().is_err(), "{b} should be rejected");
    }
    // Unknown fields are parse errors, as everywhere else.
    assert!(parse(r#"{"type":"cancel_scan","scan_id":1,"x":1}"#).is_err());
}

#[test]
fn device_keys_and_names_are_strict() {
    let good = [
        r#"{"type":"get_devices","network":"192.168.1.0/24@a4:91:b1:0c:22:01"}"#,
        r#"{"type":"get_devices","network":"10.0.0.0/16@en5"}"#,
    ];
    for g in good {
        parse(g)
            .unwrap()
            .validate()
            .unwrap_or_else(|e| panic!("{g}: {e}"));
    }
    let bad = [
        r#"{"type":"get_devices","network":"192.168.1.0/24@EN0"}"#,
        r#"{"type":"get_devices","network":"192.168.1.0/24"}"#,
        r#"{"type":"get_devices","network":"office@en0"}"#,
        r#"{"type":"get_devices","network":"192.168.1.0/24@en0 x"}"#,
        r#"{"type":"get_devices","network":"192.168.1.0/24@a4:91:b1:0c:22"}"#,
        r#"{"type":"get_devices","network":"192.168.1.0/24@en0\u202e"}"#,
        r#"{"type":"rename_network","network":"10.0.0.0/16@en5","name":"Office\u202e"}"#,
        r#"{"type":"rename_network","network":"10.0.0.0/16@en5","name":"Off\u200bice"}"#,
        r#"{"type":"rename_network","network":"10.0.0.0/16@en5","name":"\ufeffHome"}"#,
    ];
    for b in bad {
        let m = parse(b).unwrap_or_else(|e| panic!("{b}: {e}"));
        assert!(m.validate().is_err(), "{b} should be rejected");
    }
    // Ordinary non-ASCII names are fine.
    parse(r#"{"type":"rename_network","network":"10.0.0.0/16@en5","name":"Γραφείο — Home"}"#)
        .unwrap()
        .validate()
        .unwrap();
}

#[test]
fn set_resolver_rejects_unknown_fields() {
    assert!(parse(r#"{"type":"set_resolver","enabled":true,"x":1}"#).is_err());
    assert!(parse(r#"{"type":"get_resolver","x":1}"#).is_err());
    let m = parse(r#"{"type":"set_resolver","id":3,"enabled":true}"#).unwrap();
    assert_eq!(m.id(), Some(3));
    assert!(m.validate().is_ok());
    assert!(
        parse(r#"{"type":"get_resolver"}"#)
            .unwrap()
            .validate()
            .is_ok()
    );
}

#[test]
fn resolver_status_round_trips() {
    use netsec_proto::v1::{Endpoint, ResolverStatus, ServerMessage};
    let m = ServerMessage::ResolverStatus(ResolverStatus {
        id: Some(1),
        allowed: true,
        enabled: true,
        active: false,
        upstream: vec![Endpoint {
            ip: "192.168.1.1".into(),
            port: 53,
        }],
        message: Some("no DNS servers on this network".into()),
        since_ms: Some(5),
    });
    let s = serde_json::to_string(&m).unwrap();
    assert!(s.contains(r#""type":"resolver_status""#));
    assert_eq!(serde_json::from_str::<ServerMessage>(&s).unwrap(), m);
}

// ---------------------------------------------------------------- Phase 6: assessment

mod assess {
    use super::parse;
    use netsec_proto::v1::*;

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../schema/fixtures")
                .join(name),
        )
        .unwrap()
    }

    #[test]
    fn client_fixtures_round_trip() {
        for name in [
            "client_create_engagement.json",
            "client_start_assessment.json",
            "client_acknowledge_finding.json",
        ] {
            let m = parse(&fixture(name)).unwrap();
            m.validate().unwrap();
            let again = parse(&serde_json::to_string(&m).unwrap()).unwrap();
            assert_eq!(again, m, "{name}");
        }
    }

    #[test]
    fn every_client_request_round_trips() {
        let eid = "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11";
        let msgs = [
            r#"{"type":"list_engagements","id":1}"#.to_string(),
            r#"{"type":"cancel_assessment"}"#.to_string(),
            r#"{"type":"cancel_cve_update"}"#.to_string(),
            r#"{"type":"get_cve_db_status"}"#.to_string(),
            format!(
                r#"{{"type":"update_engagement","engagement_id":"{eid}","client":"X","ends_ms":9}}"#
            ),
            format!(r#"{{"type":"close_engagement","engagement_id":"{eid}"}}"#),
            format!(r#"{{"type":"set_intrusive","engagement_id":"{eid}","checks":["a.b"]}}"#),
            format!(r#"{{"type":"get_assess_findings","engagement_id":"{eid}"}}"#),
            format!(r#"{{"type":"get_report","engagement_id":"{eid}"}}"#),
            r#"{"type":"update_cve_db","nvd_api_key":"k-123"}"#.to_string(),
            r#"{"type":"update_cve_db"}"#.to_string(),
        ];
        for s in msgs {
            let m = parse(&s).unwrap();
            m.validate().unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(
                parse(&serde_json::to_string(&m).unwrap()).unwrap(),
                m,
                "{s}"
            );
        }
    }

    #[test]
    fn server_fixtures_round_trip() {
        for name in [
            "server_engagements.json",
            "server_assessment_status.json",
            "server_findings.json",
            "server_cve_db_status.json",
            "server_report.json",
        ] {
            let m: ServerMessage = serde_json::from_str(&fixture(name)).unwrap();
            let again: ServerMessage =
                serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
            assert_eq!(again, m, "{name}");
        }
    }

    #[test]
    fn report_has_html_and_no_path() {
        let v: serde_json::Value = serde_json::from_str(&fixture("server_report.json")).unwrap();
        assert_eq!(v["type"], "report");
        assert!(v["html"].is_string());
        assert!(v.get("path").is_none());
    }

    #[test]
    fn new_error_codes_serialise() {
        for (c, s) in [
            (ErrorCode::OutOfScope, "out_of_scope"),
            (ErrorCode::NotAuthorised, "not_authorised"),
            (ErrorCode::NoInventory, "no_inventory"),
            (ErrorCode::NeedsUpdate, "needs_update"),
            (ErrorCode::NetworkChanged, "network_changed"),
        ] {
            assert_eq!(serde_json::to_string(&c).unwrap(), format!("\"{s}\""));
        }
        assert_eq!(serde_json::to_string(&Topic::Assess).unwrap(), "\"assess\"");
    }

    #[test]
    fn confidence_wire_form_is_lowercase() {
        assert_eq!(
            serde_json::to_string(&Confidence::Likely).unwrap(),
            "\"likely\""
        );
    }

    #[test]
    fn nvd_api_key_is_request_only() {
        // The key is accepted in the request and redacted from Debug output.
        let req = parse(r#"{"type":"update_cve_db","nvd_api_key":"SECRET-KEY-1"}"#).unwrap();
        assert!(!format!("{req:?}").contains("SECRET-KEY-1"));
        assert!(
            serde_json::to_string(&req)
                .unwrap()
                .contains("SECRET-KEY-1")
        );
        // No server message, nor the schema of any of them, has such a field.
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        let server = serde_json::to_string(&schema["$defs"]["ServerMessage"]).unwrap();
        assert!(!server.contains("nvd_api_key"));
        for t in [
            "EngagementsReply",
            "AssessmentStatus",
            "AssessFindings",
            "CveDbStatus",
            "Report",
            "ProtoFinding",
            "ProtoEngagement",
        ] {
            let def = serde_json::to_string(&schema["$defs"][t]).unwrap();
            assert!(!def.contains("nvd_api_key"), "{t}");
            assert!(!def.contains("api_key"), "{t}");
        }
        for name in [
            "server_engagements.json",
            "server_assessment_status.json",
            "server_findings.json",
            "server_cve_db_status.json",
            "server_report.json",
        ] {
            assert!(!fixture(name).contains("api_key"), "{name}");
        }
    }

    #[test]
    fn schema_has_new_types() {
        let schema = schema_json();
        for t in [
            "create_engagement",
            "ProtoFinding",
            "CveDbStatus",
            "Confidence",
        ] {
            assert!(schema.contains(&format!("\"{t}\"")), "{t}");
        }
    }

    #[test]
    fn finding_key_format() {
        let mut f = match serde_json::from_str::<ServerMessage>(&fixture("server_findings.json"))
            .unwrap()
        {
            ServerMessage::Findings(m) => m.items.into_iter().next().unwrap(),
            _ => unreachable!(),
        };
        assert_eq!(f.key(), "192.168.1.40|80|cve|CVE-2021-41773");
        f.cve_id = None;
        assert_eq!(f.key(), "192.168.1.40|80|check|cve.match");
        f.port = None;
        assert_eq!(f.key(), "192.168.1.40|0|check|cve.match");
    }

    #[test]
    fn rejects_unknown_fields_and_bad_input() {
        let bad = [
            r#"{"type":"update_cve_db","extra":1}"#,
            r#"{"type":"update_cve_db","nvd_api_key":""}"#,
            r#"{"type":"create_engagement","client":"","scope":["10.0.0.0/8"],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#,
            r#"{"type":"create_engagement","client":"c","scope":[],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#,
            r#"{"type":"create_engagement","client":"c","scope":["not-a-cidr"],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#,
            r#"{"type":"create_engagement","client":"c","scope":["10.0.0.0/8"],"authorised_by":"a","starts_ms":5,"ends_ms":2}"#,
            r#"{"type":"close_engagement","engagement_id":"../x"}"#,
            r#"{"type":"set_intrusive","engagement_id":"abc","checks":["Bad Id"]}"#,
            r#"{"type":"start_assessment","engagement_id":"abc","devices":["nope"]}"#,
            r#"{"type":"acknowledge_finding","engagement_id":"abc","key":"junk"}"#,
        ];
        for b in bad {
            match parse(b) {
                Err(_) => {}
                Ok(m) => assert!(m.validate().is_err(), "{b} should fail"),
            }
        }
    }
}
