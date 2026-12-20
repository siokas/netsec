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

// ---------------------------------------------------------------- Phase 5: TLS inspection

mod tlsi {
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

    const CLIENT: [&str; 9] = [
        "client_get_tlsi_status.json",
        "client_create_ca.json",
        "client_remove_ca.json",
        "client_export_ca_cert.json",
        "client_set_inspected_apps.json",
        "client_set_bypass_domains.json",
        "client_get_exchanges.json",
        "client_reveal_header.json",
        "client_clear_exchanges.json",
    ];
    const SERVER: [&str; 5] = [
        "server_tlsi_status.json",
        "server_tlsi_status_inactive.json",
        "server_ca_cert.json",
        "server_exchanges.json",
        "server_header_value.json",
    ];

    #[test]
    fn client_messages_round_trip() {
        for name in CLIENT {
            let m = parse(&fixture(name)).unwrap();
            m.validate().unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                parse(&serde_json::to_string(&m).unwrap()).unwrap(),
                m,
                "{name}"
            );
        }
        // Without an id, and the minimal forms.
        for s in [
            r#"{"type":"get_tlsi_status"}"#,
            r#"{"type":"create_ca"}"#,
            r#"{"type":"set_inspected_apps","apps":[]}"#,
            r#"{"type":"set_bypass_domains","domains":[]}"#,
            r#"{"type":"get_exchanges","limit":1}"#,
        ] {
            let m = parse(s).unwrap();
            m.validate().unwrap();
            assert_eq!(parse(&serde_json::to_string(&m).unwrap()).unwrap(), m);
        }
    }

    #[test]
    fn server_messages_round_trip() {
        for name in SERVER {
            let m: ServerMessage = serde_json::from_str(&fixture(name)).unwrap();
            let again: ServerMessage =
                serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
            assert_eq!(again, m, "{name}");
        }
    }

    #[test]
    fn wire_names() {
        for (v, s) in [
            (serde_json::to_value(CaState::Missing).unwrap(), "missing"),
            (serde_json::to_value(CaState::Present).unwrap(), "present"),
            (serde_json::to_value(Topic::Tlsi).unwrap(), "tlsi"),
            (
                serde_json::to_value(ErrorCode::ExistingProxy).unwrap(),
                "existing_proxy",
            ),
            (
                serde_json::to_value(ErrorCode::CaMissing).unwrap(),
                "ca_missing",
            ),
        ] {
            assert_eq!(v, s);
        }
        for (name, ty) in [
            ("client_get_tlsi_status.json", "get_tlsi_status"),
            ("client_set_inspected_apps.json", "set_inspected_apps"),
            ("client_reveal_header.json", "reveal_header"),
            ("server_tlsi_status.json", "tlsi_status"),
            ("server_ca_cert.json", "ca_cert"),
            ("server_exchanges.json", "exchanges"),
            ("server_header_value.json", "header_value"),
        ] {
            let v: serde_json::Value = serde_json::from_str(&fixture(name)).unwrap();
            assert_eq!(v["type"], ty, "{name}");
        }
    }

    #[test]
    fn exchange_wire_shape() {
        let v: serde_json::Value = serde_json::from_str(&fixture("server_exchanges.json")).unwrap();
        let items = v["items"].as_array().unwrap();
        let kinds: Vec<_> = items
            .iter()
            .flat_map(|e| [&e["req_preview"]["kind"], &e["resp_preview"]["kind"]])
            .map(|k| k.as_str().unwrap().to_string())
            .collect();
        for k in ["none", "text", "binary", "compressed"] {
            assert!(kinds.iter().any(|x| x == k), "{k}");
        }
        let states: Vec<_> = items.iter().map(|e| e["state"].as_str().unwrap()).collect();
        assert_eq!(states, ["complete", "partial", "unparsed"]);
        // Headers are [name, value] pairs.
        assert_eq!(
            items[0]["req_headers"][0],
            serde_json::json!(["Host", "api.example.com"])
        );
        // An absent status and duration are omitted.
        assert!(items[1].get("status").is_none());
        assert!(items[1].get("duration_ms").is_none());
    }

    #[test]
    fn server_fixtures_only_carry_masked_credentials() {
        let mut checked = 0;
        for name in SERVER {
            let v: serde_json::Value = serde_json::from_str(&fixture(name)).unwrap();
            // The reveal reply is the one place a real value travels.
            if v["type"] == "header_value" {
                continue;
            }
            scan(&v, &mut checked, name);
        }
        assert!(checked >= 3, "the fixture must contain credential headers");

        fn scan(v: &serde_json::Value, checked: &mut u32, name: &str) {
            match v {
                serde_json::Value::Array(a) => {
                    if let [serde_json::Value::String(n), val] = a.as_slice()
                        && matches!(
                            n.to_ascii_lowercase().as_str(),
                            "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
                        )
                    {
                        assert_eq!(val, "<masked>", "{name}: {n}");
                        *checked += 1;
                    }
                    a.iter().for_each(|x| scan(x, checked, name));
                }
                serde_json::Value::Object(o) => o.values().for_each(|x| scan(x, checked, name)),
                _ => {}
            }
        }
    }

    #[test]
    fn header_value_is_a_reply_only() {
        // No status or exchanges message can carry a HeaderValue, and Debug hides the value.
        let m: ServerMessage = serde_json::from_str(&fixture("server_header_value.json")).unwrap();
        let ServerMessage::HeaderValue(h) = m else {
            panic!("not a header_value")
        };
        assert!(!format!("{h:?}").contains("example-test-token"));
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        for t in ["TlsiStatus", "Exchanges", "ProtoExchange", "CaCert"] {
            let def = serde_json::to_string(&schema["$defs"][t]).unwrap();
            assert!(!def.contains("HeaderValue"), "{t}");
        }
    }

    #[test]
    fn debug_never_shows_exchange_content() {
        let ServerMessage::Exchanges(e) =
            serde_json::from_str::<ServerMessage>(&fixture("server_exchanges.json")).unwrap()
        else {
            panic!("not exchanges")
        };
        let d = format!("{e:?}");
        assert!(!d.contains("widget"), "{d}");
        assert!(!d.contains("/v1/items"), "{d}");
    }

    #[test]
    fn schema_has_new_types() {
        let schema = schema_json();
        for t in [
            "get_tlsi_status",
            "set_inspected_apps",
            "reveal_header",
            "TlsiStatus",
            "ProtoExchange",
            "ProtoPreview",
            "CaState",
            "PinnedHost",
            "CertError",
            "TlsiCounters",
            "HeaderValue",
            "tlsi",
            "existing_proxy",
            "ca_missing",
        ] {
            assert!(schema.contains(&format!("\"{t}\"")), "{t}");
        }
    }

    #[test]
    fn accepts_edge_inputs() {
        let apps: Vec<String> = (0..64).map(|i| format!("app{i}")).collect();
        let m = ClientMessage::SetInspectedApps(SetInspectedApps {
            id: None,
            apps: apps.clone(),
        });
        m.validate().unwrap();
        let long = "a".repeat(512);
        ClientMessage::SetInspectedApps(SetInspectedApps {
            id: None,
            apps: vec![long],
        })
        .validate()
        .unwrap();
        let domains: Vec<String> = (0..256).map(|i| format!("h{i}.example.com")).collect();
        ClientMessage::SetBypassDomains(SetBypassDomains { id: None, domains })
            .validate()
            .unwrap();
        for limit in [1, 1000] {
            parse(&format!(r#"{{"type":"get_exchanges","limit":{limit}}}"#))
                .unwrap()
                .validate()
                .unwrap();
        }
        for name in ["Authorization", "X-Custom_1", "set-cookie"] {
            parse(&format!(
                r#"{{"type":"reveal_header","exchange_id":1,"name":"{name}"}}"#
            ))
            .unwrap()
            .validate()
            .unwrap();
        }
        for d in [
            "example.com",
            "*.example.com",
            "localhost",
            "xn--bcher-kva.example",
        ] {
            parse(&format!(
                r#"{{"type":"set_bypass_domains","domains":["{d}"]}}"#
            ))
            .unwrap()
            .validate()
            .unwrap();
        }
    }

    #[test]
    fn rejects_bad_input() {
        let too_many_apps = serde_json::to_string(&serde_json::json!({
            "type":"set_inspected_apps","apps":(0..65).map(|i| format!("a{i}")).collect::<Vec<_>>()
        }))
        .unwrap();
        let long_app = format!(
            r#"{{"type":"set_inspected_apps","apps":["{}"]}}"#,
            "a".repeat(513)
        );
        let too_many_bypass = serde_json::to_string(&serde_json::json!({
            "type":"set_bypass_domains","domains":(0..257).map(|i| format!("h{i}.example")).collect::<Vec<_>>()
        }))
        .unwrap();
        let bad = [
            too_many_apps.as_str(),
            long_app.as_str(),
            too_many_bypass.as_str(),
            r#"{"type":"set_inspected_apps","apps":[""]}"#,
            r#"{"type":"set_inspected_apps","apps":["a\nb"]}"#,
            r#"{"type":"set_inspected_apps","apps":[],"extra":1}"#,
            r#"{"type":"set_bypass_domains","domains":["exa mple.com"]}"#,
            r#"{"type":"set_bypass_domains","domains":["*example.com"]}"#,
            r#"{"type":"set_bypass_domains","domains":["*."]}"#,
            r#"{"type":"set_bypass_domains","domains":["a..b"]}"#,
            r#"{"type":"set_bypass_domains","domains":["-a.example"]}"#,
            r#"{"type":"set_bypass_domains","domains":["https://example.com"]}"#,
            r#"{"type":"set_bypass_domains","domains":["*.*.example.com"]}"#,
            r#"{"type":"set_bypass_domains","domains":[""]}"#,
            r#"{"type":"get_exchanges","limit":0}"#,
            r#"{"type":"get_exchanges","limit":1001}"#,
            r#"{"type":"get_exchanges","limit":5,"host":""}"#,
            r#"{"type":"get_exchanges","limit":5,"app_key":""}"#,
            r#"{"type":"get_exchanges","limit":5,"since_id":-1}"#,
            r#"{"type":"reveal_header","exchange_id":1,"name":""}"#,
            r#"{"type":"reveal_header","exchange_id":1,"name":"Bad Header"}"#,
            r#"{"type":"reveal_header","exchange_id":1,"name":"a:b"}"#,
            r#"{"type":"reveal_header","exchange_id":1,"name":"x\r\ny"}"#,
            r#"{"type":"reveal_header","name":"Cookie"}"#,
            r#"{"type":"create_ca","extra":1}"#,
        ];
        for b in bad {
            match parse(b) {
                Err(_) => {}
                Ok(m) => assert!(m.validate().is_err(), "{b} should fail"),
            }
        }
    }

    #[test]
    fn finding_epss_is_optional_and_round_trips() {
        let mut f = match serde_json::from_str::<ServerMessage>(&fixture("server_findings.json"))
            .unwrap()
        {
            ServerMessage::Findings(m) => m.items.into_iter().next().unwrap(),
            _ => unreachable!(),
        };
        let mut v = serde_json::to_value(&f).unwrap();
        v.as_object_mut().unwrap().remove("epss");
        v.as_object_mut().unwrap().remove("epss_percentile");
        let old: ProtoFinding = serde_json::from_value(v).unwrap();
        assert_eq!((old.epss, old.epss_percentile), (None, None));
        f.epss = Some(0.5);
        f.epss_percentile = Some(0.9);
        let text = serde_json::to_string(&f).unwrap();
        assert!(text.contains("\"epss\":0.5") && text.contains("\"epss_percentile\":0.9"));
        assert_eq!(serde_json::from_str::<ProtoFinding>(&text).unwrap(), f);
        f.epss = None;
        f.epss_percentile = None;
        assert!(!serde_json::to_string(&f).unwrap().contains("epss"));
    }

    #[test]
    fn cve_db_status_without_epss_fields_decodes() {
        let json = r#"{"type":"cve_db_status","cves":5,"kev":1,"updating":false}"#;
        let ServerMessage::CveDbStatus(s) = serde_json::from_str(json).unwrap() else {
            panic!()
        };
        assert_eq!(
            (s.epss, s.epss_last_ms, s.epss_error.clone()),
            (0, None, None)
        );
        let again = serde_json::to_string(&ServerMessage::CveDbStatus(s)).unwrap();
        assert!(!again.contains("epss_last_ms") && !again.contains("epss_error"));
    }
}

// ---------------------------------------------------------------- threat intel

mod intel {
    use super::parse;
    use netsec_proto::v1::*;

    #[test]
    fn requests_round_trip_and_validate() {
        for s in [
            r#"{"type":"get_intel_status","id":1}"#,
            r#"{"type":"update_intel","id":2}"#,
            r#"{"type":"update_intel","abuse_ch_key":"0123abcd-_."}"#,
            r#"{"type":"cancel_intel_update"}"#,
            r#"{"type":"subscribe","topics":["intel"]}"#,
        ] {
            let m = parse(s).unwrap();
            m.validate().unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(
                parse(&serde_json::to_string(&m).unwrap()).unwrap(),
                m,
                "{s}"
            );
        }
        assert_eq!(
            parse(r#"{"type":"update_intel","id":9}"#).unwrap().id(),
            Some(9)
        );
    }

    #[test]
    fn bad_input_is_rejected() {
        let long = format!(
            r#"{{"type":"update_intel","abuse_ch_key":"{}"}}"#,
            "k".repeat(129)
        );
        for b in [
            r#"{"type":"update_intel","extra":1}"#,
            r#"{"type":"update_intel","abuse_ch_key":""}"#,
            r#"{"type":"update_intel","abuse_ch_key":"a/b"}"#,
            r#"{"type":"update_intel","abuse_ch_key":"a b"}"#,
            r#"{"type":"update_intel","abuse_ch_key":"a?b=c"}"#,
            r#"{"type":"update_intel","abuse_ch_key":".."}"#,
            long.as_str(),
        ] {
            match parse(b) {
                Err(_) => {}
                Ok(m) => assert!(m.validate().is_err(), "{b} should fail"),
            }
        }
    }

    #[test]
    fn key_is_request_only_and_redacted() {
        let req = parse(r#"{"type":"update_intel","abuse_ch_key":"SECRET-KEY-2"}"#).unwrap();
        assert!(!format!("{req:?}").contains("SECRET-KEY-2"));
        assert!(format!("{req:?}").contains("<redacted>"));
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        let server = serde_json::to_string(&schema["$defs"]["ServerMessage"]).unwrap();
        assert!(!server.contains("abuse_ch_key"));
        for t in ["IntelStatus", "IntelFeedStatus"] {
            let def = serde_json::to_string(&schema["$defs"][t]).unwrap();
            assert!(def != "null", "{t} in schema");
            assert!(!def.contains("key\""), "{t}");
        }
    }

    #[test]
    fn status_shape_and_old_daemon_defaults() {
        let s: ServerMessage = serde_json::from_str(
            r#"{"type":"intel_status","feeds":[{"id":"feodo","name":"Feodo Tracker","entries":5,"updated_ms":1,"state":"ok"},{"id":"urlhaus","name":"URLhaus","entries":0,"state":"needs_key"}],"updating":false,"total":5}"#,
        )
        .unwrap();
        let ServerMessage::IntelStatus(s) = s else {
            panic!("not intel_status")
        };
        assert_eq!(s.feeds[0].state, IntelFeedState::Ok);
        assert_eq!(s.feeds[1].state, IntelFeedState::NeedsKey);
        assert_eq!(s.feeds[1].updated_ms, None);
        assert_eq!(s.progress, None);
        let json = serde_json::to_string(&ServerMessage::IntelStatus(s)).unwrap();
        assert!(!json.contains("progress") && !json.contains("error"));
    }
}

mod external_scope {
    use super::parse;
    use netsec_proto::v1::*;

    #[test]
    fn create_with_only_domains_validates() {
        let m = parse(r#"{"type":"create_engagement","client":"c","scope":[],"domains":["example.com"],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#).unwrap();
        m.validate().unwrap();
        let m = parse(r#"{"type":"create_engagement","client":"c","scope":[],"public_addresses":["1.1.1.1"],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#).unwrap();
        m.validate().unwrap();
    }

    #[test]
    fn create_with_nothing_is_refused() {
        let m = parse(r#"{"type":"create_engagement","client":"c","scope":[],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#).unwrap();
        assert_eq!(
            m.validate().unwrap_err(),
            ValidationError {
                field: "scope",
                reason: "give at least one range, domain or public address"
            }
        );
    }

    #[test]
    fn limits_and_syntax() {
        let doms: Vec<String> = (0..17).map(|i| format!("\"d{i}.example.com\"")).collect();
        let addrs: Vec<String> = (1..=33).map(|i| format!("\"1.1.1.{i}\"")).collect();
        let bad = [
            format!(
                r#"{{"type":"create_engagement","client":"c","scope":[],"domains":[{}],"authorised_by":"a","starts_ms":1,"ends_ms":2}}"#,
                doms.join(",")
            ),
            r#"{"type":"create_engagement","client":"c","scope":[],"domains":["exa mple.com"],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#.to_string(),
            format!(
                r#"{{"type":"create_engagement","client":"c","scope":[],"public_addresses":[{}],"authorised_by":"a","starts_ms":1,"ends_ms":2}}"#,
                addrs.join(",")
            ),
            r#"{"type":"create_engagement","client":"c","scope":[],"public_addresses":["1.1.1.0/24"],"authorised_by":"a","starts_ms":1,"ends_ms":2}"#.to_string(),
            r#"{"type":"update_engagement","engagement_id":"abc","domains":["exa mple.com"]}"#.to_string(),
            r#"{"type":"update_engagement","engagement_id":"abc","public_addresses":["x"]}"#.to_string(),
        ];
        for b in bad {
            match parse(&b) {
                Err(_) => {}
                Ok(m) => assert!(m.validate().is_err(), "{b} should fail"),
            }
        }
    }

    #[test]
    fn update_may_clear_lists() {
        let s = r#"{"type":"update_engagement","engagement_id":"abc","domains":[],"public_addresses":[]}"#;
        let m = parse(s).unwrap();
        m.validate().unwrap();
        assert_eq!(parse(&serde_json::to_string(&m).unwrap()).unwrap(), m);
    }

    #[test]
    fn create_without_new_fields_serialises_unchanged() {
        let c = CreateEngagement {
            id: None,
            client: "c".into(),
            scope: vec!["10.0.0.0/8".into()],
            authorised_by: "a".into(),
            note: None,
            starts_ms: 1,
            ends_ms: 2,
            intrusive: vec![],
            domains: vec![],
            public_addresses: vec![],
        };
        let s = serde_json::to_string(&c).unwrap();
        assert!(!s.contains("domains"), "{s}");
        assert!(!s.contains("public_addresses"), "{s}");
    }

    #[test]
    fn engagement_without_lists_decodes() {
        let e: ProtoEngagement = serde_json::from_str(r#"{"id":"e","client":"c","scope":["10.0.0.0/8"],"authorised_by":"a","starts_ms":1,"ends_ms":2,"intrusive":[],"created_ms":0,"state":"active"}"#).unwrap();
        assert!(e.domains.is_empty());
        assert!(e.public_addresses.is_empty());
    }
}

mod external_messages {
    use super::parse;
    use netsec_proto::v1::*;

    #[test]
    fn requests_round_trip_and_validate() {
        for (s, id) in [
            (
                r#"{"type":"start_external","id":72,"engagement_id":"abc"}"#,
                72,
            ),
            (r#"{"type":"cancel_external","id":73}"#, 73),
            (
                r#"{"type":"get_external","id":74,"engagement_id":"abc"}"#,
                74,
            ),
        ] {
            let m = parse(s).unwrap();
            m.validate().unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(m.id(), Some(id));
            assert_eq!(
                parse(&serde_json::to_string(&m).unwrap()).unwrap(),
                m,
                "{s}"
            );
        }
    }

    #[test]
    fn bad_input_is_rejected() {
        for b in [
            r#"{"type":"start_external","engagement_id":"../x"}"#,
            r#"{"type":"start_external","engagement_id":"abc","extra":1}"#,
            r#"{"type":"get_external","engagement_id":"../x"}"#,
            r#"{"type":"cancel_external","engagement_id":"abc"}"#,
        ] {
            match parse(b) {
                Err(_) => {}
                Ok(m) => assert!(m.validate().is_err(), "{b} should fail"),
            }
        }
    }

    #[test]
    fn topic_external_parses() {
        let m = parse(r#"{"type":"subscribe","topics":["external"]}"#).unwrap();
        let ClientMessage::Subscribe(s) = m else {
            panic!("not subscribe")
        };
        assert_eq!(s.topics, [Topic::External]);
    }

    #[test]
    fn posture_without_optional_fields_decodes() {
        let m: ServerMessage = serde_json::from_str(
            r#"{"type":"external_posture","engagement_id":"e","running":false,"crtsh":true,"internetdb":false}"#,
        )
        .unwrap();
        let ServerMessage::ExternalPosture(p) = m else {
            panic!("not external_posture")
        };
        assert!(!p.running && p.crtsh && !p.internetdb);
        assert!(p.steps.is_empty() && p.hostnames.is_empty() && p.findings.is_empty());
        assert_eq!((p.id, p.progress, p.state), (None, None, None));
    }

    #[test]
    fn posture_fixture_round_trips() {
        let text = std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../schema/fixtures/server_external_posture.json"),
        )
        .unwrap();
        let m: ServerMessage = serde_json::from_str(&text).unwrap();
        let ServerMessage::ExternalPosture(p) = &m else {
            panic!("not external_posture")
        };
        assert_eq!(p.steps.len(), 3);
        assert_eq!(p.steps[1].state, ExternalStepState::Failed);
        assert_eq!(p.findings[0].key, "example.com|ext.dmarc|p_none");
        let again: ServerMessage =
            serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(again, m);
    }
}

mod import {
    use netsec_proto::v1::ClientMessage;
    use serde_json::{Value, json};

    const EID: &str = "0b9f3a52-6c1e-4f0e-9a39-2f4f5d6a7c11";

    fn parse(v: &Value) -> Result<ClientMessage, serde_json::Error> {
        serde_json::from_str(&v.to_string())
    }

    fn finding() -> Value {
        json!({
            "port": 443, "proto": "tcp", "ref": "nessus-12345",
            "title": "TLS certificate expired", "severity": "medium",
            "confidence": "confirmed", "cvss": 5.3,
            "cves": ["CVE-2021-41773"], "synopsis": "s", "solution": "t"
        })
    }

    fn host() -> Value {
        json!({
            "ip": "192.168.1.40", "mac": "aa:bb:cc:00:11:22",
            "names": ["nas.local"],
            "ports": [{
                "port": 443, "proto": "tcp", "service": "https",
                "product": "nginx", "version": "1.24.0",
                "cpes": ["cpe:/a:nginx:nginx:1.24.0"], "banner": "b",
                "http_server": "nginx", "http_title": "Welcome"
            }],
            "findings": [finding()]
        })
    }

    fn batch(hosts: Vec<Value>) -> Value {
        json!({"type": "import_batch", "id": 1, "import_id": 7, "hosts": hosts})
    }

    fn check(v: &Value) -> bool {
        parse(v).is_ok_and(|m| m.validate().is_ok())
    }

    #[test]
    fn import_batch_accepts_a_full_host() {
        assert!(check(&batch(vec![host()])));
    }

    #[test]
    fn import_host_refuses_ipv6_address() {
        let mut h = host();
        h["ip"] = json!("fe80::1");
        assert!(!check(&batch(vec![h])));
    }

    #[test]
    fn import_finding_refuses_bad_cve_id() {
        let mut h = host();
        h["findings"][0]["cves"] = json!(["CVE-21-1"]);
        assert!(!check(&batch(vec![h])));
    }

    #[test]
    fn import_finding_refuses_long_title() {
        let mut h = host();
        h["findings"][0]["title"] = json!("a".repeat(257));
        assert!(!check(&batch(vec![h])));
        let mut h = host();
        h["findings"][0]["title"] = json!("a".repeat(256));
        assert!(check(&batch(vec![h])));
        // 129 two-byte characters are 258 bytes: over the limit though under 256 characters.
        let mut h = host();
        h["findings"][0]["title"] = json!("é".repeat(129));
        assert!(!check(&batch(vec![h])));
    }

    #[test]
    fn import_begin_refuses_bad_hash() {
        let mk = |h: &str| {
            json!({"type": "import_begin", "engagement_id": EID, "tool": "nmap",
                "file_name": "scan.xml", "file_sha256": h, "min_severity": "low"})
        };
        assert!(check(&mk(&"a".repeat(64))));
        assert!(!check(&mk(&"a".repeat(63))));
        assert!(!check(&mk(&"A".repeat(64))));
    }

    #[test]
    fn import_batch_refuses_513_hosts() {
        let mk = |n: usize| {
            batch(
                (0..n)
                    .map(|_| json!({"ip": "10.0.0.1", "names": [], "ports": [], "findings": []}))
                    .collect(),
            )
        };
        assert!(check(&mk(512)));
        assert!(!check(&mk(513)));
    }

    #[test]
    fn get_assess_findings_without_paging_parses() {
        // What an old app sends: no offset, no limit.
        let m =
            parse(&json!({"type": "get_assess_findings", "id": 3, "engagement_id": EID})).unwrap();
        m.validate().unwrap();
    }

    #[test]
    fn get_assess_findings_refuses_limit_201() {
        let mk = |l: u32| json!({"type": "get_assess_findings", "engagement_id": EID, "offset": 0, "limit": l});
        assert!(check(&mk(200)));
        assert!(!check(&mk(201)));
        assert!(!check(&mk(0)));
    }

    #[test]
    fn proto_finding_without_cves_is_unchanged() {
        use netsec_proto::v1::ServerMessage;
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schema/fixtures/server_findings.json");
        let on_disk = std::fs::read_to_string(path).unwrap();
        let m: ServerMessage = serde_json::from_str(&on_disk).unwrap();
        let mut again = serde_json::to_string_pretty(&m).unwrap();
        again.push('\n');
        assert_eq!(again, on_disk);
        assert!(!on_disk.contains("cves"));
    }
}

#[test]
fn nis2_messages_validate() {
    let ok = |s: &str| {
        parse(s)
            .unwrap()
            .validate()
            .unwrap_or_else(|e| panic!("{s}: {e}"))
    };
    ok(r#"{"type":"get_nis2","engagement_id":"abc-1"}"#);
    ok(r#"{"type":"get_nis2_report","engagement_id":"abc-1"}"#);
    ok(r#"{"type":"set_nis2_answer","engagement_id":"abc-1","control_id":"x.y","answer":null}"#);

    let long = "a".repeat(129);
    let ans = |note: &str, owner: &str, reason: &str| {
        format!(
            r#"{{"type":"set_nis2_answer","engagement_id":"abc-1","control_id":"x","answer":{{"status":"met","note":"{note}","owner":"{owner}","priority":"low","override_reason":"{reason}","updated_ms":1}}}}"#
        )
    };
    let bad = [
        format!(
            r#"{{"type":"set_nis2_answer","engagement_id":"abc-1","control_id":"{long}","answer":null}}"#
        ),
        r#"{"type":"set_nis2_answer","engagement_id":"abc-1","control_id":"","answer":null}"#
            .to_string(),
        format!(
            r#"{{"type":"get_nis2","engagement_id":"{}"}}"#,
            "a".repeat(65)
        ),
        r#"{"type":"get_nis2","engagement_id":"a b"}"#.to_string(),
        format!(
            r#"{{"type":"get_nis2_report","engagement_id":"{}"}}"#,
            "a".repeat(65)
        ),
        format!(
            r#"{{"type":"set_nis2_answer","engagement_id":"{}","control_id":"x","answer":null}}"#,
            "a".repeat(65)
        ),
        r#"{"type":"get_nis2","engagement_id":""}"#.to_string(),
        ans(&"n".repeat(2001), "o", "r"),
        ans("n", &"o".repeat(121), "r"),
        ans("n", "o", &"r".repeat(501)),
    ];
    for b in &bad {
        assert!(
            parse(b).unwrap().validate().is_err(),
            "{b} should be rejected"
        );
    }
    // Limits count characters, not bytes: 2000 two-byte characters pass.
    parse(&ans(&"é".repeat(2000), &"é".repeat(120), &"é".repeat(500)))
        .unwrap()
        .validate()
        .unwrap();
}
