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
