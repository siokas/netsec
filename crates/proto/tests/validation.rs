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
