use super::*;
use crate::tunnel::SecretKey;

fn key() -> String {
    SecretKey::new([7; 32]).public().unwrap().to_string()
}

#[track_caller]
fn pinned<T>(value: &T, json: &str)
where
    T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), json);
    assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
}

fn refused<T: serde::de::DeserializeOwned + std::fmt::Debug>(json: &str) {
    assert!(serde_json::from_str::<T>(json).is_err(), "{json}");
}

#[test]
fn checked_text_refuses_what_breaks_a_file_or_a_path() {
    for bad in ["\"\"", "\"  \"", "\"a\\nPostUp = x\""] {
        refused::<Name>(bad);
    }
    refused::<Name>(&format!("\"{}\"", "a".repeat(201)));
    // They turn the text around them round, or are no part of an address.
    for bad in ["a\u{202e}b", "\u{2066}a", "a\u{2028}b", ".", " .. "] {
        assert!(bad.parse::<Name>().is_err(), "{bad:?}");
    }
    for good in ["\u{5d0}\u{5d1} 1", "...", "a/b", "<b>&amp;"] {
        assert!(good.parse::<Name>().is_ok(), "{good:?}");
    }
    for bad in ["", ".", "..", "a/b", "-x", "abcdefghijklmnop", "a b"] {
        assert!(bad.parse::<IfName>().is_err(), "{bad}");
    }
    assert!("wg0".parse::<IfName>().is_ok());
    assert!("k7m2q9x4".parse::<DeviceId>().is_ok());
    for bad in ["k7m2q9x", "K7M2Q9X4", "k7m2q9x/"] {
        assert!(bad.parse::<DeviceId>().is_err(), "{bad}");
    }
    for good in ["vpn.example.net", "203.0.113.2", "fd00::1"] {
        assert!(good.parse::<HostName>().is_ok(), "{good}");
    }
    for bad in ["", "a b", "a..b", "-a.net", "x:51820", "a/b"] {
        assert!(bad.parse::<HostName>().is_err(), "{bad}");
    }
}

#[test]
fn exits_revisions_and_secrets() {
    pinned(&ExitRef::Direct, r#""direct""#);
    pinned(&ExitRef::Via(ExitId::ForestVpn), r#""forestvpn""#);
    let file = ExitId::File(ExitNumber::new(7101).unwrap());
    pinned(&ExitRef::Via(file), r#""7101""#);
    for bad in [r#""7100""#, r#""8000""#, r#""+7101""#, r#""Direct""#] {
        refused::<ExitRef>(bad);
    }
    pinned(&Etag::Any, r#""*""#);
    pinned(&Etag::Is(Revision([0xab; 8])), r#""abababababababab""#);
    refused::<Revision>(r#""ABABABABABABABAB""#);
    refused::<Hash>(r#""ab""#);
    pinned(&Secret::new("hunter2".into()), r#""hunter2""#);
    assert_eq!(format!("{:?}", Secret::new("hunter2".into())), "<hidden>");
    let codes: TwoStep = "JBSWY3DPEHPK3PXP".parse().unwrap();
    assert_eq!(format!("{codes:?}"), "<hidden>");
}

#[test]
fn a_stored_password_reads_back() {
    let hash = PasswordHash {
        rounds: 600_000,
        salt: [1; 16],
        hash: [2; 32],
    };
    let line = hash.to_stored();
    let expected = format!(
        "pbkdf2-sha256$600000${}${}",
        "01".repeat(16),
        "02".repeat(32)
    );
    assert_eq!(line, expected);
    assert_eq!(line.parse::<PasswordHash>().unwrap(), hash);
    assert_eq!(format!("{hash:?}"), "<hidden>");
    for bad in [
        line.replace("600000", "1"),
        // One login would take hours, and every other one waits for it.
        line.replace("600000", "4000000000"),
        format!("{line}$x"),
        line.replace("sha256", "md5"),
    ] {
        assert!(bad.parse::<PasswordHash>().is_err(), "{bad}");
    }
}

#[test]
fn a_new_device_has_a_key_or_a_link_never_both() {
    let name: Name = "Rosa phone".parse().unwrap();
    let device = NewDevice {
        name,
        network: None,
        person: None,
        note: None,
        access: Access::Everything,
        dns: DeviceDns::Auto,
        exit: None,
        ends: None,
        site_lan: vec![],
        key: KeyOrLink::Link,
    };
    pinned(
        &Change::AddDevice(device),
        r#"{"add_device":{"name":"Rosa phone","network":null,"person":null,"note":null,"access":"everything","dns":"auto","exit":null,"ends":null,"site_lan":[],"link":true}}"#,
    );
    let key = key();
    let with_key: NewDevice =
        serde_json::from_str(&format!(r#"{{"name":"a","public_key":"{key}"}}"#)).unwrap();
    assert!(matches!(with_key.key, KeyOrLink::Key(k) if k.to_string() == key));
    refused::<NewDevice>(r#"{"name":"a"}"#);
    refused::<NewDevice>(&format!(
        r#"{{"name":"a","public_key":"{key}","link":true}}"#
    ));
}

#[test]
fn an_edit_tells_absent_from_null() {
    let edit: DeviceEdit = serde_json::from_str(r#"{"person":null,"ends":5}"#).unwrap();
    assert_eq!(
        (edit.person.clone(), edit.ends, edit.note.clone()),
        (Some(None), Some(Some(5)), None)
    );
    pinned(&edit, r#"{"person":null,"ends":5}"#);
    pinned(&NetworkEdit::default(), "{}");
    refused::<DeviceEdit>(r#"{"nmae":"x"}"#);
    refused::<DeviceEdit>(r#"{"name":null}"#);
    refused::<SettingsEdit>(r#"{"engine_seq":0}"#);
}

#[test]
fn every_change_a_message_may_carry() {
    let id: DeviceId = "k7m2q9x4".parse().unwrap();
    let net: IfName = "wg0".parse().unwrap();
    let exit = ExitId::File(ExitNumber::new(7101).unwrap());
    let name: Name = "June".parse().unwrap();
    let etag = Etag::Any;
    let table: Vec<(Change, String)> = vec![
        (
            Change::EditDevice { id: id.clone(), etag, edit: DeviceEdit::default() },
            r#"{"edit_device":{"id":"k7m2q9x4","etag":"*","edit":{}}}"#.into(),
        ),
        (Change::Pause(Who::Device(id.clone())), r#"{"pause":{"device":"k7m2q9x4"}}"#.into()),
        (Change::Resume(Who::Person("Rosa".into())), r#"{"resume":{"person":"Rosa"}}"#.into()),
        (Change::Remove(Who::Device(id.clone())), r#"{"remove":{"device":"k7m2q9x4"}}"#.into()),
        (
            Change::Replace { id: id.clone(), key: KeyOrLink::Link },
            r#"{"replace":{"id":"k7m2q9x4","key":{"link":true}}}"#.into(),
        ),
        (Change::NewLink(id.clone()), r#"{"new_link":"k7m2q9x4"}"#.into()),
        (Change::CancelLink(id.clone()), r#"{"cancel_link":"k7m2q9x4"}"#.into()),
        (
            Change::AddNetwork(NewNetwork::default()),
            r#"{"add_network":{"title":null,"port":null,"range":null,"mtu":null,"lan":"nat","engine":"wireguard"}}"#.into(),
        ),
        (
            Change::EditNetwork { name: net.clone(), etag, edit: NetworkEdit::default() },
            r#"{"edit_network":{"name":"wg0","etag":"*","edit":{}}}"#.into(),
        ),
        (Change::RemoveNetwork(net.clone()), r#"{"remove_network":"wg0"}"#.into()),
        (Change::Stop(net.clone()), r#"{"stop":"wg0"}"#.into()),
        (Change::Start(net), r#"{"start":"wg0"}"#.into()),
        (
            Change::AddExit(NewExit::ForestVpn(NewForestVpnExit {
                location: "smart".parse().unwrap(),
                when_down: WhenDown::Block,
                devices: vec![id.clone()],
                spend_connection: true,
            })),
            r#"{"add_exit":{"forestvpn":{"location":"smart","when_down":"block","devices":["k7m2q9x4"],"spend_connection":true}}}"#.into(),
        ),
        (
            Change::AddExit(NewExit::File(NewFileExit {
                name: name.clone(),
                file: Secret::new("[Interface]".into()),
                when_down: WhenDown::Direct,
                devices: vec![],
            })),
            r#"{"add_exit":{"file":{"name":"June","file":"[Interface]","when_down":"direct","devices":[]}}}"#.into(),
        ),
        (
            Change::EditExit { id: exit, etag, edit: ExitEdit::default() },
            r#"{"edit_exit":{"id":"7101","etag":"*","edit":{"spend_connection":false}}}"#.into(),
        ),
        (Change::RemoveExit(exit), r#"{"remove_exit":"7101"}"#.into()),
        (
            Change::EditSettings { etag, edit: SettingsEdit::default() },
            r#"{"edit_settings":{"etag":"*","edit":{}}}"#.into(),
        ),
        (
            Change::ForestVpnApps { on: true, spend_connection: false },
            r#"{"forestvpn_apps":{"on":true,"spend_connection":false}}"#.into(),
        ),
        (Change::AddAdmin(NewAdmin { name: name.clone() }), r#"{"add_admin":{"name":"June"}}"#.into()),
        (Change::RemoveAdmin("June".into()), r#"{"remove_admin":"June"}"#.into()),
        (
            Change::AddToken(NewToken { name, kind: TokenKind::Metrics }),
            r#"{"add_token":{"name":"June","kind":"metrics"}}"#.into(),
        ),
        (Change::RemoveToken("June".into()), r#"{"remove_token":"June"}"#.into()),
    ];
    for (change, json) in &table {
        pinned(change, json);
    }
}

#[test]
fn no_message_carries_what_only_the_keeper_makes() {
    for name in [
        "use_link",
        "end",
        "adopt",
        "set_password",
        "set_two_step",
        "apply",
        "undo",
        "restore",
        "admin_link",
        "welcome",
        "preset_admin",
        "new_address_seen",
        "engine_seq",
    ] {
        refused::<Change>(&format!(r#"{{"{name}":[]}}"#));
    }
}

#[test]
fn settings_values() {
    pinned(
        &Access::Custom(vec!["10.0.0.0/8".parse().unwrap()]),
        r#"{"custom":["10.0.0.0/8"]}"#,
    );
    pinned(&Access::Lan, r#""lan""#);
    pinned(&DeviceDns::Server, r#""server""#);
    pinned(
        &DeviceDns::Address([9, 9, 9, 9].into()),
        r#"{"address":"9.9.9.9"}"#,
    );
    pinned(&ServerDns::Server, r#""server""#);
    pinned(&Certificate::Own, r#""own""#);
    let host: HostName = "vpn.example.net".parse().unwrap();
    pinned(
        &Certificate::LetsEncrypt(host.clone()),
        r#"{"lets_encrypt":"vpn.example.net"}"#,
    );
    pinned(&Certificate::Off(host), r#"{"off":"vpn.example.net"}"#);
    pinned(
        &Certificate::proxy("dash.example.net 172.20.0.5").unwrap(),
        r#"{"proxy":{"name":"dash.example.net","from":"172.20.0.5/32"}}"#,
    );
    pinned(&Reachable::Vpn, r#""vpn""#);
    pinned(&EngineKind::Fvpnq, r#""fvpnq""#);
    pinned(&LanMode::Routed, r#""routed""#);
}

#[test]
fn a_bundle_keeps_what_it_does_not_know_and_refuses_what_it_must() {
    let json = r#"{"format":1,"wgrest":"3.0.0","made":1798102800,"files":{"wireguard/wg0.conf":"a","wgrest.conf":"b","exits/7101.conf":"c","uci/network":"d"},"later":{"x":1}}"#;
    let bundle: Bundle = serde_json::from_str(json).unwrap();
    assert_eq!(bundle.files.len(), 4);
    assert_eq!(bundle.rest.len(), 1);
    let again: Bundle = serde_json::from_str(&serde_json::to_string(&bundle).unwrap()).unwrap();
    assert_eq!(again, bundle);
    assert!(!format!("{bundle:?}").contains("\"a\""));
    for name in [
        "../x",
        "wireguard/../x.conf",
        "wireguard/.conf",
        "exits/1.conf",
        "uci/dhcp",
    ] {
        refused::<BundleFile>(&format!("\"{name}\""));
    }
    refused::<Bundle>(&json.replace("\"format\":1", "\"format\":2"));
}

#[test]
fn a_proxy_is_a_name_and_a_range_that_does_not_take_in_the_internet() {
    let from = |words: &str| match Certificate::proxy(words) {
        Ok(Certificate::Proxy { from, .. }) => Ok(from.to_string()),
        Ok(other) => panic!("{other:?}"),
        Err(e) => Err(e),
    };
    for (words, range) in [
        ("d.example.net 172.20.0.5", "172.20.0.5/32"),
        ("d.example.net  172.20.0.0/16", "172.20.0.0/16"),
        ("192.0.2.1 10.0.0.0/8", "10.0.0.0/8"),
        ("d.example.net fd00::5", "fd00::5/128"),
        ("d.example.net fd00::/32", "fd00::/32"),
    ] {
        assert_eq!(from(words).as_deref(), Ok(range), "{words}");
    }
    for words in [
        "d.example.net 0.0.0.0/0",
        "d.example.net 10.0.0.0/7",
        "d.example.net ::/0",
        "d.example.net fd00::/31",
        "d.example.net 172.20.0.5/33",
        "d.example.net proxy",
        "d.example.net",
        "d.example.net 172.20.0.5 172.20.0.6",
    ] {
        assert_eq!(from(words), Err(Code::RangeInvalid), "{words}");
    }
    assert_eq!(from("-x 172.20.0.5"), Err(Code::AddressInvalid));
}
