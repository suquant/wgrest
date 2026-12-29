use super::*;

/// The words are part of the API: this list changes only by adding.
const WORDS: &str = "bad_request too_large not_found login_needed login_wrong code_needed \
code_wrong slow_down password_again needs_https changed_meanwhile etag_needed change_pending \
engine_missing free_connection_cost account_full last_admin name_in_use confirm_gone key_invalid \
no_network address_needed file_invalid port_missing save_config not_applied keeper_away not_ready name_empty name_taken \
address_taken range_full address_invalid range_invalid range_clash date_past dns_invalid \
port_invalid port_taken changed_on_disk link_gone vpn_only_refused certificate_name \
certificate_port certificate_limit exit_file_invalid exit_file_hooks \
free_used_up free_refused pairing_https download_mismatch download_failed \
download_unlicensed engine_unavailable turned_off_by_host backup_passphrase backup_damaged \
backup_newer disk_full package_owns_routing password_short engine_stopped module_missing \
no_packets no_public_address forwarding_off dropped_by nat_missing address_clash exit_no_answer \
exit_connecting dns_no_answer large_packets_lost server_offline kept_removing route_left_out \
clock_unsure certificate_expiring link_needed exit_limit refused_in_app not_possible_here busy \
page_port_taken confirm_elsewhere page_no_ipv6";

#[test]
fn every_code_has_its_word() {
    let words: Vec<&str> = WORDS.split_whitespace().collect();
    let codes: Vec<&str> = Code::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(codes, words);
    for code in Code::ALL {
        let json = format!("\"{}\"", code.as_str());
        assert_eq!(serde_json::to_string(code).unwrap(), json);
        assert_eq!(serde_json::from_str::<Code>(&json).unwrap(), *code);
        let only_a_reason = matches!(
            code,
            Code::ExitLimit
                | Code::RefusedInApp
                | Code::NotPossibleHere
                | Code::PagePortTaken
                | Code::PageNoIpv6
        );
        assert_eq!(code.status().is_none(), only_a_reason, "{code}");
        assert!(
            code.status().is_none_or(|s| (400..=503).contains(&s)),
            "{code}"
        );
    }
}

#[test]
fn no_other_word_is_a_code() {
    for json in ["\"BadRequest\"", "\"bad_request \"", "\"\"", "1", "null"] {
        assert!(serde_json::from_str::<Code>(json).is_err(), "{json}");
    }
    // It ends web, and the log line is all there is to find it by.
    let said = serde_json::from_str::<Code>("\"new_word\"").unwrap_err();
    assert!(said.to_string().contains("`new_word`"), "{said}");
}

#[test]
fn values_are_plain_json() {
    let values: Values = [
        ("person".to_owned(), Value::Text("Rosa".into())),
        ("retry_in".to_owned(), Value::Number(30)),
    ]
    .into();
    let json = r#"{"person":"Rosa","retry_in":30}"#;
    assert_eq!(serde_json::to_string(&values).unwrap(), json);
    assert_eq!(serde_json::from_str::<Values>(json).unwrap(), values);
}

#[test]
fn every_code_has_a_sentence_and_no_sentence_is_without_a_code() {
    let words: std::collections::BTreeMap<String, String> =
        serde_json::from_str(include_str!("../../../../api/words.json")).unwrap();
    let mut codes: Vec<&str> = Code::ALL.iter().map(|c| c.as_str()).collect();
    codes.sort_unstable();
    assert_eq!(words.keys().map(String::as_str).collect::<Vec<_>>(), codes);
    assert!(words.values().all(|w| w.ends_with(['.', '?'])));
}
