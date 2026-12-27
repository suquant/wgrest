//! Who may log in: preset passwords, and the last one who can.

use super::writes::{password, refused, setup};
use super::*;

#[test]
fn a_preset_password_is_replaced_until_somebody_has_chosen_their_own() {
    let raw = bundle(&[("wireguard/wg0.conf", &wg0())]);
    let mut state = conf::state(&raw).0;
    state.admins.clear();
    let preset = |name: &str, until| Change::PresetAdmin {
        name: name.parse().unwrap(),
        password: password(),
        until,
    };
    let first = change(&state, &preset("host", NOW + 10), &ctx()).unwrap();
    let second = change(&first, &preset("june", NOW + 20), &ctx()).unwrap();
    assert_eq!(second.admins.len(), 1);
    assert_eq!(second.admins[0].name.as_str(), "june");
    let renewed =
        matches!(second.admins[0].login, AdminLogin::Preset { until, .. } if until == NOW + 20);
    assert!(renewed, "{:?}", second.admins);
    // A login with it that stopped before a password was chosen has left only a link.
    let mut stopped = second.clone();
    stopped.admins[0].login = AdminLogin::Invited(setup(1));
    let again = change(&stopped, &preset("june", NOW + 20), &ctx()).unwrap();
    assert_eq!(again, second);
    let mut chosen = stopped;
    chosen.admins.push(Admin {
        name: "rosa".parse().unwrap(),
        login: AdminLogin::Active {
            password: password(),
            two_step: None,
            reset: None,
        },
    });
    assert_eq!(
        change(&chosen, &preset("host", NOW + 30), &ctx()).unwrap(),
        chosen
    );
}

#[test]
fn who_can_log_in_is_not_removed_while_the_others_are_only_invited() {
    let (raw, before) = two();
    let mut state = before.clone();
    state.admins = vec![Admin {
        name: "rosa".parse().unwrap(),
        login: AdminLogin::Active {
            password: password(),
            two_step: None,
            reset: None,
        },
    }];
    let mut invited = state.clone();
    let june = Admin {
        name: "june".parse().unwrap(),
        login: AdminLogin::Invited(setup(1)),
    };
    invited.admins.push(june.clone());
    let remove = |name: &str| Change::RemoveAdmin(name.into());
    assert_eq!(refused(&invited, &remove("rosa")), Code::LastAdmin);
    assert_eq!(change(&invited, &remove("june"), &ctx()).unwrap(), state);

    // Where nobody has a password, as in a file made by hand, a preset one takes the place of all.
    let eve = Admin {
        name: "eve".parse().unwrap(),
        login: AdminLogin::Invited(setup(2)),
    };
    let mut nobody = state.clone();
    nobody.admins = vec![june, eve];
    let what = Change::EditSettings {
        etag: Etag::Any,
        edit: SettingsEdit::default(),
    };
    let raw = write(&raw, &before, &nobody, &what).unwrap();
    assert_eq!(conf::state(&raw).0, nobody);
    let preset = Change::PresetAdmin {
        name: "eve".parse().unwrap(),
        password: password(),
        until: NOW + 10,
    };
    let (_, state) = apply(&raw, &nobody, &preset);
    assert_eq!(state.admins.len(), 1);
    assert!(matches!(state.admins[0].login, AdminLogin::Preset { .. }));
}
