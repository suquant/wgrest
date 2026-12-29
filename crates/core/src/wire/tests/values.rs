//! One value of every message, answer and document.

use super::*;

pub fn messages() -> Vec<Message> {
    let via = Via {
        ip: Some([203, 0, 113, 9].into()),
        https: true,
        connection: 3,
        host: Some("vpn.example.net".parse().unwrap()),
    };
    let pw = || secret("hunter2");
    let two_step = TwoStepOn {
        secret: "JBSWY3DPEHPK3PXP".parse().unwrap(),
        code: pw(),
    };
    let acts = vec![
        Do::Hello,
        Do::Login(Login {
            name: "June".into(),
            password: pw(),
            code: None,
        }),
        Do::Logout,
        Do::Page(PageAsk { cookie: pw() }),
        Do::LinkOpen(LinkCode { code: pw() }),
        Do::LinkUse(LinkUse {
            code: pw(),
            public_key: key(),
        }),
        Do::LinkWatch(LinkWatch { watch: pw() }),
        Do::Welcome(Welcome {
            code: pw(),
            name: name("June"),
            password: pw(),
            two_step: Some(two_step.clone()),
        }),
        Do::Watch(Read::Live),
        Do::Unwatch(Unwatch { id: 4 }),
        Do::Read(Read::State),
        Do::Read(Read::NetworkFile(net())),
        Do::Read(Read::Files),
        Do::Read(Read::File(net())),
        Do::Read(Read::Log),
        Do::Read(Read::Engine),
        Do::Read(Read::Traffic(id())),
        Do::Read(Read::Locations),
        Do::Read(Read::Report),
        Do::Read(Read::DeviceFile {
            device: id(),
            client: ClientKind::Fvpnq,
        }),
        Do::Change(ChangeAsk {
            change: Change::Pause(Who::Device(id())),
            confirm_now: false,
        }),
        Do::SetPassword(NewPassword {
            current: pw(),
            new: pw(),
        }),
        Do::SetTwoStep(two_step),
        Do::DropTwoStep(TwoStepOff { code: pw() }),
        Do::Adopt(AdoptAsk {
            file: net(),
            seen_commands: vec!["PostUp = x".into()],
            confirm_now: false,
        }),
        Do::Apply(FileSeen {
            file: net(),
            seen: Hash([1; 32]),
            confirm_now: false,
        }),
        Do::Confirm(ConfirmAsk { id: 2 }),
        Do::Check(CheckAsk { device: Some(id()) }),
        Do::Fix(FixAsk {
            step: FixStep::OtherFirewalls,
        }),
        Do::Backup(BackupAsk {
            passphrase: Some(pw()),
        }),
        Do::Restore(RestoreAsk {
            passphrase: Some(pw()),
            file: pw(),
            confirm_now: false,
        }),
        Do::AdminLink(Some(name("June"))),
        Do::EngineInstall,
        Do::EngineRemove,
        Do::Forestvpn(ForestVpnAsk::Pair),
        Do::Forestvpn(ForestVpnAsk::PairEnd),
        Do::Forestvpn(ForestVpnAsk::Link(pw())),
        Do::Forestvpn(ForestVpnAsk::Unlink),
        Do::Change(ChangeAsk {
            change: Change::ForestVpnApps {
                on: true,
                spend_connection: true,
            },
            confirm_now: false,
        }),
        Do::Metrics,
        Do::WebReport(WebReport {
            certificate: Some(CertificateState {
                fingerprint: "AB:CD".into(),
                until: 5,
            }),
            newer_version: Some("3.0.1".into()),
            download: None,
        }),
        Do::PresetPassword(PresetAsk {
            name: name("June"),
            password: pw(),
        }),
    ];
    let mut messages: Vec<Message> = (1..)
        .zip(acts)
        .map(|(id, act)| Message {
            id,
            via: None,
            auth: None,
            act,
        })
        .collect();
    if let Some(first) = messages.first_mut() {
        first.via = Some(via);
        first.auth = Some(Auth::Session(pw()));
    }
    if let Some(second) = messages.get_mut(1) {
        second.auth = Some(Auth::Token(pw()));
    }
    messages
}

fn device_doc(admission: AdmissionDoc) -> DeviceDoc {
    DeviceDoc {
        id: id(),
        etag: Revision([2; 8]),
        network: net(),
        name: name("Rosa phone"),
        person: Some(name("Rosa")),
        note: None,
        access: Access::Everything,
        dns: DeviceDns::Auto,
        exit: ExitRef::Direct,
        ends: None,
        admission,
        address4: Some([10, 86, 12, 2].into()),
        address6: Some("fd4c:91e2:77a0::2".parse().unwrap()),
        site_lan: vec![],
    }
}

fn server_doc() -> ServerDoc {
    ServerDoc {
        etag: Revision([3; 8]),
        address: Some("vpn.example.net".parse().unwrap()),
        listen: "[::]:443".into(),
        reachable: Reachable::Anywhere,
        certificate: Certificate::Own,
        served: None,
        dns: ServerDns::Address([9, 9, 9, 9].into()),
        ipv6: true,
        no_ipv6: false,
        new_device_exit: ExitRef::Direct,
        hide_forestvpn: false,
        other_firewalls: OtherFirewalls::Ask,
        leaves_from: None,
        lan_address: Some([192, 168, 1, 2].into()),
        container: false,
        openwrt: false,
        security_notice: false,
        version: "3.0.0".into(),
        installed: 1,
        newer_version: None,
        host: HostFile::default(),
    }
}

fn network_doc() -> NetworkDoc {
    NetworkDoc {
        name: net(),
        etag: Revision([4; 8]),
        title: None,
        public_key: key(),
        port: 51820,
        address4: "10.86.12.1/24".parse().unwrap(),
        address6: None,
        mtu: 1416,
        lan: LanMode::Nat,
        engine: EngineKind::Wireguard,
        stopped: false,
    }
}

fn exit_doc() -> ExitDoc {
    ExitDoc {
        id: ExitId::ForestVpn,
        etag: Revision([5; 8]),
        name: None,
        when_down: WhenDown::Block,
        location: Some("smart".parse().unwrap()),
        resolver: [100, 64, 0, 53].into(),
        ipv6: true,
    }
}

fn problem() -> Problem {
    Problem {
        code: Code::NameTaken,
        field: Some("name".into()),
        values: [("person".to_owned(), crate::code::Value::Text("Rosa".into()))].into(),
    }
}

fn found() -> FoundDoc {
    FoundDoc {
        file: net(),
        ours: true,
        devices: vec!["Rosa phone".into()],
        unnamed: 0,
        commands: vec![],
        edits: vec![Edit {
            kind: EditKind::DeviceAdded,
            name: Some("TV".into()),
        }],
        broken: Some(BrokenFile {
            file: "wg0.conf".into(),
            line: 4,
            code: Code::FileInvalid,
        }),
        seen: Some(Hash([6; 32])),
    }
}

fn live() -> Live {
    let states = [
        DeviceState::Online,
        DeviceState::LastSeen,
        DeviceState::NeverConnected,
        DeviceState::Paused,
        DeviceState::Ended,
        DeviceState::NoInternet {
            reason: Code::ExitNoAnswer,
            values: Default::default(),
        },
    ];
    let exits = [
        ExitState::Open { since: 1 },
        ExitState::Connecting,
        ExitState::NoAnswer { since: 2 },
        ExitState::UsedUp { until: Some(3) },
        ExitState::Refused {
            code: "cp.internal".into(),
            until: None,
        },
        ExitState::Off,
    ];
    let devices = states.into_iter().enumerate().map(|(n, state)| {
        let device = LiveDevice {
            state,
            handshake: None,
            from: None,
            down: 0,
            up: 0,
            day: 0,
            quantum: n == 0,
        };
        (format!("aaaaaaa{n}").parse().unwrap(), device)
    });
    let exits = exits.into_iter().enumerate().map(|(n, state)| {
        (
            ExitId::File(ExitNumber::new(7101 + n as u16).unwrap()),
            state,
        )
    });
    let results = [
        CheckResult::Running,
        CheckResult::Fine {
            values: Default::default(),
        },
        CheckResult::Broken {
            code: Code::ForwardingOff,
            values: Default::default(),
        },
        CheckResult::Warn {
            code: Code::LargePacketsLost,
            values: Default::default(),
        },
        CheckResult::NotTested,
        CheckResult::NotReached,
    ];
    let names = [
        CheckName::Device,
        CheckName::Engine,
        CheckName::Port,
        CheckName::Forwarding,
        CheckName::OtherFirewalls,
        CheckName::Nat,
        CheckName::AddressClash,
        CheckName::Exit,
        CheckName::Dns,
        CheckName::LargePackets,
        CheckName::Clock,
        CheckName::Apps,
    ];
    let steps = names
        .into_iter()
        .zip(results.into_iter().cycle())
        .map(|(step, result)| CheckStep {
            step,
            exit: None,
            result,
        })
        .collect();
    let at = |step| FaultDoc {
        step,
        network: None,
        code: Code::NotReady,
        values: Default::default(),
        since: 1,
        retry_at: Some(2),
    };
    let faults = [
        Step::Guard,
        Step::Policy,
        Step::Link,
        Step::Address,
        Step::Devices,
        Step::Routes,
        Step::OtherFirewalls,
        Step::Forwarding,
        Step::Save,
        Step::Exit,
        Step::Listen,
        Step::Clock,
    ];
    Live {
        revision: Revision([7; 8]),
        at: 9,
        faults: faults.into_iter().map(at).collect(),
        devices: devices.collect(),
        exits: exits.collect(),
        apps: Some(apps()),
        forestvpn: Some(ForestVpnLive {
            linked: true,
            tier: Some(Tier::Premium),
            city: Some("London".into()),
            refused_change: Some(RefusedChange {
                location: "de-fra".parse().unwrap(),
                code: "cp.quota_exceeded".into(),
                again: None,
            }),
        }),
        arrived: [(net(), 8)].into(),
        confirm: Some(Confirm { id: 1, until: 2 }),
        changed: vec![ChangedFile {
            file: net(),
            at: 3,
            edits: vec![],
            broken: None,
        }],
        old_address: vec![id()],
        check: Some(Check {
            at: 4,
            running: true,
            passive: false,
            steps,
        }),
        job: Some(Job {
            kind: JobKind::Download,
            done: 3,
            total: 6,
            failed: Some(Code::DownloadFailed.into()),
        }),
        pair: Some(pair()),
        upgrade: Some(Upgrade {
            from: "3.0.0".into(),
            to: "3.0.1".into(),
            kept: false,
            at: 5,
        }),
    }
}

fn apps() -> AppsLive {
    AppsLive {
        state: AppsState::Refused,
        reason: Some(Code::ExitLimit),
        using: 0,
        since: None,
        name: Some("attic-server".into()),
    }
}

pub fn pair() -> Pair {
    Pair {
        code: secret("ABCD-EFGH"),
        open: "https://example.net/pair".into(),
        until: 6,
    }
}

pub fn documents() -> Vec<Document> {
    let admissions = [
        AdmissionDoc::Active { public_key: key() },
        AdmissionDoc::Paused {
            public_key: key(),
            since: 1,
        },
        AdmissionDoc::Ended {
            public_key: key(),
            since: 2,
        },
        AdmissionDoc::Waiting { link_until: None },
    ];
    let actions = [
        LogAction::DeviceAdded,
        LogAction::DeviceEdited,
        LogAction::DevicePaused,
        LogAction::DeviceResumed,
        LogAction::DeviceRemoved,
        LogAction::DeviceReplaced,
        LogAction::LinkUsed,
        LogAction::LinkChanged,
        LogAction::DeviceEnded,
        LogAction::NetworkChanged,
        LogAction::FileDecided,
        LogAction::ExitChanged,
        LogAction::SettingsChanged,
        LogAction::LoginChanged,
        LogAction::AdminChanged,
        LogAction::TokenChanged,
        LogAction::Restored,
        LogAction::BackedUp,
        LogAction::EngineChanged,
        LogAction::Upgraded,
    ];
    let log = actions
        .into_iter()
        .map(|action| LogEntry {
            at: 1,
            admin: "June".into(),
            action,
            device: Some(id()),
            subject: None,
        })
        .collect();
    vec![
        Document::State(Box::new(StateDoc {
            revision: Revision([1; 8]),
            server: server_doc(),
            admins: vec![AdminDoc {
                name: name("June"),
                two_step: true,
                invited: false,
            }],
            tokens: vec![TokenDoc {
                name: name("prom"),
                kind: TokenKind::Metrics,
                made: 2,
            }],
            networks: vec![network_doc()],
            devices: admissions.into_iter().map(device_doc).collect(),
            exits: vec![exit_doc()],
            apps: AppsFacts {
                possible: true,
                on: false,
                host_name: "attic-server".into(),
            },
        })),
        Document::Live(Box::new(live())),
        Document::NetworkFile("[Interface]\n".into()),
        Document::Files(vec![found()]),
        Document::File(Box::new(found())),
        Document::Log(log),
        Document::Engine(EngineDoc {
            publisher: "ForestVPN".into(),
            licence: "You may use this program free of charge. Made up for the tests.".into(),
            contacts: vec![],
            url: None,
            version: None,
            size: None,
            sha256: Some(Hash([8; 32])),
            installed: None,
            downloads: false,
            available: true,
        }),
        Document::Traffic(vec![Hour {
            at: 3600,
            down: 1,
            up: 2,
        }]),
        Document::Locations(vec![LocationDoc {
            id: "de-fra".parse().unwrap(),
            city: "Frankfurt".into(),
            country: "Germany".into(),
            min_tier: Tier::Free,
            locked: false,
        }]),
        Document::Report("engine: fine".into()),
        Document::DeviceFile(DeviceFile {
            file: secret(KEY_GAP),
        }),
    ]
}

pub fn replies() -> Vec<Reply> {
    let file = || DeviceFile {
        file: secret(KEY_GAP),
    };
    let written = |object| {
        Answer::Written(Box::new(Written {
            revision: Revision([1; 8]),
            confirm: None,
            faults: vec![],
            object,
        }))
    };
    let answers = vec![
        Answer::Hello(Hello {
            version: "3.0.0".into(),
            build: "x86_64-unknown-linux-musl".into(),
            max_line: MAX_LINE as u64,
            certificate: Certificate::Own,
        }),
        Answer::Session(Session {
            session: secret("s"),
            cookie: secret("c"),
            until: 1,
        }),
        Answer::Page(true),
        Answer::Link(LinkInfo {
            kind: LinkKind::Device,
            name: Some("Rosa phone".into()),
            until: 2,
        }),
        Answer::Link(LinkInfo {
            kind: LinkKind::Welcome,
            name: None,
            until: 2,
        }),
        Answer::Link(LinkInfo {
            kind: LinkKind::Password,
            name: None,
            until: 2,
        }),
        Answer::LinkUsed(LinkUsed {
            file: file(),
            watch: secret("w"),
        }),
        Answer::LinkState(LinkState::Waiting),
        Answer::LinkState(LinkState::Online),
        Answer::LinkState(LinkState::NoInternet),
        Answer::Doc(Document::Report("ok".into())),
        written(None),
        written(Some(WrittenObject::Device {
            device: Box::new(device_doc(AdmissionDoc::Active { public_key: key() })),
            file: Some(file().file),
            link: None,
            new_code_needed: false,
        })),
        written(Some(WrittenObject::Network(Box::new(network_doc())))),
        written(Some(WrittenObject::Exit {
            exit: exit_doc(),
            notes: vec![Code::ExitFileHooks.into()],
        })),
        written(Some(WrittenObject::Server(Box::new(server_doc())))),
        written(Some(WrittenObject::Admin {
            name: name("June"),
            link: secret("l"),
        })),
        written(Some(WrittenObject::Token {
            name: name("ci"),
            token: secret("wgr_x"),
        })),
        written(Some(WrittenObject::Apps(None))),
        written(Some(WrittenObject::Apps(Some(apps())))),
        written(Some(WrittenObject::Restored {
            devices: 9,
            address: None,
            left_out: vec!["PostUp".into()],
        })),
        written(Some(WrittenObject::Apps(Some(AppsLive {
            state: AppsState::Connecting,
            reason: None,
            using: 0,
            since: None,
            ..apps()
        })))),
        written(Some(WrittenObject::Apps(Some(AppsLive {
            state: AppsState::Waiting,
            reason: None,
            using: 0,
            since: None,
            ..apps()
        })))),
        written(Some(WrittenObject::Apps(Some(AppsLive {
            state: AppsState::On,
            reason: None,
            using: 2,
            since: None,
            ..apps()
        })))),
        written(Some(WrittenObject::Apps(Some(AppsLive {
            state: AppsState::NoAnswer,
            reason: None,
            using: 0,
            since: Some(7),
            ..apps()
        })))),
        written(Some(WrittenObject::Apps(Some(AppsLive {
            state: AppsState::Unlinked,
            reason: None,
            using: 0,
            since: None,
            ..apps()
        })))),
        Answer::Check(Box::new(Check {
            at: 1,
            running: true,
            passive: false,
            steps: Vec::new(),
        })),
        Answer::Backup(secret("{}")),
        Answer::Metrics("wgrest_up 1\n".into()),
        Answer::Pairing(pair()),
        Answer::Done,
        Answer::Listen(Listen {
            sockets: vec!["[::]:443".parse().unwrap()],
            names: vec!["vpn.example.net".parse().unwrap()],
            certificate: Certificate::Own,
            inside: vec!["10.86.12.0/24".parse().unwrap()],
            security_notice: true,
        }),
        Answer::Stop,
        Answer::Error(problem()),
        Answer::Error(Code::LoginNeeded.into()),
        Answer::Choose(secret("c")),
    ];
    (0..)
        .zip(answers)
        .map(|(id, reply)| Reply { id, reply })
        .collect()
}
