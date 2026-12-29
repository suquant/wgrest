//! What moves: the engines are read in threads of their own, `live` is made from what they
//! said, and a watch is sent its document when it has changed.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use wgrest_core::live::live;
use wgrest_core::model::{Admission, DeviceId, EngineKind, IfName, State};
use wgrest_core::tunnel::{PublicKey, Seen};
use wgrest_core::wire::{
    Answer, Auth, Document, EngineReading, Fault, ForestVpnLive, Hour, Live, Read, Readings, Tier,
    Traffic,
};

use super::change::How;
use super::{Job, Keeper, To};
use crate::seams::UnitName;

/// How often the engines are read while somebody looks, and while nobody does.
const WATCHED: Duration = Duration::from_secs(2);
const ALONE: Duration = Duration::from_secs(10);
/// How often the packets at the ports are counted while nobody looks: that takes a program.
const COUNTED: Duration = Duration::from_secs(60);
/// While messages are all that comes, the watches get their documents this often.
const PUSH: Duration = Duration::from_millis(500);
/// An engine that has not answered for this long while its unit runs is started again.
const HUNG: Duration = Duration::from_secs(30);

pub(super) struct Watch {
    pub to: To,
    pub what: Read,
    /// None for the shell.
    pub auth: Option<Auth>,
    /// The document as it was sent last, without the time it was made.
    pub last: String,
}

/// The last answer of one engine.
struct Answered {
    seen: Option<Seen>,
    /// Time since boot.
    at: Duration,
}

/// The counters of one device.
#[derive(Default)]
struct Counter {
    rx: u64,
    tx: u64,
    at: Duration,
    now: Traffic,
    hours: Vec<Hour>,
}

/// What was read, in memory only.
#[derive(Default)]
pub(super) struct Sight {
    engines: BTreeMap<IfName, Answered>,
    /// The reads that are under way, with the time since boot each began.
    asked: BTreeMap<IfName, Duration>,
    /// Since when an engine gives no answer, how often it was started again, and when it may be.
    silent: BTreeMap<IfName, (Duration, u32, Duration)>,
    counters: BTreeMap<PublicKey, Counter>,
    arrived: BTreeMap<IfName, (u64, u64)>,
    next: Duration,
    /// Time since boot of the next count of packets while nobody looks.
    count: Duration,
}

impl Sight {
    /// Whether this network's engine has said what it carries since then.
    pub fn heard_since(&self, net: &IfName, since: Duration) -> bool {
        let last = self.engines.get(net);
        last.is_some_and(|a| a.seen.is_some() && a.at >= since)
    }

    /// Forgets the networks and devices that are gone.
    fn keep(&mut self, state: &State) {
        let net = |name: &IfName| state.networks.iter().any(|n| &n.name == name);
        self.engines.retain(|name, _| net(name));
        self.silent.retain(|name, _| net(name));
        self.arrived.retain(|name, _| net(name));
        let devices = state.networks.iter().flat_map(|n| &n.devices);
        let keys: BTreeSet<PublicKey> = devices.filter_map(|d| key(&d.admission)).collect();
        self.counters.retain(|key, _| keys.contains(key));
    }
}

fn key(admission: &Admission) -> Option<PublicKey> {
    match admission {
        Admission::Active(k) => Some(k.public),
        Admission::Paused { key, .. } | Admission::Ended { key, .. } => Some(key.public),
        Admission::Waiting(_) => None,
    }
}

impl Keeper {
    /// Asks each engine in a thread of its own, so that one that hangs holds nothing else up.
    pub(super) fn read_engines(&mut self) {
        let now = self.now();
        if now.boot < self.sight.next {
            return;
        }
        let wait = if self.watches.is_empty() {
            ALONE
        } else {
            WATCHED
        };
        self.sight.next = now.boot + wait;
        self.sight.keep(&self.want);
        if !self.watches.is_empty() || now.boot >= self.sight.count {
            self.sight.count = now.boot + COUNTED;
            for (net, count) in self.parts.machine.arrived() {
                let last = self.sight.arrived.entry(net).or_insert((0, 0));
                // A lower count is one that a table loaded since has begun anew.
                if count > 0 && count != last.0 {
                    last.1 = now.wall;
                }
                last.0 = count;
            }
        }
        let nets: Vec<(IfName, EngineKind)> = self
            .want
            .networks
            .iter()
            .filter(|n| !n.stopped)
            .map(|n| (n.name.clone(), n.engine))
            .collect();
        for (name, kind) in nets {
            self.restart_hung(&name, kind);
            if self.sight.asked.contains_key(&name) {
                continue;
            }
            self.sight.asked.insert(name.clone(), now.boot);
            let engine = self.engine(kind);
            self.spawn_in_turn(move || {
                let seen = engine.read(&name);
                Job::Read(name, seen)
            });
        }
    }

    /// An engine of fvpnq that gave no answer, or has not given one for a while: it is not
    /// asked on the thread that owns the state.
    pub(super) fn unheard(&self, net: &IfName, kind: EngineKind) -> bool {
        let late = |at: &Duration| self.now().boot.saturating_sub(*at) > WATCHED;
        kind == EngineKind::Fvpnq
            && (self.sight.silent.contains_key(net) || self.sight.asked.get(net).is_some_and(late))
    }

    fn restart_hung(&mut self, net: &IfName, kind: EngineKind) {
        let now = self.now().boot;
        let answered = self.sight.engines.get(net).map(|a| a.at);
        if kind != EngineKind::Fvpnq {
            return;
        }
        let since = match self.sight.silent.get(net) {
            Some(silent) => silent.0,
            None if self.sight.asked.contains_key(net) => answered.unwrap_or(now),
            None => return,
        };
        let (_, tries, next) =
            self.sight
                .silent
                .entry(net.clone())
                .or_insert((since, 0, Duration::ZERO));
        if now.saturating_sub(since) < HUNG || now < *next {
            return;
        }
        // 1, 2, 4 ... 10 minutes between tries.
        *next = now + Duration::from_secs(60 * (1_u64 << (*tries).min(4)).min(10));
        *tries += 1;
        let unit = UnitName::Network(net.clone());
        if self.parts.supervisor.running(unit.clone()) == Ok(true) {
            if let Err(fault) = self.parts.supervisor.stop(unit) {
                eprintln!("restart {net}: {}", fault.code);
            }
            self.run_routine();
        }
    }

    pub(super) fn was_read(&mut self, net: IfName, seen: Result<Option<Seen>, Fault>) {
        self.sight.asked.remove(&net);
        let now = self.now();
        let Ok(seen) = seen else {
            let since = self.sight.engines.get(&net).map_or(now.boot, |a| a.at);
            let silent = self.sight.silent.entry(net);
            silent.or_insert((since, 0, Duration::ZERO));
            return;
        };
        self.sight.silent.remove(&net);
        let mut moved = Vec::new();
        for peer in seen.iter().flat_map(|s| &s.peers) {
            let counter = self.sight.counters.entry(peer.peer.key).or_default();
            // A lower value is an engine that started anew.
            let added = |now: u64, was: u64| now.checked_sub(was).unwrap_or(now);
            let first = counter.at.is_zero();
            let (down, up) = if first {
                (0, 0)
            } else {
                (added(peer.tx, counter.tx), added(peer.rx, counter.rx))
            };
            let seconds = now.boot.saturating_sub(counter.at).as_secs().max(1);
            counter.now.down = down / seconds;
            counter.now.up = up / seconds;
            if up > 0 {
                counter.now.heard = Some(now.wall);
            }
            counter.now.from = peer.peer.endpoint.map(|e| e.ip());
            (counter.rx, counter.tx, counter.at) = (peer.rx, peer.tx, now.boot);
            let hour = now.wall - now.wall % 3600;
            // Hours that a wrong clock put in the future are nobody's either.
            let day = hour.saturating_sub(23 * 3600)..=hour;
            counter.hours.retain(|h| day.contains(&h.at));
            match counter.hours.last_mut() {
                Some(last) if last.at == hour => {
                    last.down += down;
                    last.up += up;
                }
                _ => counter.hours.push(Hour { at: hour, down, up }),
            }
            counter.now.day = counter.hours.iter().map(|h| h.down + h.up).sum();
            moved.extend(peer.handshake.map(|at| (peer.peer.key, at)));
        }
        self.sight
            .engines
            .insert(net, Answered { seen, at: now.boot });
        self.connected_since_moved(&moved);
    }

    /// A device that connected after the server's address changed has the new one.
    fn connected_since_moved(&mut self, handshakes: &[(PublicKey, u64)]) {
        let seen: Vec<DeviceId> = self
            .want
            .networks
            .iter()
            .flat_map(|n| &n.devices)
            .filter_map(|d| {
                let since = d.old_address.as_ref()?.since;
                let Admission::Active(key) = &d.admission else {
                    return None;
                };
                let after = |(k, at): &(PublicKey, u64)| *k == key.public && *at > since;
                handshakes.iter().any(after).then(|| d.id.clone())
            })
            .collect();
        let retry = self.now().boot >= self.files.end_retry;
        if !seen.is_empty() && self.pending.is_none() && retry {
            let what = wgrest_core::model::Change::NewAddressSeen(seen);
            if let Err(problem) = self.make(what, How::own()) {
                eprintln!("seen {}", problem.code);
                self.files.end_retry = self.now().boot + Duration::from_secs(30);
            }
        }
    }

    pub(super) fn hours(&self, admission: &Admission) -> Vec<Hour> {
        let counter = key(admission).and_then(|key| self.sight.counters.get(&key));
        counter.map(|c| c.hours.clone()).unwrap_or_default()
    }

    fn readings(&self) -> Readings {
        let now = self.now().boot;
        Readings {
            engines: self
                .sight
                .engines
                .iter()
                .map(|(net, a)| {
                    let reading = EngineReading {
                        seen: a.seen.clone(),
                        age: now.saturating_sub(a.at),
                    };
                    (net.clone(), reading)
                })
                .collect(),
            faults: self.faults(),
            traffic: self
                .sight
                .counters
                .iter()
                .map(|(key, c)| (*key, c.now))
                .collect(),
            arrived: self
                .sight
                .arrived
                .iter()
                .filter(|(_, (_, at))| *at > 0)
                .map(|(net, (_, at))| (net.clone(), *at))
                .collect(),
            exits: self.exit_readings(),
            apps: self
                .away
                .apps
                .clone()
                .filter(|_| self.want.server.forestvpn_apps),
            forestvpn: self.away.status.clone().map(|mut status| {
                status.refused_change = self.refused_change();
                status
            }),
            offline: self.away.offline,
        }
    }

    pub(super) fn live(&mut self) -> Live {
        let mut live = live(&self.want, &self.readings(), self.now());
        live.revision = self.revision();
        live.confirm = self.pending.as_ref().map(|p| wgrest_core::wire::Confirm {
            id: p.id,
            until: p.until_wall,
        });
        live.changed = self.changed_files();
        // The engine does not always run, and while it starts it does not know its account yet.
        if let Some(account) = self.away.account.filter(|a| a.linked) {
            let shown = live.forestvpn.get_or_insert(ForestVpnLive {
                linked: true,
                tier: None,
                city: None,
                refused_change: None,
            });
            shown.linked = true;
            let plan = if account.free {
                Tier::Free
            } else {
                Tier::Premium
            };
            shown.tier.get_or_insert(plan);
        }
        live.job = self.web_report.download.clone();
        live.check = self.check.clone();
        live.pair = self.away.pair.clone();
        live.upgrade = self.upgraded();
        live
    }

    /// The document, and what it says without the time it was made.
    pub(super) fn watched_document(&mut self, what: &Read) -> (Answer, String) {
        let answer = match self.document(what) {
            Ok(doc) => Answer::Doc(doc),
            Err(problem) => Answer::Error(problem),
        };
        let mut plain = answer.clone();
        if let Answer::Doc(Document::Live(live)) = &mut plain {
            live.at = 0;
        }
        let plain = serde_json::to_string(&plain).unwrap_or_default();
        (answer, plain)
    }

    /// Sends each watch its document if it has changed; a login that has ended ends the watch in
    /// the same step.
    pub(super) fn push(&mut self) {
        let now = self.now();
        let later = self.asked_only && now.boot < self.pushed + PUSH;
        if !later {
            self.pushed = now.boot;
        }
        // Most watch the same.
        let mut made: Vec<(Read, (Answer, String))> = Vec::new();
        for mut watch in std::mem::take(&mut self.watches) {
            let alive = watch
                .auth
                .as_ref()
                .is_none_or(|auth| self.logins.alive(&self.loaded.state, auth, now));
            if alive && later {
                self.watches.push(watch);
                continue;
            }
            let known = made.iter().find(|(what, _)| *what == watch.what);
            let (answer, plain) = if let Some((_, known)) = known.filter(|_| alive) {
                known.clone()
            } else if alive {
                let new = self.watched_document(&watch.what);
                made.push((watch.what.clone(), new.clone()));
                new
            } else {
                let over = wgrest_core::code::Code::LoginNeeded;
                (Answer::Error(over.into()), String::new())
            };
            let ends = matches!(answer, Answer::Error(_));
            if plain != watch.last || ends {
                self.reply(watch.to, answer);
                watch.last = plain;
            }
            if !ends {
                self.watches.push(watch);
            }
        }
    }
}
