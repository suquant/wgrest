//! The one routine for both engines: read, diff, send, read again.

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::diff::diff;
use wgrest_core::model::IfName;
use wgrest_core::tunnel::{Now, Op, Seen, Tunnel};
use wgrest_core::wire::{Fault, Kind, Step};

use crate::seams::Engine;
use crate::text::stopped;

fn ops(want: &Tunnel, seen: Option<&Seen>, now: Now) -> Vec<Op> {
    match seen {
        Some(seen) => diff(want, seen, now),
        // Nothing there yet: everything, the key first. A diff against an engine that holds
        // nothing, so that a range with two claims is settled the same way.
        None => {
            let first = Op::Key(want.key.clone());
            // Every private key has a public key that is good.
            let Ok(key) = want.key.public() else {
                return vec![first];
            };
            let empty = Seen {
                key,
                port: 0,
                policy: None,
                peers: Vec::new(),
            };
            [first].into_iter().chain(diff(want, &empty, now)).collect()
        }
    }
}

/// Says which step, which network and which device.
fn named(mut fault: Fault, net: &IfName, want: &Tunnel, left: &[Op]) -> Fault {
    let text = |value: String| Value::Text(value);
    fault
        .values
        .insert("step".to_owned(), text("devices".to_owned()));
    fault
        .values
        .insert("name".to_owned(), text(net.to_string()));
    if fault.code == Code::PortTaken {
        fault
            .values
            .insert("port".to_owned(), Value::Number(want.port.into()));
    }
    let device = left.iter().find_map(|op| match op {
        Op::Put(peer) => Some(peer.key),
        Op::Drop(key) => Some(*key),
        _ => None,
    });
    if let Some(key) = device {
        fault
            .values
            .insert("device".to_owned(), text(key.to_string()));
    }
    fault
}

/// Makes the engine match `want`, and looks again to see that it does.
pub fn converge(engine: &dyn Engine, net: &IfName, want: &Tunnel, now: Now) -> Result<(), Fault> {
    let look = || Ok::<_, Fault>(ops(want, engine.read(net)?.as_ref(), now));
    let todo = look()?;
    if todo.is_empty() {
        return Ok(());
    }
    let mut refused = None;
    if let Err(fault) = engine.send(net, &todo) {
        if fault.kind != Kind::Refused {
            return Err(fault);
        }
        // Sent alone, it is the bad one already.
        if todo.len() == 1 {
            return Err(named(fault, net, want, &todo));
        }
        // Those before the refused one are there. What is left goes one by one, so that the bad
        // one is found and the others are not held up by it.
        // A new post-quantum word counts only for devices written after it, and a second look
        // no longer says which those were: then everything goes again.
        let rest = if todo.iter().any(|op| matches!(op, Op::Policy(_))) {
            todo
        } else {
            look()?
        };
        for op in rest {
            if let Err(fault) = engine.send(net, std::slice::from_ref(&op)) {
                if fault.kind != Kind::Refused {
                    return Err(fault);
                }
                refused.get_or_insert((fault, op));
            }
        }
    }
    let seen = engine.read(net)?;
    // Gone between the write and the look, with nothing refused: not ready.
    if seen.is_none() && refused.is_none() {
        return Err(stopped(net));
    }
    let left = ops(want, seen.as_ref(), now);
    if left.is_empty() {
        return Ok(());
    }
    // An engine may also say nothing and leave a device out.
    Err(match refused {
        Some((fault, op)) => named(fault, net, want, &[op]),
        None => {
            let fault = Fault {
                step: Step::Devices,
                network: Some(net.clone()),
                code: Code::NotApplied,
                values: Values::new(),
                kind: Kind::Refused,
            };
            named(fault, net, want, &left)
        }
    })
}

#[cfg(test)]
mod tests;
