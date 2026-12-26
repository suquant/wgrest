//! The check, settings, admins, tokens and backup.

use std::net::IpAddr;

use axum::extract::{Path, Request};
use axum::response::Response;

use wgrest_core::code::Code;
use wgrest_core::model::{Change, NewAdmin, NewToken, SettingsEdit};
use wgrest_core::tunnel::IpNet;
use wgrest_core::wire::{
    Answer, BackupAsk, CheckAsk, Do, Document, FixAsk, NewPassword, Read, RestoreAsk, TwoStepOff,
    TwoStepOn,
};

use super::devices::try_change;
use super::problem;
use crate::session::{body, json, large, Caller};

/// The largest sealed backup that is taken.
const BUNDLE: usize = 4 * 1024 * 1024;

/// The check that runs or ran last; none yet is not found.
pub(crate) async fn check(caller: Caller) -> Response {
    let live = async {
        caller.logged()?;
        caller.ask(Do::Read(Read::Live)).await
    };
    match live.await {
        Ok(Answer::Doc(Document::Live(live))) => match live.check {
            Some(check) => json(&check),
            None => problem(Code::NotFound.into()),
        },
        Ok(_) => problem(Code::KeeperAway.into()),
        Err(refused) => refused,
    }
}

/// One message whose body is all it needs.
async fn take<T: serde::de::DeserializeOwned>(
    caller: Caller,
    request: Request,
    act: fn(T) -> Do,
) -> Response {
    let asked = async {
        caller.logged()?;
        body::<T>(request).await
    };
    match asked.await {
        Ok(asked) => caller.run(act(asked)).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn run_check(caller: Caller, request: Request) -> Response {
    take::<CheckAsk>(caller, request, Do::Check).await
}

pub(crate) async fn fix(caller: Caller, request: Request) -> Response {
    take::<FixAsk>(caller, request, Do::Fix).await
}

pub(crate) async fn report(caller: Caller) -> Response {
    caller.run(Do::Read(Read::Report)).await
}

pub(crate) async fn edit(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let etag = caller.if_match()?;
            let edit: SettingsEdit = body(request).await?;
            Ok::<_, Response>(Change::EditSettings { etag, edit })
        }
        .await
    )
}

pub(crate) async fn certificate(caller: Caller, request: Request) -> Response {
    #[cfg(feature = "tls")]
    return crate::acme::route(caller, request).await;
    // A build without TLS has no certificate to get.
    #[cfg(not(feature = "tls"))]
    {
        let _ = (caller, request);
        problem(Code::NotFound.into())
    }
}

/// An answer that ends sessions also ends the streams that run on them.
pub(crate) fn ends_logins(caller: &Caller, response: Response) -> Response {
    if response.status().is_success() {
        caller.app.keeper.end_watches();
    }
    response
}

pub(crate) async fn password(caller: Caller, request: Request) -> Response {
    let asked = async {
        caller.logged()?;
        body::<NewPassword>(request).await
    };
    match asked.await {
        Ok(asked) => {
            let response = caller.run(Do::SetPassword(asked)).await;
            ends_logins(&caller, response)
        }
        Err(refused) => refused,
    }
}

pub(crate) async fn two_step_on(caller: Caller, request: Request) -> Response {
    take::<TwoStepOn>(caller, request, Do::SetTwoStep).await
}

pub(crate) async fn two_step_off(caller: Caller, request: Request) -> Response {
    take::<TwoStepOff>(caller, request, Do::DropTwoStep).await
}

pub(crate) async fn admin_add(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let admin: NewAdmin = body(request).await?;
            Ok::<_, Response>(Change::AddAdmin(admin))
        }
        .await
    )
}

pub(crate) async fn admin_remove(caller: Caller, Path(name): Path<String>) -> Response {
    let response = caller.change(Change::RemoveAdmin(name)).await;
    ends_logins(&caller, response)
}

pub(crate) async fn token_add(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let token: NewToken = body(request).await?;
            Ok::<_, Response>(Change::AddToken(token))
        }
        .await
    )
}

pub(crate) async fn token_remove(caller: Caller, Path(name): Path<String>) -> Response {
    let response = caller.change(Change::RemoveToken(name)).await;
    ends_logins(&caller, response)
}

/// Without HTTPS a listener in the LAN would get the passphrase and the file together: only
/// loopback and the VPN may.
fn private(caller: &Caller) -> Result<(), Response> {
    let inside = &caller.app.config().inside;
    if may_carry(caller.via.https, caller.peer.ip, inside) {
        Ok(())
    } else {
        Err(problem(Code::NeedsHttps.into()))
    }
}

fn may_carry(https: bool, ip: IpAddr, inside: &[IpNet]) -> bool {
    https || ip.is_loopback() || inside.iter().any(|n| n.contains(ip))
}

pub(crate) async fn backup(caller: Caller, request: Request) -> Response {
    let asked = async {
        private(&caller)?;
        caller.logged()?;
        body::<BackupAsk>(request).await
    };
    match asked.await {
        Ok(asked) => caller.run(Do::Backup(asked)).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn restore(caller: Caller, request: Request) -> Response {
    let asked = async {
        private(&caller)?;
        large::<RestoreAsk>(&caller, request, BUNDLE).await
    };
    match asked.await {
        Ok(asked) => {
            let response = caller.run(Do::Restore(asked)).await;
            ends_logins(&caller, response)
        }
        Err(refused) => refused,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::may_carry;

    #[test]
    fn a_backup_over_plain_http_needs_loopback_or_the_vpn() {
        let inside = ["10.86.12.0/24".parse().unwrap()];
        let may = |https, ip: &str| may_carry(https, ip.parse().unwrap(), &inside);
        assert!(may(true, "192.168.1.9"));
        assert!(may(false, "127.0.0.1") && may(false, "::1") && may(false, "10.86.12.4"));
        assert!(!may(false, "192.168.1.9") && !may(false, "203.0.113.9"));
    }
}
