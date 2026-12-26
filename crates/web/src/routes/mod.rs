//! Every route of the API. This file only says which handler answers what; the handlers are in
//! the files beside it.

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::Router;

use wgrest_core::code::Code;
use wgrest_core::wire::Problem;

use crate::server::App;
use crate::session::json;

mod devices;
mod documents;
pub(crate) mod exits;
mod networks;
mod public;
mod settings;

/// The answer to what is not done, with the status of its code.
pub(crate) fn problem(problem: Problem) -> Response {
    let status = problem
        .code
        .status()
        .and_then(|s| StatusCode::from_u16(s).ok());
    (
        status.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        json(&problem),
    )
        .into_response()
}

pub(crate) fn refuse(code: Code, field: &str) -> Response {
    problem(Problem {
        field: Some(field.to_owned()),
        ..code.into()
    })
}

macro_rules! routes {
    ($($method:ident $verb:literal $path:literal => $handler:path,)+) => {
        /// Method and path of every route.
        pub const ROUTES: &[(&str, &str)] = &[$(($verb, $path),)+];

        pub(crate) fn router() -> Router<Arc<App>> {
            Router::new()
                $(.route($path, $method($handler)))+
                .fallback(|| async { problem(Code::NotFound.into()) })
                .layer(DefaultBodyLimit::max(64 * 1024))
        }
    };
}

routes! {
    get "GET" "/healthz" => public::healthz,
    get "GET" "/metrics" => documents::metrics,
    post "POST" "/api/v1/login" => public::login,
    post "POST" "/api/v1/logout" => public::logout,
    post "POST" "/api/v1/links/open" => public::link_open,
    post "POST" "/api/v1/links/use" => public::link_use,
    post "POST" "/api/v1/links/watch" => public::link_watch,
    post "POST" "/api/v1/links/welcome" => public::welcome,
    get "GET" "/api/v1/state" => documents::state,
    get "GET" "/api/v1/live" => documents::live,
    get "GET" "/api/v1/events" => documents::events,
    get "GET" "/api/v1/log" => documents::log,
    post "POST" "/api/v1/confirm" => documents::confirm,
    post "POST" "/api/v1/devices" => devices::add,
    patch "PATCH" "/api/v1/devices/{id}" => devices::edit,
    delete "DELETE" "/api/v1/devices/{id}" => devices::remove,
    get "GET" "/api/v1/devices/{id}/traffic" => devices::traffic,
    get "GET" "/api/v1/devices/{id}/file" => devices::file,
    post "POST" "/api/v1/devices/{id}/pause" => devices::pause,
    post "POST" "/api/v1/devices/{id}/resume" => devices::resume,
    post "POST" "/api/v1/devices/{id}/replace" => devices::replace,
    post "POST" "/api/v1/devices/{id}/link" => devices::new_link,
    delete "DELETE" "/api/v1/devices/{id}/link" => devices::cancel_link,
    post "POST" "/api/v1/people/{name}/pause" => devices::pause_person,
    post "POST" "/api/v1/people/{name}/resume" => devices::resume_person,
    delete "DELETE" "/api/v1/people/{name}" => devices::remove_person,
    post "POST" "/api/v1/networks" => networks::add,
    patch "PATCH" "/api/v1/networks/{name}" => networks::edit,
    delete "DELETE" "/api/v1/networks/{name}" => networks::remove,
    post "POST" "/api/v1/networks/{name}/stop" => networks::stop,
    post "POST" "/api/v1/networks/{name}/start" => networks::start,
    get "GET" "/api/v1/networks/{name}/file" => networks::file,
    get "GET" "/api/v1/files" => networks::found,
    get "GET" "/api/v1/files/{name}" => networks::found_one,
    post "POST" "/api/v1/files/{name}/adopt" => networks::adopt,
    post "POST" "/api/v1/files/{name}/apply" => networks::apply,
    post "POST" "/api/v1/files/{name}/undo" => networks::undo,
    post "POST" "/api/v1/exits" => exits::add,
    patch "PATCH" "/api/v1/exits/{id}" => exits::edit,
    delete "DELETE" "/api/v1/exits/{id}" => exits::remove,
    post "POST" "/api/v1/exits/forestvpn" => exits::forestvpn_add,
    patch "PATCH" "/api/v1/exits/forestvpn" => exits::forestvpn_edit,
    delete "DELETE" "/api/v1/exits/forestvpn" => exits::forestvpn_remove,
    get "GET" "/api/v1/exits/forestvpn/locations" => exits::locations,
    post "POST" "/api/v1/exits/forestvpn/pair" => exits::pair,
    delete "DELETE" "/api/v1/exits/forestvpn/pair" => exits::pair_end,
    post "POST" "/api/v1/exits/forestvpn/link" => exits::link,
    delete "DELETE" "/api/v1/exits/forestvpn/link" => exits::unlink,
    post "POST" "/api/v1/exits/forestvpn/apps" => exits::apps_on,
    delete "DELETE" "/api/v1/exits/forestvpn/apps" => exits::apps_off,
    get "GET" "/api/v1/engine" => exits::engine,
    delete "DELETE" "/api/v1/engine" => exits::engine_remove,
    post "POST" "/api/v1/engine/install" => exits::engine_install,
    put "PUT" "/api/v1/engine/file" => exits::engine_file,
    get "GET" "/api/v1/check" => settings::check,
    post "POST" "/api/v1/check" => settings::run_check,
    post "POST" "/api/v1/check/fix" => settings::fix,
    get "GET" "/api/v1/check/report" => settings::report,
    patch "PATCH" "/api/v1/settings" => settings::edit,
    post "POST" "/api/v1/certificate" => settings::certificate,
    put "PUT" "/api/v1/password" => settings::password,
    put "PUT" "/api/v1/two-step" => settings::two_step_on,
    delete "DELETE" "/api/v1/two-step" => settings::two_step_off,
    post "POST" "/api/v1/admins" => settings::admin_add,
    delete "DELETE" "/api/v1/admins/{name}" => settings::admin_remove,
    post "POST" "/api/v1/tokens" => settings::token_add,
    delete "DELETE" "/api/v1/tokens/{name}" => settings::token_remove,
    post "POST" "/api/v1/backup" => settings::backup,
    post "POST" "/api/v1/restore" => settings::restore,
}
