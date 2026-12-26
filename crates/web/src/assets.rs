//! The embedded page: each file gzipped, sent as it is. The files that the build lists as
//! public go to anyone; the rest only to a browser with a good page cookie.

use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};

use wgrest_core::code::Code;
use wgrest_core::wire::{Answer, Do, PageAsk};

use crate::routes::problem;
use crate::session::{cookie, seen, tag, Caller};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

/// Path and gzipped bytes of each file.
pub(crate) type Files = &'static [(&'static str, &'static [u8])];

/// The files and which of them are public.
pub(crate) struct Site {
    files: Files,
    public: Vec<String>,
}

impl Site {
    pub(crate) fn new(files: Files, public_json: &str) -> Self {
        let public: Vec<String> =
            serde_json::from_slice(public_json.as_bytes()).unwrap_or_default();
        let public = public
            .iter()
            .map(|p| p.trim_start_matches('/').to_owned())
            .collect();
        Self { files, public }
    }

    pub(crate) fn embedded() -> Self {
        Self::new(embedded::FILES, embedded::PUBLIC_JSON)
    }

    /// The file that answers an address.
    pub(crate) fn find(&self, path: &str) -> Option<(&'static str, &'static [u8])> {
        let path = path.trim_start_matches('/').trim_end_matches('/');
        let tries = if path.is_empty() {
            ["index.html".to_owned(), String::new(), String::new()]
        } else {
            [
                path.to_owned(),
                format!("{path}/index.html"),
                format!("{path}.html"),
            ]
        };
        tries
            .iter()
            .find_map(|name| self.files.iter().find(|f| f.0 == name).copied())
    }

    /// Whether anyone may load the file of this name.
    pub(crate) fn is_public(&self, name: &str) -> bool {
        self.public.iter().any(|p| p == name)
    }

    /// Whether this was built without the page.
    #[cfg(test)]
    pub(crate) fn is_placeholder(&self) -> bool {
        self.files.len() == 1
    }
}

fn kind(name: &str) -> &'static str {
    match name.rsplit_once('.').map_or("", |p| p.1) {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        "woff2" => "font/woff2",
        "webmanifest" => "application/manifest+json",
        _ => "application/octet-stream",
    }
}

/// Whether the browser has a session's page cookie.
async fn logged_in(caller: &Caller, headers: &HeaderMap) -> Result<bool, Response> {
    let Some(cookie) = cookie(headers, caller.via.https) else {
        return Ok(false);
    };
    match caller.ask(Do::Page(PageAsk { cookie })).await? {
        Answer::Page(good) => Ok(good),
        _ => Ok(false),
    }
}

/// Everything that is not a route.
pub(crate) async fn page(caller: Caller, request: Request) -> Response {
    let path = request.uri().path();
    let read = matches!(*request.method(), Method::GET | Method::HEAD);
    let api = path == "/api" || path.starts_with("/api/");
    let found = (read && !api).then(|| caller.app.site.find(path)).flatten();
    let Some((name, bytes)) = found else {
        return problem(Code::NotFound.into());
    };
    let public = caller.app.site.is_public(name);
    if !public {
        match logged_in(&caller, request.headers()).await {
            Ok(true) => {}
            Ok(false) if name.ends_with(".html") => {
                return (StatusCode::SEE_OTHER, [(header::LOCATION, "/login")]).into_response();
            }
            Ok(false) => return problem(Code::NotFound.into()),
            Err(refused) => return refused,
        }
    }
    // A file under this folder never changes under its name.
    let cache = match (name.starts_with("_next/static/"), public) {
        (true, true) => "public, max-age=31536000, immutable",
        (true, false) => "private, max-age=31536000, immutable",
        (false, _) => "no-cache",
    };
    let tag = tag(bytes);
    let mut response = if seen(request.headers(), &tag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let headers = [
            (header::CONTENT_TYPE, kind(name)),
            (header::CONTENT_ENCODING, "gzip"),
        ];
        (headers, bytes).into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Ok(tag) = HeaderValue::from_str(&tag) {
        headers.insert(header::ETAG, tag);
    }
    response
}
