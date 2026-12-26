//! What the routes of the document take and answer.

use super::*;

#[test]
fn the_api_says_what_is_sent_and_answered() {
    let api = document();
    let schema = |mut value: Value| {
        while let Some(name) = value["$ref"].as_str() {
            value = api.pointer(name.trim_start_matches('#')).unwrap().clone();
        }
        value
    };
    let at =
        |path: &str, pointer: &str| schema(api["paths"][path].pointer(pointer).unwrap().clone());
    let body = "/post/requestBody/content/application~1json/schema";
    let answer = "/post/responses/200/content/application~1json/schema";
    // The object of a write has a type.
    let written = schema(json!({"$ref": "#/components/schemas/Written"})).to_string();
    assert!(written.contains("WrittenObject"), "{written}");
    let objects = api["components"]["schemas"]["WrittenObject"].to_string();
    assert!(
        objects.contains("\"token\"") && objects.contains("\"network\""),
        "{objects}"
    );
    // No script sees the page cookie.
    let login = at("/api/v1/login", answer);
    assert!(login["oneOf"][1]["properties"]["choose"].is_object());
    for session in [
        schema(login["oneOf"][0].clone()),
        at("/api/v1/links/welcome", answer),
    ] {
        assert!(session["properties"]["session"].is_object(), "{session}");
        assert!(session["properties"]["cookie"].is_null(), "{session}");
    }
    // The fields of an exit are at the top.
    for path in ["/api/v1/exits", "/api/v1/exits/forestvpn"] {
        let new = at(path, body);
        assert!(new["properties"]["when_down"].is_object(), "{path}: {new}");
    }
    // The address already names the file.
    for verb in ["adopt", "apply", "undo"] {
        let asked = at(&format!("/api/v1/files/{{name}}/{verb}"), body);
        assert!(asked["properties"]["file"].is_null(), "{verb}: {asked}");
    }
    let upload = &api["paths"]["/api/v1/engine/file"]["put"]["parameters"];
    assert_eq!(upload[0]["name"], "name", "{upload}");
}

#[test]
fn what_is_not_json_is_said_to_be_what_it_is() {
    let api = document();
    for (path, method, kind) in [
        ("/metrics", "get", "text/plain"),
        ("/api/v1/check/report", "get", "text/plain"),
        ("/api/v1/networks/{name}/file", "get", "text/plain"),
        ("/api/v1/events", "get", "text/event-stream"),
    ] {
        let content = &api["paths"][path][method]["responses"]["200"]["content"];
        let kinds: Vec<&String> = content.as_object().unwrap().keys().collect();
        assert_eq!(kinds, [kind], "{path}");
        // A refusal is JSON everywhere.
        let refused = &api["paths"][path][method]["responses"]["default"]["content"];
        assert!(refused["application/json"].is_object(), "{path}");
    }
    let upload = &api["paths"]["/api/v1/engine/file"]["put"]["requestBody"]["content"];
    assert!(upload["application/octet-stream"].is_object(), "{upload}");
}
