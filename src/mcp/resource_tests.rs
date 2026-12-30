use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::parse_json;
use crate::mcp::{handle_mcp_request, handle_mcp_request_messages, read_resource};

#[test]
fn mcp_initialize_and_resources_list_advertise_project_and_receipt() {
    let init_raw =
        handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .expect("initialize returns response");
    let init = parse_json(&init_raw).expect("valid JSON");
    assert!(
        init.as_object()
            .and_then(|o| o.get("result"))
            .and_then(crate::json::JsonValue::as_object)
            .and_then(|r| r.get("capabilities"))
            .and_then(crate::json::JsonValue::as_object)
            .is_some_and(|c| c.contains_key("resources") && c.contains_key("prompts"))
    );

    let list_raw = handle_mcp_request(r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#)
        .expect("resources/list returns response");
    assert!(list_raw.contains("ohmyrust://project.json"));
    assert!(list_raw.contains("ohmyrust://receipt.json"));

    let tmpl_raw =
        handle_mcp_request(r#"{"jsonrpc":"2.0","id":3,"method":"resources/templates/list"}"#)
            .expect("resources/templates/list");
    assert!(tmpl_raw.contains("ohmyrust://cases/{id}"));

    let prompts_raw = handle_mcp_request(r#"{"jsonrpc":"2.0","id":4,"method":"prompts/list"}"#)
        .expect("prompts/list");
    assert!(prompts_raw.contains("rust-pre-commit-gate"));
    assert!(prompts_raw.contains("rust-audit-triage"));
    assert!(prompts_raw.contains("rust-port-assessment"));

    let get_raw = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"rust-audit-triage","arguments":{"cwd":"/tmp/demo"}}}"#,
    )
    .expect("prompts/get");
    assert!(get_raw.contains("ohmyrust_investigate"));
    assert!(get_raw.contains("/tmp/demo"));

    // Progress notifications emitted only when _meta.progressToken is supplied.
    let with_prog = handle_mcp_request_messages(
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ohmyrust_gate","arguments":{"cwd":"/nonexistent-dir-ohmyrust-test"},"_meta":{"progressToken":"tok-1"}}}"#,
    );
    assert_eq!(with_prog.len(), 3);
    assert!(with_prog[0].contains("notifications/progress"));
    assert!(with_prog[0].contains("tok-1"));
    assert!(with_prog[1].contains("notifications/progress"));

    let without_prog = handle_mcp_request_messages(
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ohmyrust_gate","arguments":{"cwd":"/nonexistent-dir-ohmyrust-test"}}}"#,
    );
    assert_eq!(without_prog.len(), 1);
}

#[test]
fn mcp_read_resource_reads_project_and_receipt_files() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("ohmyrust-mcp-res-{nanos}"));
    let meta_dir = dir.join(".ohmyrust");
    fs::create_dir_all(&meta_dir).expect("create .ohmyrust dir");
    fs::write(meta_dir.join("project.json"), r#"{"waivers":[]}"#).expect("write project.json");
    fs::write(meta_dir.join("receipt.json"), r#"{"tainted":false}"#).expect("write receipt.json");

    let proj = read_resource("ohmyrust://project.json", &dir).expect("read project resource");
    assert!(proj.to_compact_string().contains("waivers"));
    let rcpt = read_resource("ohmyrust://receipt.json", &dir).expect("read receipt resource");
    assert!(rcpt.to_compact_string().contains("tainted"));
    let cases_dir = meta_dir.join("cases");
    fs::create_dir_all(&cases_dir).expect("create cases dir");
    fs::write(cases_dir.join("case-1.json"), r#"{"id":"case-1"}"#).expect("write case");
    let case_res = read_resource("ohmyrust://cases/case-1", &dir).expect("read case resource");
    assert!(case_res.to_compact_string().contains("case-1"));
    assert!(read_resource("ohmyrust://cases/../project.json", &dir).is_err());
    assert!(read_resource("ohmyrust://unknown.json", &dir).is_err());

    let _ = fs::remove_dir_all(&dir);
}
