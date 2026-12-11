use super::{ToolStatus, format_optional_tool, version_token};

#[test]
fn optional_tool_versions_keep_status_and_omit_probe_noise() {
    let known =
        ToolStatus::from_probe(Some("cargo-nextest v0.9.99-beta.1 (build metadata)".into()));
    assert_eq!(
        format_optional_tool("cargo_nextest", &known),
        "cargo_nextest=yes (v0.9.99-beta.1)"
    );
    assert_eq!(format_optional_tool("relax", &known), "relax=yes");
    assert_eq!(
        format_optional_tool("bacon", &ToolStatus::from_probe(None)),
        "bacon=no"
    );
    for line in [
        "installed",
        "help for 2026",
        "tool v1.2.3-",
        "tool 1.2.3+",
        "tool /tmp/1.2.3",
        "tool \x1b[31m1.2.3",
    ] {
        let status = ToolStatus::from_probe(Some(line.to_owned()));
        assert_eq!(format_optional_tool("bacon", &status), "bacon=yes");
    }
    assert_eq!(
        version_token("LLD 21.1.5 (compatible with GNU linkers)"),
        Some("21.1.5")
    );
    assert_eq!(version_token(&format!("tool {}.1", "9".repeat(70))), None);
}
