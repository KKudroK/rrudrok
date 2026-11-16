use rrudrok_storage::{AnalysisReader, QueryFilter};
use serde_json::json;

#[test]
fn old_bundle_is_read_only_and_reports_api_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("analysis.db");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA user_version=6")
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let view = AnalysisReader::open(dir.path())
        .unwrap()
        .api_usage(&QueryFilter::default(), None, None)
        .unwrap();
    assert_eq!(view.feature_status, "unavailable");
    assert!(view.tokens.is_empty());
    assert_eq!(before, std::fs::read(path).unwrap());
}

#[test]
fn pod_sa_and_token_filters_intersect_and_inspect_keeps_scoped_locations() {
    let dir = tempfile::tempdir().unwrap();
    let conn = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
    conn.execute_batch(include_str!("../sql/schema_v7.sql"))
        .unwrap();
    let scope = json!({"capture_id":"capture-a","node_name":"node-a","boot_id":"boot"});
    for (pod, uid, pid) in [("web", "uid-web", 100), ("debug", "uid-debug", 200)] {
        let token = json!({"id":"api:token:aaa","fingerprint":"aaa","claims":{"namespace":"prod","service_account":"reader","bound_pod_uid":"uid-web","audiences":[],"raw_claims":{}},"signature":"not_verified","locations":[{"id":format!("location:{pid}"),"scope":scope,"host_pid":pid,"process_key":format!("{pid}:1"),"pod_uid":uid,"pod_name":pod,"namespace":"prod","source":"go_typed_request","evidence":[],"request_ids":[],"findings":[]}],"request_ids":[],"findings":[]});
        conn.execute(
            "INSERT INTO api_usage_records VALUES(?1,'token','node-a','capture-a','boot',?2)",
            rusqlite::params![format!("api:token:aaa:{pid}"), token.to_string()],
        )
        .unwrap();
    }
    drop(conn);
    let reader = AnalysisReader::open(dir.path()).unwrap();
    let filter = QueryFilter {
        pod: Some("prod/debug".into()),
        all: true,
        ..Default::default()
    };
    let view = reader
        .api_usage(&filter, Some("prod/reader"), Some("api:token:aaa"))
        .unwrap();
    assert_eq!(view.tokens.len(), 1);
    assert_eq!(view.tokens[0].locations.len(), 1);
    assert_eq!(view.tokens[0].locations[0].host_pid, 200);
    assert!(reader
        .api_usage(&filter, Some("prod/other"), None)
        .unwrap()
        .tokens
        .is_empty());
    let inspected = reader.inspect("api:token:aaa").unwrap();
    assert_eq!(inspected["locations"].as_array().unwrap().len(), 2);
}
