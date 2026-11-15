use rrudrok_storage::reader::{AnalysisReader, QueryFilter};
#[test]
fn old_v2_v4_reports_unavailable() {
    for version in [2, 4] {
        let d = tempfile::tempdir().unwrap();
        let c = rusqlite::Connection::open(d.path().join("analysis.db")).unwrap();
        c.execute_batch(&format!("PRAGMA user_version={version};"))
            .unwrap();
        drop(c);
        let r = AnalysisReader::open(d.path()).unwrap();
        let v = r.control_sockets(&QueryFilter::default()).unwrap();
        assert_eq!(v.feature_status, "unavailable");
        assert!(v.reasons.contains(&"raw_not_preserved".into()));
    }
}
#[test]
fn unavailable_layout_is_reported_even_without_connections() {
    let d = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(d.path().join("analysis.db")).unwrap();
    db.execute_batch(include_str!("../sql/schema_v5.sql"))
        .unwrap();
    db.execute_batch("CREATE TABLE capabilities(engine TEXT,feature TEXT,target_id TEXT,status TEXT,completeness TEXT);INSERT INTO capabilities VALUES('kernel','control_sockets','node','unavailable','[\"missing_isf_field:unix_address.len\"]');").unwrap();
    drop(db);
    let v = AnalysisReader::open(d.path())
        .unwrap()
        .control_sockets(&QueryFilter::default())
        .unwrap();
    assert_eq!(v.feature_status, "unavailable");
    assert!(v.reasons.iter().any(|r| r.contains("unix_address")));
}
