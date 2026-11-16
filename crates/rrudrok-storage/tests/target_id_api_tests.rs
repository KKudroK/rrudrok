use rrudrok_core::control_socket::CaptureScope;
use rrudrok_storage::{
    api_usage::{ApiLocation, ApiTokenRecord},
    AnalysisReader, QueryFilter,
};
use rusqlite::{params, Connection};

#[test]
fn api_target_filter_uses_stored_target_and_exact_capture_scope() {
    let dir = tempfile::tempdir().unwrap();
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    for schema in [
        include_str!("../sql/schema.sql"),
        include_str!("../sql/schema_v2.sql"),
        include_str!("../sql/schema_v4.sql"),
        include_str!("../sql/schema_v7.sql"),
    ] {
        db.execute_batch(schema).unwrap();
    }
    db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES('capture','now','complete','boot','node'); INSERT INTO processes(process_key,target_id,host_pid,comm,match_status,detail_file,json_pointer,node_name) VALUES('kernel:a','100:7',100,'app','matched','','','node'); INSERT INTO secret_lineage(secret_id,secret_kind,key_or_label,sha256_prefix) VALUES('generic','env_secret','password','hash');").unwrap();
    let locations = [
        ("right", "100:7", "boot"),
        ("wrong-boot", "100:7", "other"),
        ("wrong-target", "200:7", "boot"),
    ]
    .into_iter()
    .map(|(id, target, boot)| ApiLocation {
        id: id.into(),
        target_id: Some(target.into()),
        scope: CaptureScope {
            capture_id: "capture".into(),
            boot_id: boot.into(),
            node_name: "node".into(),
        },
        ..Default::default()
    })
    .collect();
    let token = ApiTokenRecord {
        id: "api:token:test".into(),
        locations,
        ..Default::default()
    };
    db.execute(
        "INSERT INTO api_usage_records VALUES('token','token','node','capture','boot',?1)",
        params![serde_json::to_string(&token).unwrap()],
    )
    .unwrap();
    drop(db);
    let r = AnalysisReader::open(dir.path()).unwrap();
    let f = QueryFilter {
        target_id: Some("100:7".into()),
        all: true,
        ..Default::default()
    };
    let v = r.api_usage(&f, None, None).unwrap();
    assert_eq!(v.tokens.len(), 1);
    assert_eq!(v.tokens[0].locations.len(), 1);
    assert_eq!(v.tokens[0].locations[0].id, "right");
    assert!(
        r.secrets(&f).unwrap().is_empty(),
        "generic sightings without target identity must not be attributed"
    );
    let f = QueryFilter {
        target_id: Some("200:7".into()),
        ..f
    };
    assert!(
        r.api_usage(&f, None, None).unwrap().tokens.is_empty(),
        "a retained field alone must not invent an unregistered target"
    );
}
