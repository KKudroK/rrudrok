use super::*;
use serde_json::json;

fn file() -> DcacheFileRecord {
    DcacheFileRecord {
        file_id: "42".into(),
        path: "/logs/current".into(),
        fs_type: "tmpfs".into(),
        inode_address: "0x100".into(),
        inode_number: "51".into(),
        size_bytes: 0,
        cached_pages: 0,
        cached_bytes: 0,
        unlinked: 0,
        status: "cached".into(),
        extents: vec![],
        issues: vec![],
    }
}

fn captured(s: &str) -> CapturedFile {
    CapturedFile {
        size: s.len(),
        runs: vec![(0, s.as_bytes().to_vec())],
    }
}

#[test]
fn api_attributes_the_successful_request_to_the_authenticated_account() {
    let v = json!({"kind":"Event","apiVersion":"audit.k8s.io/v1","stage":"ResponseComplete",
        "auditID":"6358859c-26dc-4f38-8381-a13a71ae6139","verb":"patch","user":{"username":"operator"},
        "impersonatedUser":{"username":"delegated"},"objectRef":{"apiGroup":"apps","resource":"deployments","namespace":"team","name":"worker"},
        "responseStatus":{"code":200},"requestURI":"/apis/apps/v1/namespaces/team/deployments/worker"});
    let evaluate = |v: &Value| {
        let mut out = vec![];
        audit::kubernetes(&captured(&format!("{v}\n{v}\n")), &file(), &mut out);
        out
    };
    let fragment = format!("{v}\n{v}\n{v}");
    let sparse = CapturedFile {
        size: 4096 + fragment.len(),
        runs: vec![(4096, fragment.into_bytes())],
    };
    let mut found = Vec::new();
    assert_eq!(audit::kubernetes(&sparse, &file(), &mut found), 1);
    assert_eq!(
        found[0].basis["source"]["offset"],
        4096 + v.to_string().len() + 1
    );
    let o = evaluate(&v);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].actor, "operator");
    assert_eq!(o[0].basis["effective_user"], "delegated");
    for (pointer, val) in [
        ("/requestURI", json!("/apis/anything?dry%52un=All")),
        ("/requestURI", json!("/apis/anything?dryRun=All")),
        ("/stage", json!("RequestReceived")),
        ("/responseStatus/code", json!(403)),
        ("/verb", json!("get")),
        ("/objectRef/apiGroup", json!("unrelated")),
        ("/auditID", json!("bad")),
    ] {
        let mut invalid = v.clone();
        *invalid.pointer_mut(pointer).unwrap() = val;
        assert!(evaluate(&invalid).is_empty());
    }
    let mut status = v;
    status["objectRef"]["subresource"] = json!("status");
    assert!(evaluate(&status).is_empty());
}

#[test]
fn file_creation_requires_a_success_and_all_path_items_of_the_same_audit_event() {
    let sys="type=SYSCALL msg=audit(1711111111.123:45): arch=c000003e syscall=257 success=yes exit=3 a2=c1 items=2 pid=44 uid=1000 euid=0 auid=1000 exe=\"/bin/writer\"";
    let parent="type=PATH msg=audit(1711111111.123:45): item=0 name=\"/etc/systemd/system\" inode=1 dev=08:01 mode=040755 nametype=PARENT";
    let path="type=PATH msg=audit(1711111111.123:45): item=1 name=\"/etc/systemd/system/two words.service\" inode=7 dev=08:01 mode=0100644 nametype=CREATE";
    let events = |text: &str| {
        let mut v = Vec::new();
        audit::linux(&captured(text), &file(), "node", &mut v);
        v
    };
    let text = format!("{sys}\n{parent}\n{path}\n");
    let e = events(&text);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].basis["euid"], 0);
    assert_eq!(e[0].basis["inode"], 7);
    assert_eq!(e[0].subject, "/etc/systemd/system/two words.service");
    for invalid in [
        text.replace("success=yes", "success=no"),
        text.replace("exit=3", "exit=-13"),
        text.replace("nametype=CREATE", "nametype=NORMAL"),
        text.replace(parent, ""),
        text.replace(path, &path.replace(":45)", ":46)")),
        text.replace("type=PATH", "node=other type=PATH"),
        text.replace("mode=0100644", "mode=040755"),
        format!("{text}{sys}\n"),
        text.trim_end().to_owned(),
    ] {
        assert!(events(&invalid).is_empty(), "{invalid}");
    }
}

#[test]
fn a_gap_does_not_join_partial_log_lines() {
    let data = CapturedFile {
        size: 40,
        runs: vec![
            (0, b"first\npart".to_vec()),
            (20, b"continuation\nnext\n".to_vec()),
        ],
    };
    assert_eq!(
        data.lines().collect::<Vec<_>>(),
        vec![(0, &b"first"[..]), (33, &b"next"[..])]
    );
}
