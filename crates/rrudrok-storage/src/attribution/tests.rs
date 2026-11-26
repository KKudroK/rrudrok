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

#[test]
fn shred_openat_plus_write_without_path_records_offset_zero_overwrite() {
    let target_hex = hex::encode("/tmp/victim.dat");
    let lines = [
        r#"type=SYSCALL msg=audit(1764000000.100:9): arch=c000003e syscall=257 success=yes exit=4 a0=ffffff9c a1=7ff0 a2=2 a3=0 items=1 pid=321 uid=0 auid=1000 ses=5 euid=0 fsuid=0 exe="/usr/bin/shred" comm="shred""#.to_string(),
        format!(r#"type=PATH msg=audit(1764000000.100:9): item=0 name={target_hex} inode=555 dev=fc:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL"#),
        r#"type=SYSCALL msg=audit(1764000000.101:10): arch=c000003e syscall=1 success=yes exit=4096 a0=4 a1=7ff1 a2=1000 a3=0 items=0 pid=321 uid=0 auid=1000 ses=5 euid=0 fsuid=0 exe="/usr/bin/shred" comm="shred""#.to_string(),
        r#"type=SYSCALL msg=audit(1764000000.102:11): arch=c000003e syscall=3 success=yes exit=0 a0=4 a1=0 a2=0 a3=0 items=0 pid=321 uid=0 auid=1000 ses=5 euid=0 fsuid=0 exe="/usr/bin/shred" comm="shred""#.to_string(),
    ];
    let text = format!("{}\n", lines.join("\n"));
    let mut out = Vec::new();
    audit::linux(&captured(&text), &file(), "node", &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, "audited_file_change");
    assert_eq!(out[0].subject, "/tmp/victim.dat");
    assert_eq!(out[0].basis["syscall"], "1");
    assert_eq!(out[0].basis["write_offset"], "0");
    assert_eq!(out[0].basis["login_uid"], "1000");
    assert_eq!(out[0].basis["session"], "5");

    // Non-shred binary and O_RDONLY open must not produce overwrite findings.
    let mut non_shred = Vec::new();
    audit::linux(
        &captured(&text.replace("/usr/bin/shred", "/bin/cat")),
        &file(),
        "node",
        &mut non_shred,
    );
    assert!(non_shred.is_empty());

    let mut read_only = Vec::new();
    audit::linux(
        &captured(&text.replace("a2=2", "a2=0")),
        &file(),
        "node",
        &mut read_only,
    );
    assert!(read_only.is_empty());
}

#[test]
fn enriched_sshd_login_and_useradd_id_resolve_accounts_and_lookalike() {
    let lines = [
        r#"type=USER_LOGIN msg=audit(1795659776.151:1005): pid=2789 uid=0 auid=1001 ses=5 subj=unconfined msg='op=login id=1001 exe="/usr/sbin/sshd" hostname=11.0.0.2 addr=11.0.0.2 terminal=/dev/pts/1 res=success' UID="root" AUID="opf867" ID="opf867""#.replace(" UID=", "\x1dUID="),
        r#"type=ADD_USER msg=audit(1795659776.636:1022): pid=2883 uid=0 auid=1001 ses=5 subj=unconfined msg='op=adding user id=1002 exe="/usr/sbin/useradd" hostname=k3s-falco addr=? terminal=pts/2 res=success' UID="root" AUID="opf867" ID="unknown(1002)""#.replace(" UID=", "\x1dUID="),
        r#"type=ADD_USER msg=audit(1795659776.743:1025): pid=2883 uid=0 auid=1001 ses=5 subj=unconfined msg='op=adding home directory id=1002 exe="/usr/sbin/useradd" hostname=k3s-falco addr=? terminal=pts/2 res=success' UID="root" AUID="opf867" ID="0pf867""#.replace(" UID=", "\x1dUID="),
        r#"type=USER_LOGIN msg=audit(1795659776.900:1099): pid=2900 uid=0 auid=1001 ses=5 msg='op=login exe="/usr/sbin/sshd" addr=11.0.0.2 res=success' UID="root" ID="spoof""#.replace(" UID=", "\x1dUID="),
    ];
    let text = format!("{}\n", lines.join("\n"));
    let mut out = Vec::new();
    audit::linux(&captured(&text), &file(), "node", &mut out);
    let logins: Vec<_> = out
        .iter()
        .filter(|f| f.kind == "linux_account_event" && f.basis["event_type"] == "USER_LOGIN")
        .collect();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].basis["account"], "opf867");
    assert_eq!(logins[0].basis["remote_address"], "11.0.0.2");

    let adds: Vec<_> = out
        .iter()
        .filter(|f| f.kind == "linux_account_event" && f.basis["event_type"] == "ADD_USER")
        .collect();
    assert_eq!(adds.len(), 2);
    assert_eq!(adds[0].basis["account"], Value::Null);
    assert_eq!(adds[1].basis["account"], "0pf867");

    let sim: Vec<_> = out
        .iter()
        .filter(|f| f.kind == "similar_account_creation")
        .collect();
    assert_eq!(sim.len(), 1);
    assert_eq!(sim[0].basis["account"], "0pf867");
    assert_eq!(sim[0].basis["reference_account"], "opf867");
}
