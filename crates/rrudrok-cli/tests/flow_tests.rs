use rrudrok_storage::writer::{
    SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::ops::Range;
use std::path::Path;
use std::process::{Command, Output};

fn flow_fixture(root: &Path) {
    let conn = Connection::open(root.join("analysis.db")).unwrap();
    for schema in [
        SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
    ] {
        conn.execute_batch(schema).unwrap();
    }
    conn.execute_batch(
        "INSERT INTO analysis_runs (run_id, started_at, overall_status, node_name, boot_id)
         VALUES ('run', 'now', 'complete', 'worker', 'boot');
         INSERT INTO inputs (input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status)
         VALUES ('input', 'run', 'core', 'input.core', 'unused', 0, 'complete');
         CREATE TABLE function_flow_views (unit_id TEXT PRIMARY KEY, flow_json TEXT NOT NULL);",
    ).unwrap();
    let mut pack = Vec::new();
    for (index, dialect) in ["go", "rust", "c", "c++"].into_iter().enumerate() {
        let target = format!("{}:1", index + 100);
        conn.execute(
            "INSERT INTO processes (process_key, target_id, host_pid, host_tgid, comm, node_name, pod_name, pod_namespace,
               match_status, detail_file, json_pointer) VALUES (?1, ?1, ?2, ?2, 'app', 'worker', ?3, 'test', 'matched', '', '')",
            params![target, (index + 100) as i64, format!("pod-{index}")],
        ).unwrap();
        let caller_cfg = json!({
            "cfg_closed": true,
            "blocks": [
                {"start":"0x401000","end":"0x401010","instructions":3,"terminator":"conditional_jump","condition":"jne","terminator_pc":"0x40100e"},
                {"start":"0x401010","end":"0x40101b","instructions":3,"terminator":"return", "terminator_pc":"0x40101a"}
            ],
            "edges": [
                {"source":"0x401000","target":"0x401000","kind":"branch_true","status":"resolved","in_cycle":true},
                {"source":"0x401000","target":"0x401010","kind":"branch_false","status":"resolved"}
            ],
            "calls": [
                {"pc":"0x401000","block":"0x401000","target":"0x501000","target_name":"work.prepare","kind":"direct","tail":false,
                 "target_status":"resolved_name","arg_status":"identified","signature_basis":"declared_parameters",
                 "arguments":[{"name":"path","location":"rax","value":"0x601000","status":"constant",
                   "origin_pcs":["0x400fff"],"captured_text":"/data/notes\\\"quote\u{1b}\nrecord\u{009b}"}]},
                {"pc":"0x401005","block":"0x401000","kind":"indirect","target_status":"unresolved","arg_status":"unknown_signature", "legacy_arg_candidates":["legacy_guess"]},
                {"pc":"0x401008","block":"0x401000","kind":"indirect","target_name":"candidate.WriteString","target_status":"unverified_name"},
                {"pc":"0x401010","block":"0x401010","kind":"direct","target_name":"work.prepare","target":"0x501000","target_status":"resolved_name"},
                {"pc":"0x401015","block":"0x401010","kind":"direct","target_name":"work.consume","target":"0x701000","target_status":"resolved_name",
                 "signature_basis":"observed_callee_input_uses","arg_status":"partial",
                 "arguments":[
                    {"name":"first","location":"rdi","value":"return from 0x401000","status":"prior_call_return","origin_pcs":["0x401000"],"source":{"kind":"call_return","name":"work.prepare","pc":"0x401000"}},
                    {"name":"second","location":"rsi","value":"return from 0x401010","width_bits":32,"status":"prior_call_return","origin_pcs":["0x401010"],"source":{"kind":"call_return","name":"work.prepare","pc":"0x401010"}},
                    {"name":"count","location":"rdx","value":"0x10","status":"constant","origin_pcs":["0x401013"],"value_class":"scalar"},
                    {"name":"flags","location":"rdx","value":"0x80000","status":"constant","origin_pcs":["0x401013"],"value_class":"scalar"},
                    {"name":"whole","location":"rdi","value":"low32(return from 0x401000)","width_bits":32,"whole_return":true,"status":"prior_call_return","origin_pcs":["0x401000"],"source":{"kind":"call_return","name":"work.prepare","pc":"0x401000"}},
                    {"name":"buf","location":"rax+rbx","value":"pointer entry rsp -16, length 64, capacity 128","status":"structured","origin_pcs":["0x401011"],"value_class":"buffer","length":64,"capacity":128,"source":{"kind":"stack_local"}},
                    {"name":"ptr","location":"r8","value":"0x660000","status":"constant","origin_pcs":[],"value_class":"pointer"},
                    {"name":"token","location":"r9","value":"entry rsi","status":"entry_register","origin_pcs":[],"source":{"kind":"abi_integer_slot","ordinal":2}},
                    {"name":"filepath","location":"rdi","value":"argv[1]","status":"process_argv_element","value_class":"string","origin_pcs":["0x401012"],
                      "source":{"kind":"process_argv_element","argv_index":1,"pc":"0x401012","startup_proof_pcs":["0x400000","0x40000c"]}},
                    {"name":"path","location":"r10","value":"entry rdx","status":"entry_register","origin_pcs":[],
                      "source":{"kind":"function_parameter","name":"filename","ordinal":3},"input_use":{"slot":3,"pc":"0x701004","callee":"open","role":"path"}}
                 ]}
            ]
        });
        put_function(
            &conn,
            &mut pack,
            &target,
            dialect,
            "work.main",
            0x401000..0x40101b,
            &[
                ("control_flow", caller_cfg),
                (
                    "disassembly",
                    json!({"text":"0x40100e jne 0x401000\n0x40101a ret",
              "instructions":[{"pc":"0x40100e","size":2,"mnemonic":"jne"},{"pc":"0x40101a","size":1,"mnemonic":"ret"}]}),
                ),
                (
                    if dialect == "rust" {
                        "rust_like"
                    } else {
                        "pseudocode"
                    },
                    json!({"text":"prepare(path);\nreturn;",
                "line_map":[{"line":1,"pcs":["0x401000"]},{"line":2,"pcs":["0x40101a"]}]}),
                ),
            ],
        );
        if dialect == "go" {
            let child_cfg = json!({
                "cfg_closed": true,
                "blocks":[{"start":"0x501000","end":"0x501011","instructions":3,"terminator":"return"}],
                "edges":[],
                "calls":[
                    {"pc":"0x501000","target":"0x401000","target_name":"work.main","kind":"direct","target_status":"resolved_name"},
                    {"pc":"0x501005","target":"0x701000","target_name":"io.WriteString","kind":"direct","target_status":"resolved_name",
                      "arg_status":"identified", "arguments":[{"name":"output","location":"rax","status":"prior_call_return",
                        "value":"low32(return from 0x501000)","origin_pcs":["0x501000"],"source":{"kind":"call_return","name":"work.main","pc":"0x501000"}}]}
                ]
            });
            put_function(
                &conn,
                &mut pack,
                &target,
                dialect,
                "work.prepare",
                0x501000..0x501011,
                &[("control_flow", child_cfg)],
            );

            let mut blocks = Vec::new();
            let mut edges = Vec::new();
            for index in 0..25 {
                let start = 0x601000 + index * 16;
                let end = start + 16;
                let kind = if index == 24 { "return" } else { "jump" };
                blocks.push(
                    json!({"start":format!("{start:#x}"),"end":format!("{end:#x}"),
                    "instructions":2,"terminator":kind}),
                );
                if kind == "jump" {
                    edges.push(
                        json!({"source":format!("{start:#x}"),"target":format!("{end:#x}"),
                        "status":"resolved","kind":"jump"}),
                    );
                }
            }
            put_function(
                &conn,
                &mut pack,
                &target,
                dialect,
                "work.long",
                0x601000..0x601190,
                &[(
                    "control_flow",
                    json!({"cfg_closed":true,"blocks":blocks,"edges":edges,
                    "calls":[{"pc":"0x601180","target":"0x701000","target_name":"io.LateCall",
                        "kind":"direct","target_status":"resolved_name"}]}),
                )],
            );
        }
    }
    fs::write(root.join("flow.jsonl"), pack).unwrap();
}

fn put_function(
    conn: &Connection,
    pack: &mut Vec<u8>,
    target: &str,
    dialect: &str,
    name: &str,
    range: Range<u64>,
    records: &[(&str, Value)],
) {
    let id = format!("{target}:{name}");
    conn.execute(
        "INSERT INTO code_units (unit_id, engine, target_id, input_id, module_id, name, kind, dialect, source_file, source_line)
         VALUES (?1, 'runtime', ?2, 'input', 'main', ?3, 'function', ?4, 'fixture', 12)",
        params![id, target, name, dialect],
    ).unwrap();
    conn.execute(
        "INSERT INTO code_ranges (unit_id, ordinal, address_space, start_addr, end_addr) VALUES (?1, 0, 'virtual', ?2, ?3)",
        params![id, range.start.to_be_bytes().as_slice(), range.end.to_be_bytes().as_slice()],
    ).unwrap();
    for (kind, value) in records {
        if *kind == "control_flow" {
            let mut flow = value.clone();
            flow["status"] = json!("available");
            flow["issues"] = json!([]);
            flow["gaps"] = json!([]);
            flow["evidence"] = json!([]);
            conn.execute(
                "INSERT INTO function_flow_views VALUES (?1,?2)",
                params![id, flow.to_string()],
            )
            .unwrap();
        }
        let record_id = format!("{id}:{kind}");
        let bytes = serde_json::to_vec(value).unwrap();
        conn.execute(
            "INSERT INTO record_refs (record_id, kind, engine, target_id, path, byte_offset, byte_length, sha256)
             VALUES (?1, ?2, 'runtime', ?3, 'flow.jsonl', ?4, ?5, 'unused')",
            params![record_id, kind, target, pack.len() as i64, bytes.len() as i64],
        ).unwrap();
        conn.execute(
            "INSERT INTO code_representations (representation_id, unit_id, kind, producer, producer_version, status, record_id)
             VALUES (?1, ?2, ?3, 'test', '1', 'complete', ?1)",
            params![record_id, id, kind],
        ).unwrap();
        pack.extend_from_slice(&bytes);
        pack.push(b'\n');
    }
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .current_dir(root)
        .args(["--width", "500", "show", "flow", "--out"])
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn flow_cli_renders_saved_paths_across_languages_and_escapes_controls() {
    let result = tempfile::tempdir().unwrap();
    flow_fixture(result.path());
    let text = stdout(run(result.path(), &["work.main", "--all", "--detail"]));
    for outcome in [
        "work.main [Go]",
        "work.main [Rust]",
        "work.main [C]",
        "work.main [C++]",
        "Branch condition jne",
        "If taken block 1 [repeat path]",
        "Otherwise block 2",
        "Returns",
        "Indirect call unknown function(?)",
        "Pod test/pod-0",
        "work.prepare(path=\"/data/notes\\\\\\\"quote\\u{001b}\\u{000a}record\\u{009b}\" [captured])",
        "1 branch | possible repeat",
    ] {
        assert!(text.contains(outcome), "Missing {outcome}: {text}");
    }
    assert!(!text.contains('\u{1b}') && !text.contains('\u{009b}'));
    assert!(text.contains("Unverified saved argument candidate: legacy_guess"));
    let json_text = stdout(run(
        result.path(),
        &["0x401000", "--language", "c++", "--json"],
    ));
    assert!(!json_text.contains('\u{009b}'));
    let parsed: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["dialect"], "c++");
    assert_eq!(parsed[0]["execution_history"], false);
    assert_eq!(
        parsed[0]["calls"][0]["arguments"][0]["captured_text"],
        "/data/notes\\\"quote\u{1b}\nrecord\u{009b}"
    );
    let list = stdout(run(result.path(), &["--limit", "1"]));
    assert!(list.contains("Next: --offset 1"));
    assert!(!list.contains("Block 1"));
}

#[test]
fn flow_cli_follows_same_target_calls_and_retains_filtered_wrappers() {
    let result = tempfile::tempdir().unwrap();
    flow_fixture(result.path());
    let text = stdout(run(
        result.path(),
        &[
            "work.main",
            "--pod",
            "pod-0",
            "--depth",
            "2",
            "--detail",
            "--representation",
            "both",
        ],
    ));
    assert!(text.contains("work.prepare [Go]"), "{text}");
    assert!(text.contains("[recursive]"), "{text}");
    assert!(text.contains("[0x401000] prepare(path);"), "{text}");
    assert!(text.contains("0x40100e jne 0x401000"), "{text}");
    assert!(text.contains("path at rax from 0x400fff"), "{text}");
    assert!(
        text.contains("Arguments: parameter layout unknown"),
        "{text}"
    );
    assert!(!text.contains("work.main [Rust]"));
    assert!(
        text.contains("Unverified saved argument candidate: legacy_guess"),
        "{text}"
    );

    let filtered = stdout(run(
        result.path(),
        &[
            "work.main",
            "--language",
            "go",
            "--depth",
            "2",
            "--callee",
            "WRITESTRING",
        ],
    ));
    assert!(
        filtered.contains("Callee name filter found 1 matching call across"),
        "{filtered}"
    );
    assert!(filtered.contains("io.WriteString") && filtered.contains("work.prepare [Go]"));
    assert!(filtered.contains("io.WriteString(output=lower 32 bits of result of work.main)"));
    assert!(!filtered.contains("unknown function"));
    assert!(!filtered.contains("candidate.WriteString"));
    assert!(filtered.contains("already shown above"), "{filtered}");
    assert!(text.contains("Otherwise block 2"));
    assert!(!filtered.contains("Otherwise block 2"));

    let late = stdout(run(result.path(), &["work.long", "--callee", "latecall"]));
    assert!(late.contains("io.LateCall(?)"), "{late}");
    assert!(late.lines().count() < 10, "{late}");

    let rust = stdout(run(
        result.path(),
        &[
            "work.main",
            "--pid",
            "101",
            "--representation",
            "pseudocode",
            "--json",
        ],
    ));
    let rust: Value = serde_json::from_str(&rust).unwrap();
    assert_eq!(rust.as_array().unwrap().len(), 1);
    assert_eq!(rust[0]["saved_representations"][0]["kind"], "rust_like");
    assert_eq!(
        rust[0]["saved_representations"][0]["payload"]["line_map"][0]["pcs"][0],
        "0x401000"
    );
}

#[test]
fn flow_cli_calls_only_lists_sites_in_address_order_and_keeps_json() {
    let result = tempfile::tempdir().unwrap();
    flow_fixture(result.path());
    let text = stdout(run(
        result.path(),
        &["work.main", "--language", "go", "--calls-only"],
    ));
    let first = text
        .find("work.prepare result 1 = work.prepare(path=")
        .unwrap();
    let second = text.find("unknown function(?)").unwrap();
    let last = text
        .find("work.prepare result 2 = work.prepare(?)")
        .unwrap();
    assert!(first < second && second < last, "{text}");
    assert!(
        !text.contains("Branch condition") && !text.contains("Returns"),
        "{text}"
    );
    for expected in [
        "first=work.prepare result 1",
        "second=lower 32 bits of work.prepare result 2",
        "count=16",
        "flags=0x80000",
        "whole=work.prepare result 1",
        "buf=local buffer (64 bytes) (capacity 128)",
        "ptr=?",
        "token=incoming value 2",
        "filepath=argv[1]",
        "path=incoming filename, …)",
    ] {
        assert!(text.contains(expected), "Missing {expected}: {text}");
    }
    for hidden in ["0x401000", "0x660000", "B1", "rsi", "rsp"] {
        assert!(!text.contains(hidden), "Unexpected {hidden}: {text}");
    }
    let bare = stdout(run(result.path(), &["work.main", "--language", "go"]));
    for expected in [
        "Otherwise block 2",
        "filepath=argv[1]",
        "first=work.prepare result 1",
        "second=lower 32 bits of work.prepare result 2",
    ] {
        assert!(bare.contains(expected), "Missing {expected}: {bare}");
    }
    for hidden in [
        "0x401000",
        "0x660000",
        "entry rsi",
        "entry rsp",
        "jne",
        "legacy_guess",
    ] {
        assert!(!bare.contains(hidden), "Unexpected {hidden}: {bare}");
    }
    let selected = stdout(run(
        result.path(),
        &["work.main", "--language", "go", "--callee", "consume"],
    ));
    assert!(
        selected.contains("first=work.prepare result 1")
            && selected.contains("second=lower 32 bits of work.prepare result 2")
    );
    assert!(!selected.contains("work.prepare result 1 ="));

    let detail = stdout(run(
        result.path(),
        &[
            "work.main",
            "--language",
            "go",
            "--callee",
            "consume",
            "--detail",
        ],
    ));
    assert!(
        detail.contains("Used by open as path @ 0x701004 (input slot 3)")
            && detail.contains("path at r10"),
        "{detail}"
    );
    assert!(
        detail.contains("Source: process argv element argv[1] @ 0x401012"),
        "{detail}"
    );
    assert!(
        detail.contains("Startup instructions 0x400000, 0x40000c"),
        "{detail}"
    );

    let normal = stdout(run(
        result.path(),
        &["work.main", "--language", "go", "--json"],
    ));
    let calls_only = stdout(run(
        result.path(),
        &["work.main", "--language", "go", "--calls-only", "--json"],
    ));
    assert_eq!(normal, calls_only);

    let detail = stdout(run(
        result.path(),
        &["work.long", "--callee", "latecall", "--detail"],
    ));
    assert!(
        detail.contains("Block 25") && detail.contains("Jumps to block 2"),
        "{detail}"
    );
    assert!(!run(result.path(), &["--calls-only", "--detail"])
        .status
        .success());
}
