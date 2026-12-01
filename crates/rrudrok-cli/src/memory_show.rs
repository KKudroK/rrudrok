//! DB-only inventory lookup and retained process-object search.

use crate::render::Colorizer;
use crate::ShowCmd;
use anyhow::{ensure, Context, Result};
use clap::Args;
use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::{
    reader::{CaseRuntimeObjectEntry, MAX_MEMORY_READ_BYTES},
    AnalysisReader, QueryFilter,
};
use serde_json::Value;

#[derive(Args)]
#[command(
    after_help = "Examples:\n  rrudrok show memory\n  rrudrok show memory --input lime:primary --node worker\n  rrudrok show memory --input lime:primary --address 0x100000 --length 128 --node worker\n  rrudrok show memory --fields --type sock --field sk_filter\n  rrudrok show memory --filters --presence attached\n  rrudrok show memory --input CORE_INPUT_ID --threads\n  rrudrok show memory --input CORE_INPUT_ID --resources --fd 6\n  rrudrok show memory --input CORE_INPUT_ID --notes\n  rrudrok show memory --pod api QUERY"
)]
pub(super) struct MemoryArgs {
    /// Address, object ID, or text to find in a Pod's recovered runtime objects
    #[arg(conflicts_with_all=["input","structures","fields","filters","address","type_name"])]
    pub(super) query: Option<String>,
    /// Exact saved input ID from show memory. Lists its regions by default.
    #[arg(long,conflicts_with_all=["fields","structures","filters"])]
    input: Option<String>,
    /// Hexadecimal address, or segment-relative hexadecimal offset when reading note bytes
    #[arg(long,value_parser=parse_address,conflicts_with_all=["structures","filters"])]
    address: Option<u64>,
    /// Number of bytes to read (default 64; maximum 65536)
    #[arg(long,requires="address",conflicts_with="fields",value_parser=clap::value_parser!(u32).range(1..=65536))]
    length: Option<u32>,
    /// Index of the region containing the address, or of the Core note segment
    #[arg(long,requires_all=["input","address"])]
    region: Option<u64>,
    /// List kernel structures with saved layouts and their virtual addresses
    #[arg(long, conflicts_with_all = ["fields", "filters"])]
    structures: bool,
    /// List fields decoded from kernel memory and their original source offsets
    #[arg(long, conflicts_with = "filters")]
    fields: bool,
    /// List socket packet filter inventories (`sk_filter`, `bpf_prog`, `orig_prog` cBPF bytecode)
    #[arg(long)]
    filters: bool,
    /// Filter `--filters` output by filter presence (`attached`, `none`, `unreadable`, `invalid_pointer`)
    #[arg(long, requires = "filters")]
    presence: Option<String>,
    /// Exact kernel structure type (or filter kind with `--filters`)
    #[arg(long = "type")]
    type_name: Option<String>,
    /// Select an exact field name
    #[arg(long, requires = "fields")]
    field: Option<String>,
    /// List Core notes, or read note segment bytes with --region, --address and --length
    #[arg(long,requires="input",conflicts_with_all=["gaps","mappings"])]
    notes: bool,
    /// List saved omissions and the collector's original reason and errno
    #[arg(long, requires = "input", conflicts_with = "address")]
    gaps: bool,
    /// List file-backed address ranges recorded in a Core NT_FILE note
    #[arg(long,requires="input",conflicts_with_all=["address","gaps"])]
    mappings: bool,
    /// Show sampled thread instruction and stack addresses and matched code and files
    #[arg(long,requires="input",conflicts_with_all=["address","gaps","mappings","notes"])]
    threads: bool,
    /// Read a process FD, its Go references and the observed kernel resource state
    #[arg(long,requires="input",conflicts_with_all=["address","gaps","mappings","notes","threads"])]
    resources: bool,
    /// Select a file descriptor in the selected Core's process
    #[arg(long,requires="resources",value_parser=clap::value_parser!(i64).range(0..))]
    fd: Option<i64>,
}

fn parse_address(s: &str) -> Result<u64, String> {
    let value = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(value, 16)
        .map_err(|_| "Expected a hexadecimal address in the unsigned 64-bit range".into())
}

pub(super) fn dispatch(
    reader: &AnalysisReader,
    cmd: &ShowCmd,
    filter: &QueryFilter,
    args: &MemoryArgs,
    json_out: bool,
    col: &Colorizer,
) -> Result<()> {
    if let Some(query) = args.query.as_deref() {
        return show(reader, cmd, query, json_out, col);
    }
    let node = cmd.node.as_deref();
    let limit = filter.effective_limit();
    ensure!(
        args.fields || args.structures || args.filters || args.type_name.is_none(),
        "Use --type with --structures, --fields, or --filters."
    );
    ensure!(
        args.fields || args.input.is_some() || args.address.is_none(),
        "Reading bytes requires an exact --input."
    );
    if args.input.is_some() || args.fields || args.structures {
        ensure!(cmd.target_id.is_none() && cmd.pod.is_none() && cmd.pid.is_none(),
            "Use show memory with process filters to find an input ID. Select that input to inspect its contents.");
    }
    if args.filters {
        ensure!(
            cmd.target_id.is_none() && cmd.pod.is_none(),
            "Use --node, --presence, --type, or --pid with show memory --filters."
        );
    }
    let (label, data) = if let Some(input) = args.input.as_deref() {
        if let Some(address) = args.address {
            ensure!(
                cmd.offset == 0 && cmd.limit.is_none() && !cmd.all,
                "Page bytes with --address and --length. Row pagination applies to lists."
            );
            let length = args.length.unwrap_or(64) as usize;
            ensure!(
                length <= MAX_MEMORY_READ_BYTES,
                "Requested byte window is too large."
            );
            let bytes = if args.notes {
                let segment=args.region.context("Reading note bytes requires the --region segment index from the notes listing.")?;
                reader.memory_note_bytes(node, input, segment, address, length)?
            } else {
                reader.memory_bytes(node, input, args.region, address, length)?
            };
            if json_out {
                println!("{}", serde_json::to_string_pretty(&bytes)?);
            } else if args.notes {
                println!(
                    "Core note segment {}  source offset {}  {} bytes",
                    display(&bytes, "region"),
                    display(&bytes, "source_offset"),
                    display(&bytes, "byte_length")
                );
                print_hex(&bytes)?;
            } else {
                println!(
                    "{}  {}  {} bytes",
                    display(&bytes, "address_space"),
                    display(&bytes, "address"),
                    length
                );
                for chunk in bytes["chunks"].as_array().context("Missing byte windows")? {
                    println!(
                        "{}  {} bytes  {}  source offset {}",
                        display(chunk, "address"),
                        display(chunk, "length"),
                        display(chunk, "status"),
                        display(chunk, "source_offset")
                    );
                    print_hex(chunk)?;
                }
            }
            return Ok(());
        }
        if args.resources {
            (
                "Process resources",
                reader.memory_resources(node, input, args.fd, cmd.offset, limit)?,
            )
        } else if args.threads {
            (
                "Captured threads",
                reader.memory_thread_context(node, input, cmd.offset, limit)?,
            )
        } else if args.mappings {
            (
                "Core file mappings",
                reader.memory_file_mappings(node, input, cmd.offset, limit)?,
            )
        } else if args.gaps {
            (
                "Memory gaps",
                reader.memory_gaps(node, input, cmd.offset, limit)?,
            )
        } else if args.notes {
            (
                "Core notes",
                reader.memory_notes(node, input, cmd.offset, limit)?,
            )
        } else {
            (
                "Memory regions",
                reader.memory_regions(node, input, cmd.offset, limit)?,
            )
        }
    } else if args.fields {
        (
            "Kernel fields",
            reader.memory_fields(
                node,
                args.type_name.as_deref(),
                args.address,
                args.field.as_deref(),
                cmd.offset,
                limit,
            )?,
        )
    } else if args.filters {
        (
            "Socket filters",
            reader.memory_socket_filters(
                node,
                args.presence.as_deref(),
                args.type_name.as_deref(),
                cmd.pid,
                cmd.offset,
                limit,
            )?,
        )
    } else if args.structures {
        (
            "Kernel structures",
            reader.memory_structures(node, args.type_name.as_deref(), cmd.offset, limit)?,
        )
    } else {
        ("Memory inputs", reader.memory_sources(filter)?)
    };
    if json_out {
        println!("{}", serde_json::to_string_pretty(&data)?);
        return Ok(());
    }
    println!("{label}  ({} rows, offset {})", data.len(), cmd.offset);
    if args.threads && !data.is_empty() {
        for owner in data[0]["processes"].as_array().into_iter().flatten() {
            println!(
                "Process {}  Pod {}/{}  UID {}",
                display(owner, "host_pid"),
                display(owner, "namespace"),
                display(owner, "pod"),
                display(owner, "pod_uid")
            );
        }
        println!(
            "{:>8}  {:<18}  {:<18}  Location",
            "TID", "Instruction", "Stack"
        );
    }
    for row in &data {
        if args.resources {
            println!(
                "FD {}  PID {}  Pod {}  {}  {}",
                display(row, "fd"),
                display(row, "host_pid"),
                display(row, "pod_uid"),
                if row["target_type"].is_null() {
                    display(row, "kind")
                } else {
                    display(row, "target_type")
                },
                display(row, "status")
            );
            if !row["path"].is_null() {
                println!("  File  {}", display(row, "path"));
            }
            for object in row["go_objects"].as_array().into_iter().flatten() {
                println!(
                    "  Go  {}  {}",
                    display(object, "type_name"),
                    display(object, "object_id")
                );
            }
            for field in row["fields"].as_array().into_iter().flatten() {
                println!(
                    "  {} = {}  {}",
                    display(field, "member"),
                    display(field, "value"),
                    display(field, "status")
                );
            }
            if !row["capture_time_relation"].is_null() {
                println!(
                    "  Capture window  {}  skew_ns={}",
                    display(row, "capture_time_relation"),
                    display(row, "capture_skew_ns")
                );
            }
        } else if args.filters {
            println!(
                "sock {}  {}/{}  presence={}  kind={}  owner_pid={}  fd={}  owners={}  bytecode={}",
                display(row, "sock_address"),
                display(row, "family"),
                display(row, "protocol"),
                display(row, "filter_presence"),
                display(row, "filter_kind"),
                display(row, "primary_host_pid"),
                display(row, "primary_fd"),
                display(row, "owner_count"),
                display(row, "bytecode_status"),
            );
            if !row["orig_insn_len"].is_null() || !row["decoded_summary"].is_null() {
                println!(
                    "  bpf_prog={}  orig_insn={}  bytes={}  lime_off={}  summary={}",
                    display(row, "bpf_prog_address"),
                    display(row, "orig_insn_len"),
                    display(row, "orig_bytecode_byte_len"),
                    display(row, "orig_bytecode_source_offset"),
                    display(row, "decoded_summary"),
                );
            }
        } else if args.threads {
            let loc = ["functions", "instruction_files"]
                .iter()
                .filter_map(|key| join_names(row, key))
                .collect::<Vec<_>>()
                .join("  ");
            println!(
                "{:>8}  {:<18}  {:<18}  {}",
                display(row, "tid"),
                display(row, "instruction_address"),
                display(row, "stack_address"),
                if loc.is_empty() { "-" } else { &loc }
            );
            if let Some(files) = join_names(row, "stack_files") {
                println!("          Stack file  {files}");
            }
            if let Some(owners) = join_names(row, "go_stack_matches") {
                println!("          Go stack address matches goroutine {owners}");
            }
        } else if args.gaps {
            println!(
                "{}  {} bytes  {}  {}  {}  errno {}",
                display(row, "address"),
                display(row, "length"),
                display(row, "status"),
                display(row, "origin"),
                display(row, "reason"),
                display(row, "errno")
            );
        } else if args.notes {
            println!(
                "segment {}  {}  {}  source offset {}  {} bytes",
                display(row, "region"),
                display(row, "kind"),
                display(row, "decode_state"),
                display(row, "descriptor_offset"),
                display(row, "descriptor_size")
            );
            if !row["segment_issue"].is_null() {
                println!("  {}", display(row, "segment_issue"));
            }
            for value in row["fields"].as_array().into_iter().flatten() {
                println!(
                    "  {} = {}  ({} bytes at descriptor +{})",
                    display(value, "name"),
                    display(value, "value"),
                    display(value, "byte_length"),
                    display(value, "descriptor_offset")
                );
            }
            for key in ["register_file_matches", "instruction_function_matches"] {
                for hit in row[key].as_array().into_iter().flatten() {
                    println!(
                        "  {key}  {}",
                        crate::terminal::display_safe(&safe_text(&hit.to_string()))
                    );
                }
            }
            if row["file_mappings"].as_u64().is_some_and(|n| n > 0) {
                println!(
                    "  {} file mappings  (--mappings)",
                    display(row, "file_mappings")
                );
            }
        } else if args.fields {
            println!(
                "{} {}  {} = {}  {}",
                display(row, "type"),
                display(row, "address"),
                display(row, "member"),
                display(row, "value"),
                display(row, "status")
            );
            if !row["bytes_hex"].is_null() {
                println!("  Bytes {}", display(row, "bytes_hex"));
            }
            if !row["detail"].is_null() {
                println!("  {}", display(row, "detail"));
            }
            for span in row["spans"].as_array().into_iter().flatten() {
                println!(
                    "  {} bytes  physical {}  source offset {}",
                    display(span, "length"),
                    display(span, "physical_address"),
                    display(span, "source_offset")
                );
            }
        } else if args.mappings {
            println!(
                "{}..{}  {}  file page offset {} (page size {})",
                display(row, "start_address"),
                display(row, "end_address"),
                display(row, "path"),
                display(row, "file_page_offset"),
                display(row, "page_size")
            );
        } else if args.structures {
            println!(
                "{}  {}  {}/{} bits present",
                display(row, "type"),
                display(row, "address"),
                row["available_bytes"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_mul(8),
                display(row, "size_bits")
            );
        } else if args.input.is_some() {
            println!(
                "region {}  {}  {} bytes  {}  source offset {}  flags {}",
                display(row, "region"),
                display(row, "address"),
                display(row, "length"),
                display(row, "kind"),
                display(row, "source_offset"),
                display(row, "flags")
            );
        } else {
            let capture = if row["node_id"].is_null() {
                "node"
            } else {
                "node_id"
            };
            println!(
                "{}  {}  {}  {}  {} regions",
                display(row, capture),
                display(row, "input_id"),
                display(row, "address_space"),
                display(row, "status"),
                display(row, "regions")
            );
            if !row["detail"].is_null() {
                println!("  {}", display(row, "detail"));
            }
        }
    }
    if !cmd.all && data.len() == limit {
        println!("Next page: --offset {}", cmd.offset.saturating_add(limit));
    }
    Ok(())
}

fn join_names(row: &Value, key: &str) -> Option<String> {
    let names = row[key]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(|s| crate::terminal::display_safe(&safe_text(s)).replace('\n', "\\n"))
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(", "))
}

fn print_hex(data: &Value) -> Result<()> {
    if let Some(hex) = data["bytes_hex"].as_str() {
        for line in hex.as_bytes().chunks(64) {
            println!("  {}", std::str::from_utf8(line)?);
        }
    }
    Ok(())
}

fn display(row: &Value, key: &str) -> String {
    let v = &row[key];
    if v.is_null() {
        return "-".to_owned();
    }
    match v.as_str() {
        Some(s) => crate::terminal::display_safe(&safe_text(s)).replace('\n', "\\n"),
        None => v.to_string(),
    }
}

fn retained_text(object: &CaseRuntimeObjectEntry) -> Vec<&str> {
    object
        .detail
        .as_ref()
        .and_then(|detail| detail.get("text"))
        .and_then(|text| text.as_array())
        .map(|texts| {
            texts
                .iter()
                .filter_map(|item| item.get("text").and_then(|text| text.as_str()))
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn show(
    reader: &AnalysisReader,
    cmd: &ShowCmd,
    query: &str,
    json_out: bool,
    col: &Colorizer,
) -> Result<()> {
    let pod = cmd
        .pod
        .as_deref()
        .context("Memory search requires --pod <POD>")?;
    let case = reader.pod_case_on_node(pod, cmd.node.as_deref())?;
    let needle = query.to_lowercase();
    let matches: Vec<_> = case
        .runtime_objects
        .iter()
        .filter(|object| {
            cmd.target_id
                .as_deref()
                .is_none_or(|tid| object.target_id == tid)
        })
        .filter(|object| {
            object
                .address
                .as_deref()
                .is_some_and(|s| s.to_lowercase().contains(&needle))
                || object.object_id.to_lowercase().contains(&needle)
                || object.summary_text.to_lowercase().contains(&needle)
                || retained_text(object)
                    .iter()
                    .any(|text| text.to_lowercase().contains(&needle))
        })
        .collect();
    let total = matches.len();
    let limit = if cmd.all {
        total
    } else {
        cmd.limit.map_or(if json_out { 50 } else { 8 }, |n| n.get())
    };
    let selected: Vec<_> = matches.into_iter().skip(cmd.offset).take(limit).collect();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&selected)?);
        return Ok(());
    }
    println!(
        "{}: {} of {} matches (offset {})",
        col.bold("Memory objects"),
        selected.len(),
        total,
        cmd.offset
    );
    if selected.is_empty() {
        if total == 0 {
            println!("No matching retained memory objects.");
        } else {
            println!("0 matches in requested slice (total {total}).");
        }
        return Ok(());
    }
    for object in &selected {
        println!(
            "{}  {}  {}  {}  {}",
            col.cyan(object.address.as_deref().unwrap_or("-")),
            safe_text(object.comm.as_deref().unwrap_or("-")),
            safe_text(object.runtime_family.as_deref().unwrap_or("-")),
            safe_text(&object.object_kind),
            col.badge(&object.status)
        );
        println!("  ID: {}", safe_text(&object.object_id));
        if !object.target_id.is_empty() {
            println!("  Target: {}", safe_text(&object.target_id));
        }
        if let Some(ty) = object.type_name.as_deref() {
            println!("  Type: {}", safe_text(ty));
        }
        let texts = retained_text(object);
        if texts.is_empty() {
            println!("  {}", safe_text(&object.summary_text));
        } else {
            for text in texts {
                println!("  {}", safe_text(text));
            }
        }
    }
    if cmd.offset + selected.len() < total {
        println!(
            "{}",
            col.dim(&format!(
                "Next: --offset {}   |   All matches: --all",
                cmd.offset + selected.len()
            ))
        );
    }
    Ok(())
}
