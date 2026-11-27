use super::coverage;
use anyhow::{Context, Result};
use rusqlite::{params, Connection};

// Each query describes exactly one already-decoded source row. Keep original record keys.
pub(super) struct Family {
    pub(super) table: &'static str,
    pub(super) key: &'static str,
    pub(super) kind: &'static str,
    columns: &'static str,
    values: &'static str,
    pub(super) projection: &'static [(&'static str, &'static str)],
}

pub(super) const FAMILIES: &[Family] = &[
    Family {
        table: "processes",
        key: "process_key",
        kind: "task",
        columns: "pid,ppid,start_ticks,task_addr,comm,cgroup_path,container_id,pod_uid",
        values: "s.host_pid,s.ppid,s.starttime_ticks,addr(s.task_address),s.comm,s.cgroup_path,s.container_id,s.pod_uid",
        projection: &[("host_pid", "pid"),("ppid", "ppid"),("starttime_ticks", "start_ticks"),("comm", "comm")],
    },
    Family {
        table: "kernel_fds",
        key: "id",
        kind: "fd",
        columns: "process_ref,fd,file_addr,inode_addr,socket_addr,path,unlinked",
        values: "s.process_key,s.fd,addr(s.file_address),addr(s.inode_address),addr(s.sk_address),s.path,s.unlinked",
        projection: &[("process_key", "process_ref"),("fd", "fd"),("path", "path"),("unlinked", "unlinked")],
    },
    Family {
        table: "kernel_files_dcache",
        key: "file_id",
        kind: "file",
        columns: "inode_addr,inode_no,path,size_bytes",
        values: "addr(s.inode_address),s.inode_number,s.path,s.size_bytes",
        projection: &[("path", "path"),("inode_number", "inode_no"),("size_bytes", "size_bytes")],
    },
    Family {
        table: "kernel_sockets",
        key: "id",
        kind: "socket",
        columns: "socket_addr,netns_ref,family,protocol,state,local_addr,local_port,remote_addr,remote_port",
        values: "addr(s.sock_address),s.netns_inum,s.family,s.protocol,s.state,s.src_ip,s.src_port,s.dst_ip,s.dst_port",
        projection: &[("family", "family"),("protocol", "protocol"),("state", "state"),("src_ip", "local_addr"),("src_port", "local_port"),("dst_ip", "remote_addr"),("dst_port", "remote_port")],
    },
    Family {
        table: "runtime_objects",
        key: "object_id",
        kind: "object",
        columns: "target_ref,address_space,address_be,type_name,object_kind",
        values: "s.target_id,'process_virtual',s.address,s.type_name,s.object_kind",
        projection: &[("target_id", "target_ref"),("address", "address_be"),("type_name", "type_name"),("object_kind", "object_kind")],
    },
    Family {
        table: "code_units",
        key: "unit_id",
        kind: "code_unit",
        columns: "target_ref,module_ref,symbol,unit_kind",
        values: "s.target_id,s.module_id,s.name,s.kind",
        projection: &[("target_id", "target_ref"),("module_id", "module_ref"),("name", "symbol"),("kind", "unit_kind")],
    },
    Family {
        table: "goroutines",
        key: "id",
        kind: "runtime_unit",
        columns: "target_ref,runtime_name,unit_ref,unit_kind,state,current_func",
        values: "s.target_id,'Go',s.goid,'goroutine',s.status_label,s.top_func_name",
        projection: &[("goid", "unit_ref"),("target_id", "target_ref"),("top_func_name", "current_func"),("status_label", "state")],
    },
    Family {
        table: "kernel_threads",
        key: "id",
        kind: "task_state",
        columns: "task_ref,state_family,member,value_ref",
        values: "s.process_key,'thread','tid',CAST(s.tid AS TEXT)",
        projection: &[],
    },
    Family {
        table: "printk_events",
        key: "id",
        kind: "system_event",
        columns: "source_kind,event_kind,sequence_no,result",
        values: "'printk','kernel_message',s.seq,s.message",
        projection: &[("message", "result"),("seq", "sequence_no")],
    },
];

pub(super) fn store(db: &Connection) -> Result<()> {
    // Upper half of the kernel address space must never pass through a signed SQL integer.
    db.create_scalar_function(
        "addr",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let value = ctx.get::<Option<String>>(0)?;
            Ok(value
                .as_deref()
                .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
                .map(|v| v.to_be_bytes().to_vec()))
        },
    )?;
    for family in FAMILIES.iter().filter(|family| family.kind != "code_unit") {
        store_family(db, family)?;
    }
    Ok(())
}

fn store_family(db: &Connection, x: &Family) -> Result<()> {
    let id = coverage(db, x.kind, "node", x.table, "unknown")?;
    // Coverage refers to the inspected index. Its completeness in RAM is unknown.
    let table = x.table;
    let k = x.key;
    let kind = x.kind;
    db.execute(&format!("INSERT INTO source_span(capture_id,input_id,span_key,form,record_locator)
             SELECT 1,i.input_id,?1||s.{k},'record',?1||s.{k} FROM {table} s,source_input i WHERE i.input_key='index'"),
            [format!("{table}/")])?;
    db.execute(&format!("INSERT INTO fact(fact_set_id,capture_id,kind,natural_key,primary_span,coverage_id,certainty,decoder,decoder_version)
             SELECT 1,1,?1,CAST(s.{k} AS TEXT),p.span_id,?2,'observed',?3,'1' FROM source_input i CROSS JOIN {table} s
             CROSS JOIN source_span p WHERE i.capture_id=1 AND i.input_key='index' AND p.input_id=i.input_id AND p.span_key=?4||s.{k}"),
             params![kind,id,table,format!("{table}/")])?;
    db.execute(&format!("INSERT INTO {kind}_obs(fact_id,{}) SELECT f.fact_id,{} FROM {table} s
            CROSS JOIN fact f WHERE f.fact_set_id=1 AND f.capture_id=1 AND f.kind=?1 AND f.natural_key=CAST(s.{k} AS TEXT)",x.columns,x.values),
            [kind]).with_context(||format!("type observations from {table}"))?;
    Ok(())
}

pub(super) fn finish_extraction(db: &Connection) -> Result<()> {
    // Recovered ELF files contribute symbols alongside those decoded from process cores.
    for family in FAMILIES.iter().filter(|family| family.kind == "code_unit") {
        store_family(db, family)?;
    }
    super::index_records(db)?;
    db.execute_batch("INSERT INTO fact_proof SELECT f.fact_id,1,s.span_id,'decoded_record',0 FROM runtime_objects o
        JOIN fact f ON f.fact_set_id=1 AND f.capture_id=1 AND f.kind='object' AND f.natural_key=o.object_id
        JOIN record_refs r ON r.record_id=o.record_id JOIN source_input i ON i.input_key='pack:'||r.path
        JOIN source_span s ON s.input_id=i.input_id AND s.span_key=r.record_id;
        INSERT INTO fact_proof SELECT f.fact_id,1,s.span_id,'decoded_record',0 FROM code_units u
        JOIN fact f ON f.fact_set_id=1 AND f.capture_id=1 AND f.kind='code_unit' AND f.natural_key=u.unit_id
        JOIN record_refs r ON r.record_id=u.record_id JOIN source_input i ON i.input_key='pack:'||r.path
        JOIN source_span s ON s.input_id=i.input_id AND s.span_key=r.record_id;")?;
    Ok(())
}
