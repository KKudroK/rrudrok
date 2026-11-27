use anyhow::Result;
use rusqlite::{params, Connection};

pub(super) fn store(db: &Connection) -> Result<()> {
    db.execute(
        "INSERT INTO relation_set VALUES(1,1,'rrudrok-identities-1','one-capture','building',NULL)",
        [],
    )?;
    for (name,left,right,query) in [
        ("task_fd","task","fd","SELECT p.fact_id,d.fact_id FROM fd_obs d JOIN fact p ON p.fact_set_id=1 AND p.capture_id=1 AND p.kind='task' AND p.natural_key=d.process_ref"),
        ("fd_socket","fd","socket","SELECT d.fact_id,s.fact_id FROM fd_obs d JOIN socket_obs s ON s.socket_addr=d.socket_addr WHERE d.socket_addr<>zeroblob(8)"),
        ("fd_inode","fd","file","SELECT d.fact_id,f.fact_id FROM fd_obs d JOIN file_obs f ON f.inode_addr=d.inode_addr WHERE d.inode_addr<>zeroblob(8)"),
        ("execution_object","task","object","SELECT t.fact_id,o.fact_id FROM object_obs o JOIN processes p ON p.target_id=o.target_ref JOIN fact t ON t.kind='task' AND t.fact_set_id=1 AND t.capture_id=1 AND t.natural_key=p.process_key"),
    ]{
        db.execute("INSERT INTO relation_type VALUES(1,?,'one_capture')",[name])?;
        db.execute("INSERT INTO relation_role VALUES(1,?,'owner',?,1,1)",params![name,left])?;
        db.execute("INSERT INTO relation_role VALUES(1,?,'resource',?,1,1)",params![name,right])?;
        let mut stmt=db.prepare(query)?;
        let mut rows=stmt.query([])?;
        let mut insert=db.prepare_cached("INSERT INTO relation(relation_set_id,fact_set_id,name,instance_key,status,time_order,reason)
                VALUES(1,1,?,?,'confirmed','unknown',?) RETURNING relation_id")?;
        let mut member=db.prepare_cached("INSERT INTO relation_member VALUES(?,1,1,?,?,0,?)")?;
        while let Some(row)=rows.next()? {
            let a:i64=row.get(0)?;let b:i64=row.get(1)?;
            let id:i64=insert.query_row(params![name,format!("{a}/{b}"),match name{
                "task_fd"=>"FD table records the process execution key","fd_socket"=>"same captured kernel socket address",
                "fd_inode"=>"same captured inode (multiple path aliases are possible)",_=>"decoded object belongs to the same runtime target"}],|r|r.get(0))?;
            member.execute(params![id,name,"owner",a])?;
            member.execute(params![id,name,"resource",b])?;
        }
    }
    db.execute_batch("INSERT INTO relation_type VALUES(1,'finding_source_event','one_capture');
        INSERT INTO relation_role VALUES(1,'finding_source_event','server_record','api',1,1);
        INSERT INTO relation(relation_set_id,fact_set_id,name,instance_key,status,time_order,reason)
        SELECT 1,1,'finding_source_event',c.chain_id,'confirmed','unknown','same host audit file, record offset and audit ID'
        FROM cross_layer_chains c WHERE json_extract(c.basis_json,'$.source.type')='apiserver_audit';
        INSERT INTO relation_member
        SELECT r.relation_id,1,1,r.name,'server_record',0,a.fact_id FROM relation r
        JOIN cross_layer_chains c ON c.chain_id=r.instance_key
        JOIN record_position p ON p.stream_key=CAST(json_extract(c.basis_json,'$.source.file_id') AS TEXT)
                             AND p.byte_offset=json_extract(c.basis_json,'$.source.offset')
        JOIN api_obs a ON a.fact_id=p.fact_id AND a.audit_id=json_extract(c.basis_json,'$.audit_id')
        WHERE r.name='finding_source_event';")?;
    db.execute(
        "UPDATE relation_set SET state='ready' WHERE relation_set_id=1",
        [],
    )?;
    Ok(())
}
