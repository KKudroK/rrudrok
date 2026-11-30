use anyhow::Result;
use rrudrok_core::elf_core::PodTarget;
use rusqlite::{params, Connection};

const INSERT_FILES: &str = "
WITH selected AS (
    SELECT p.process_key FROM memory_sources s JOIN processes p
      ON p.target_id=s.target_id AND p.core_input_id=s.input_id
    WHERE s.input_id=?1 AND s.address_space='process_virtual' AND p.target_id=?2
      AND p.host_pid=?3 AND p.starttime_ticks=?4 AND ?4>0 AND p.match_status='matched'
), files AS (
    SELECT k.id,k.process_key,k.fd,k.file_address,
        substr('0000000000000000'||lower(substr(k.file_address,3)),-16) AS file_key,
        (SELECT count(DISTINCT other.file_address) FROM kernel_fds other
            WHERE other.observed_process_key=k.process_key AND other.process_key=k.process_key AND other.fd=k.fd) AS file_count,
        (SELECT CASE WHEN count(DISTINCT o.resource_id)=1 THEN min(o.resource_id) END
            FROM resource_owners o WHERE o.process_key=k.process_key AND o.fd=k.fd
            AND o.binding_pointer=k.binding_pointer
            AND o.observation_pointer=k.process_key||':fd:'||k.fd||':'||k.file_address) AS resource_id
    FROM selected p JOIN kernel_fds k ON k.process_key=p.process_key AND k.observed_process_key=p.process_key
    WHERE k.host_pid=?3 AND (SELECT count(*) FROM selected)=1 AND substr(lower(k.file_address),1,2)='0x'
        AND length(k.file_address) BETWEEN 3 AND 18 AND substr(lower(k.file_address),3) NOT GLOB '*[^0123456789abcdef]*'
), paths AS (
    SELECT f.*,d.target_type,d.target_address,d.detail AS symbol
    FROM files f
    LEFT JOIN kernel_field_reads op ON op.owner_type='file' AND op.owner_address=f.file_key
        AND op.member='f_op' AND op.status='observed' AND op.value_kind='pointer'
        AND op.target_type='file_operations' AND op.target_address IS NOT NULL
    LEFT JOIN kernel_field_reads d ON f.file_count=1 AND f.resource_id IS NOT NULL
        AND op.target_address IS NOT NULL AND d.owner_type='file' AND d.owner_address=f.file_key
        AND d.member='private_data' AND d.status='observed' AND d.value_kind='pointer'
        AND d.target_address IS NOT NULL AND d.target_address!='0000000000000000'
        AND (d.target_type,d.detail) IN (('pipe_inode_info','pipefifo_fops'),('eventfd_ctx','eventfd_fops'),('eventpoll','eventpoll_fops'))
)
INSERT INTO memory_resource_files(fd_row_id,input_id,fd_number,file_key,resource_id,status,target_type,target_address,f_op_symbol)
SELECT id,?1,fd,file_key,resource_id, CASE WHEN file_count>1 THEN 'ambiguous_fd'
    WHEN target_type IS NOT NULL THEN 'typed_private_data' ELSE 'file_observed' END,
    target_type,target_address,symbol FROM paths";

const INSERT_OBJECTS:&str = "
INSERT INTO memory_resource_objects(fd_row_id,binding_id,object_id)
SELECT f.fd_row_id,b.binding_id,o.object_id
FROM memory_resource_files f JOIN kernel_fds k ON k.id=f.fd_row_id
JOIN processes p ON p.process_key=k.process_key AND p.core_input_id=f.input_id AND p.runtime_family='go'
JOIN runtime_resource_bindings b ON b.process_key=p.process_key AND b.target_id=p.target_id AND b.fd_number=k.fd
    AND b.resource_id=f.resource_id AND b.binding_kind='handle_fd_match' AND b.status='linked' AND b.confidence='HIGH'
JOIN record_refs proof ON proof.record_id=b.record_id AND proof.input_id=f.input_id AND proof.target_id=p.target_id
JOIN runtime_objects o ON o.object_id=b.object_id AND o.target_id=p.target_id AND o.input_id=f.input_id
    AND o.status='observed' AND o.engine='runtime'
WHERE f.status!='ambiguous_fd'";

pub(crate) fn link(db: &Connection, targets: &[PodTarget]) -> Result<()> {
    let mut write = db.prepare_cached(INSERT_FILES)?;
    let mut done = std::collections::HashSet::new();
    for target in targets {
        if done.insert(&target.target_id) {
            write.execute(params![
                format!("core:{}", target.target_id),
                target.target_id,
                target.host_pid,
                target.starttime_ticks
            ])?;
        }
    }
    db.execute(INSERT_OBJECTS, [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_each_resource_edge_and_keeps_ambiguity() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("
            PRAGMA foreign_keys=ON;
            CREATE TABLE inputs(input_id TEXT PRIMARY KEY);
            CREATE TABLE processes(process_key TEXT PRIMARY KEY,target_id,core_input_id,host_pid INTEGER,starttime_ticks INTEGER,match_status,runtime_family);
            CREATE TABLE kernel_fds(id INTEGER PRIMARY KEY,process_key,host_pid,fd,file_address,binding_pointer);
            CREATE TABLE resource_owners(process_key,fd,resource_id,binding_pointer,observation_pointer);
            CREATE TABLE resources(resource_id TEXT PRIMARY KEY);
            CREATE TABLE runtime_resource_bindings(binding_id TEXT PRIMARY KEY,process_key,target_id,resource_id,fd_number,object_id,record_id,binding_kind,status,confidence);
            CREATE TABLE runtime_objects(object_id TEXT PRIMARY KEY,input_id,target_id,engine,status);
            CREATE TABLE record_refs(record_id TEXT PRIMARY KEY,input_id,target_id);
        ")?;
        db.execute_batch(include_str!("../sql/core_inventory.sql"))?;
        db.execute_batch(include_str!("../sql/kernel_inventory.sql"))?;
        db.execute_batch(include_str!("../sql/memory_resources.sql"))?;
        db.execute_batch("
            INSERT INTO inputs VALUES('core:A'),('core:B');
            INSERT INTO memory_sources VALUES('core:A','process_virtual','A','complete',NULL),('core:B','process_virtual','B','complete',NULL);
            INSERT INTO processes VALUES('P','A','core:A',7,10,'matched','go'),('Q','B','core:B',7,413,'matched','go');
            INSERT INTO kernel_fds VALUES(1,'P',7,1,'0x123','/a','P'),(2,'P',7,2,'0x456','/b','P'),
                (3,'P',7,2,'0x789','/c','P'),(4,'P',7,8,'0x123','/fallback','Q');
            INSERT INTO resources VALUES('R');
            INSERT INTO resource_owners VALUES('P',1,'R','/a','P:fd:1:0x123'),('P',2,'R','/b','P:fd:2:0x456'),('P',2,'R','/c','P:fd:2:0x789');
            INSERT INTO kernel_field_reads(owner_type,owner_address,member,status,value_kind,target_type,target_address,detail)
                VALUES('file','0000000000000123','f_op','observed','pointer','file_operations','0000000000000aaa',NULL),
                    ('file','0000000000000123','private_data','observed','pointer','eventfd_ctx','0000000000000bbb','eventfd_fops');
            INSERT INTO record_refs VALUES('proof','core:A','A');
            INSERT INTO runtime_objects VALUES('obj','core:A','A','runtime','observed'),('reused','core:B','B','runtime','observed');
            INSERT INTO runtime_resource_bindings VALUES
                ('yes','P','A','R',1,'obj','proof','handle_fd_match','linked','HIGH'),
                ('wrong_input','P','A','R',1,'reused','proof','handle_fd_match','linked','HIGH'),
                ('ambiguous','P','A','R',2,'obj','proof','handle_fd_match','linked','HIGH');
        ")?;
        let write = |ticks: i64| db.execute(INSERT_FILES, params!["core:A", "A", 7, ticks]);
        assert_eq!(write(0)?, 0);
        assert_eq!(write(413)?, 0);
        assert_eq!(write(10)?, 3);
        assert_eq!(db.execute(INSERT_OBJECTS, [])?, 1);
        assert_eq!(
            db.query_row("SELECT binding_id FROM memory_resource_objects", [], |r| {
                r.get::<_, String>(0)
            })?,
            "yes"
        );
        let statuses = db
            .prepare("SELECT status FROM memory_resource_files ORDER BY fd_row_id")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            statuses,
            ["typed_private_data", "ambiguous_fd", "ambiguous_fd"]
        );
        db.execute_batch("DELETE FROM memory_resource_objects; DELETE FROM memory_resource_files; UPDATE kernel_field_reads SET status='unreadable',target_address=NULL WHERE member='f_op';")?;
        write(10)?;
        assert_eq!(
            db.query_row(
                "SELECT status FROM memory_resource_files WHERE fd_row_id=1",
                [],
                |r| r.get::<_, String>(0)
            )?,
            "file_observed"
        );
        Ok(())
    }
}
