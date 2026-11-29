-- One atomic selector. Select the active observations and their relationships.
CREATE TABLE published (
    slot INTEGER PRIMARY KEY CHECK (slot=1), relation_set_id INTEGER, fact_set_id INTEGER NOT NULL REFERENCES fact_set,
    FOREIGN KEY (relation_set_id,fact_set_id) REFERENCES relation_set(relation_set_id,fact_set_id)
) STRICT;
CREATE VIEW current_fact AS
SELECT f.* FROM fact f JOIN published p ON p.fact_set_id=f.fact_set_id;
CREATE VIEW current_relation AS
SELECT r.* FROM relation r JOIN published p ON p.relation_set_id=r.relation_set_id;
CREATE VIEW fact_origin AS
SELECT f.fact_set_id,f.capture_id,f.fact_id,s.input_id FROM fact f JOIN source_span s ON s.span_id=f.primary_span
UNION ALL
SELECT f.fact_set_id,f.capture_id,f.fact_id,s.input_id FROM fact_proof p JOIN fact f USING(fact_id)
JOIN source_span s ON s.span_id=p.span_id
UNION ALL
SELECT f.fact_set_id,f.capture_id,f.fact_id,s.input_id FROM member_value v JOIN fact f USING(fact_id)
JOIN source_span s ON s.span_id=v.span_id
UNION ALL
SELECT f.fact_set_id,f.capture_id,f.fact_id,l.input_id FROM structure_obs o JOIN fact f USING(fact_id)
JOIN type_layout l USING(layout_id);
CREATE VIEW fact_issue AS
SELECT f.fact_set_id, f.fact_id, 'missing_typed_detail' AS issue FROM fact f
WHERE NOT EXISTS (SELECT 1 FROM fact_detail_index i WHERE i.fact_id=f.fact_id)
UNION ALL
SELECT f.fact_set_id,f.fact_id,'undeclared_input' FROM fact_origin f
WHERE NOT EXISTS (SELECT 1 FROM fact_input i WHERE i.fact_set_id=f.fact_set_id
                  AND i.capture_id=f.capture_id AND i.input_id=f.input_id);
CREATE VIEW capture_issue AS
SELECT c.fact_set_id,c.capture_id,'no_declared_input' AS issue FROM fact_capture c
WHERE NOT EXISTS (SELECT 1 FROM fact_input i WHERE i.fact_set_id=c.fact_set_id AND i.capture_id=c.capture_id)
UNION ALL
SELECT c.fact_set_id,c.capture_id,'native_inputs_missing' FROM fact_capture c JOIN fact_set g USING(fact_set_id)
WHERE g.input_mode='native' AND 4<>(SELECT count(DISTINCT s.role) FROM fact_input i JOIN source_input s USING(input_id)
  WHERE i.fact_set_id=c.fact_set_id AND i.capture_id=c.capture_id AND s.availability='available'
    AND s.role IN ('core','pod_manifest','lime','isf'))
UNION ALL
SELECT i.fact_set_id,i.capture_id,'unbound_native_core' FROM fact_input i JOIN source_input s USING(input_id)
JOIN fact_set g USING(fact_set_id) WHERE g.input_mode='native' AND s.role='core' AND NOT EXISTS
 (SELECT 1 FROM core_binding b WHERE b.fact_set_id=i.fact_set_id AND b.capture_id=i.capture_id AND b.core_input=i.input_id)
UNION ALL
SELECT b.fact_set_id,b.capture_id,'wrong_binding_role' FROM core_binding b JOIN source_input s ON s.input_id=b.core_input
 JOIN source_input m ON m.input_id=b.pod_manifest WHERE s.role<>'core' OR m.role<>'pod_manifest';
CREATE VIEW relation_issue AS
SELECT r.relation_set_id,r.relation_id,'role_count' AS issue
FROM relation r JOIN relation_role d USING(relation_set_id,name)
LEFT JOIN relation_member m ON m.relation_id=r.relation_id AND m.role=d.role
GROUP BY r.relation_id,d.role
HAVING count(m.fact_id)<d.min_count OR count(m.fact_id)>d.max_count
UNION ALL
SELECT r.relation_set_id,r.relation_id,'empty_contract_or_members' FROM relation r
WHERE NOT EXISTS (SELECT 1 FROM relation_member m WHERE m.relation_id=r.relation_id)
UNION ALL
SELECT m.relation_set_id,m.relation_id,'member_kind' FROM relation_member m
JOIN relation_role d USING(relation_set_id,name,role) JOIN fact f ON f.fact_id=m.fact_id
WHERE f.kind<>d.required_kind
UNION ALL
SELECT m.relation_set_id,m.relation_id,'unverified_member' FROM relation_member m
JOIN relation r USING(relation_id) JOIN fact f ON f.fact_id=m.fact_id
WHERE r.status='confirmed' AND f.certainty<>'observed'
UNION ALL
SELECT m.relation_set_id,m.relation_id,'mixed_capture' FROM relation_member m
JOIN relation_type t USING(relation_set_id,name) JOIN fact f ON f.fact_id=m.fact_id
WHERE t.scope_policy='one_capture' GROUP BY m.relation_id HAVING count(DISTINCT f.capture_id)>1;
CREATE TRIGGER start_fact_set BEFORE INSERT ON fact_set WHEN NEW.state<>'building'
BEGIN SELECT RAISE(ABORT,'new generation must start building'); END;
CREATE TRIGGER finish_fact_set BEFORE UPDATE ON fact_set WHEN OLD.state<>'building'
BEGIN SELECT RAISE(ABORT,'generation already closed'); END;
CREATE TRIGGER start_relation_set BEFORE INSERT ON relation_set WHEN NEW.state<>'building'
BEGIN SELECT RAISE(ABORT,'new generation must start building'); END;
CREATE TRIGGER finish_relation_set BEFORE UPDATE ON relation_set WHEN OLD.state<>'building'
BEGIN SELECT RAISE(ABORT,'generation already closed'); END;
CREATE TRIGGER fact_seal BEFORE UPDATE OF state ON fact_set WHEN NEW.state='ready'
BEGIN
 SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM fact_capture WHERE fact_set_id=NEW.fact_set_id)
 OR EXISTS (SELECT 1 FROM capture_issue WHERE fact_set_id=NEW.fact_set_id)
 OR EXISTS (SELECT 1 FROM fact_capture fc WHERE fc.fact_set_id=NEW.fact_set_id
            AND NOT EXISTS (SELECT 1 FROM read_coverage rc WHERE rc.fact_set_id=fc.fact_set_id AND rc.capture_id=fc.capture_id))
 OR EXISTS (SELECT 1 FROM fact_issue WHERE fact_set_id=NEW.fact_set_id)
 THEN RAISE(ABORT,'unready fact set') END;
END;
CREATE TRIGGER relation_seal BEFORE UPDATE OF state ON relation_set WHEN NEW.state='ready'
BEGIN
 SELECT CASE WHEN (SELECT state FROM fact_set WHERE fact_set_id=NEW.fact_set_id)<>'ready'
 OR EXISTS (SELECT 1 FROM relation_issue WHERE relation_set_id=NEW.relation_set_id)
 THEN RAISE(ABORT,'unready relation set') END;
END;
CREATE TRIGGER publish_insert BEFORE INSERT ON published
BEGIN
 SELECT CASE WHEN (SELECT state FROM fact_set WHERE fact_set_id=NEW.fact_set_id)<>'ready'
 OR (NEW.relation_set_id IS NOT NULL AND (SELECT state FROM relation_set WHERE relation_set_id=NEW.relation_set_id)<>'ready')
 THEN RAISE(ABORT,'unready publication') END;
END;
CREATE TRIGGER publish_update BEFORE UPDATE ON published
BEGIN
 SELECT CASE WHEN (SELECT state FROM fact_set WHERE fact_set_id=NEW.fact_set_id)<>'ready'
 OR (NEW.relation_set_id IS NOT NULL AND (SELECT state FROM relation_set WHERE relation_set_id=NEW.relation_set_id)<>'ready')
 THEN RAISE(ABORT,'unready publication') END;
END;
