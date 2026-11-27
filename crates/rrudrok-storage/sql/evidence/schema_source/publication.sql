-- One atomic selector. Both downstream stages are optional.
CREATE TABLE published (
    slot INTEGER PRIMARY KEY CHECK (slot=1), relation_set_id INTEGER, fact_set_id INTEGER NOT NULL REFERENCES fact_set, eval_id INTEGER,
    CHECK(eval_id IS NULL OR relation_set_id IS NOT NULL),
    FOREIGN KEY (relation_set_id,fact_set_id) REFERENCES relation_set(relation_set_id,fact_set_id),
    FOREIGN KEY (eval_id,relation_set_id,fact_set_id) REFERENCES eval_set(eval_id,relation_set_id,fact_set_id)
) STRICT;
CREATE VIEW current_fact AS
SELECT f.* FROM fact f JOIN published p ON p.fact_set_id=f.fact_set_id;
CREATE VIEW current_relation AS
SELECT r.* FROM relation r JOIN published p ON p.relation_set_id=r.relation_set_id;
CREATE VIEW current_decision AS
SELECT d.* FROM decision d JOIN published p ON p.eval_id=d.eval_id;
CREATE VIEW current_chain AS
SELECT c.* FROM behavior_chain c JOIN published p ON p.eval_id=c.eval_id;
CREATE VIEW decision_fact AS
SELECT c.decision_id,s.fact_id FROM rule_check c JOIN operand o USING(check_id)
JOIN operand_source s USING(operand_id) WHERE s.fact_id IS NOT NULL
UNION
SELECT c.decision_id,m.fact_id FROM rule_check c JOIN operand o USING(check_id)
JOIN operand_source s USING(operand_id) JOIN relation_member m USING(relation_id);
CREATE VIEW chain_issue AS
SELECT c.eval_id,c.chain_id,'too_few_steps' AS issue FROM behavior_chain c
LEFT JOIN chain_step s USING(chain_id) GROUP BY c.chain_id HAVING count(s.step_no)<2
UNION ALL
SELECT s.eval_id,s.chain_id,'unmatched_step' FROM chain_step s JOIN decision d USING(decision_id)
WHERE d.verdict<>'matched'
UNION ALL
SELECT s.eval_id,s.chain_id,'disconnected_step' FROM chain_step s
WHERE s.step_no<>(SELECT min(first.step_no) FROM chain_step first WHERE first.chain_id=s.chain_id)
AND NOT EXISTS (SELECT 1 FROM chain_edge e WHERE e.chain_id=s.chain_id AND e.to_step=s.step_no)
UNION ALL
SELECT e.eval_id,e.chain_id,'unverified_pivot' FROM chain_edge e
LEFT JOIN fact f USING(fact_id) LEFT JOIN relation r USING(relation_id)
WHERE f.certainty<>'observed' OR r.status<>'confirmed'
UNION ALL
SELECT e.eval_id,e.chain_id,'pivot_missing_from_step' FROM chain_edge e
JOIN chain_step s ON s.chain_id=e.chain_id AND s.step_no IN (e.from_step,e.to_step)
WHERE NOT EXISTS (SELECT 1 FROM decision_fact d WHERE d.decision_id=s.decision_id AND
 (d.fact_id=e.fact_id OR EXISTS (SELECT 1 FROM relation_member m WHERE m.relation_id=e.relation_id AND m.fact_id=d.fact_id)));
-- All origins (including the symbol layout) must belong to this generation's declared inputs.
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
CREATE VIEW evaluation_issue AS
SELECT d.eval_id,d.decision_id,'missing_required_condition' AS issue FROM decision d
JOIN required_condition a USING(eval_id,technique_id,route)
WHERE NOT EXISTS (SELECT 1 FROM rule_check c WHERE c.decision_id=d.decision_id
                  AND c.condition_key=a.condition_key AND c.expression=a.expression)
UNION ALL
SELECT c.eval_id,c.decision_id,'undeclared_condition' FROM rule_check c JOIN decision d USING(decision_id)
WHERE NOT EXISTS (SELECT 1 FROM required_condition a WHERE a.eval_id=d.eval_id AND a.technique_id=d.technique_id
    AND a.route=d.route AND a.condition_key=c.condition_key AND a.expression=c.expression)
UNION ALL
SELECT DISTINCT d.eval_id,d.decision_id,'unverified_positive_input' FROM decision d JOIN rule_check c USING(decision_id)
JOIN operand o USING(check_id) JOIN operand_source s USING(operand_id)
LEFT JOIN fact f ON f.fact_id=s.fact_id LEFT JOIN relation r ON r.relation_id=s.relation_id
WHERE d.verdict='matched' AND (f.certainty<>'observed' OR r.status<>'confirmed')
UNION ALL
SELECT d.eval_id,d.decision_id,'missing_check' AS issue FROM decision d
WHERE NOT EXISTS (SELECT 1 FROM rule_check c WHERE c.decision_id=d.decision_id)
UNION ALL
SELECT d.eval_id,d.decision_id,'verdict_disagrees' FROM decision d
WHERE d.verdict<>CASE
 WHEN EXISTS (SELECT 1 FROM rule_check c WHERE c.decision_id=d.decision_id AND c.result='false') THEN 'not_matched'
 WHEN EXISTS (SELECT 1 FROM rule_check c WHERE c.decision_id=d.decision_id AND c.result='unknown') THEN 'insufficient'
 ELSE 'matched' END
UNION ALL
SELECT c.eval_id,c.decision_id,'missing_operand' FROM rule_check c
WHERE NOT EXISTS (SELECT 1 FROM operand o WHERE o.check_id=c.check_id)
UNION ALL
SELECT c.eval_id,c.decision_id,'missing_operand_source' FROM rule_check c JOIN operand o USING(check_id)
WHERE NOT EXISTS (SELECT 1 FROM operand_source s WHERE s.operand_id=o.operand_id)
UNION ALL
SELECT d.eval_id,d.decision_id,'no_observed_basis' FROM decision d
WHERE d.verdict='matched' AND NOT EXISTS (
    SELECT 1 FROM rule_check c JOIN operand o USING(check_id) JOIN operand_source s USING(operand_id)
    LEFT JOIN fact f ON f.fact_id=s.fact_id LEFT JOIN relation r ON r.relation_id=s.relation_id
    WHERE c.decision_id=d.decision_id AND (f.certainty='observed' OR r.status='confirmed')
);
CREATE TRIGGER start_fact_set BEFORE INSERT ON fact_set WHEN NEW.state<>'building'
BEGIN SELECT RAISE(ABORT,'new generation must start building'); END;
CREATE TRIGGER finish_fact_set BEFORE UPDATE ON fact_set WHEN OLD.state<>'building'
BEGIN SELECT RAISE(ABORT,'generation already closed'); END;
CREATE TRIGGER start_relation_set BEFORE INSERT ON relation_set WHEN NEW.state<>'building'
BEGIN SELECT RAISE(ABORT,'new generation must start building'); END;
CREATE TRIGGER finish_relation_set BEFORE UPDATE ON relation_set WHEN OLD.state<>'building'
BEGIN SELECT RAISE(ABORT,'generation already closed'); END;
CREATE TRIGGER start_eval_set BEFORE INSERT ON eval_set WHEN NEW.state<>'building'
BEGIN SELECT RAISE(ABORT,'new generation must start building'); END;
CREATE TRIGGER finish_eval_set BEFORE UPDATE ON eval_set WHEN OLD.state<>'building'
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
CREATE TRIGGER eval_seal BEFORE UPDATE OF state ON eval_set WHEN NEW.state='ready'
BEGIN
 SELECT CASE WHEN (SELECT state FROM relation_set WHERE relation_set_id=NEW.relation_set_id)<>'ready'
 OR EXISTS (SELECT 1 FROM rule_route rt WHERE rt.eval_id=NEW.eval_id AND NOT EXISTS
            (SELECT 1 FROM required_condition c WHERE c.eval_id=rt.eval_id AND c.technique_id=rt.technique_id AND c.route=rt.route))
 OR EXISTS (SELECT 1 FROM evaluation_issue WHERE eval_id=NEW.eval_id)
 OR EXISTS (SELECT 1 FROM chain_issue WHERE eval_id=NEW.eval_id)
 THEN RAISE(ABORT,'unready evaluation') END;
END;
CREATE TRIGGER publish_insert BEFORE INSERT ON published
BEGIN
 SELECT CASE WHEN (SELECT state FROM fact_set WHERE fact_set_id=NEW.fact_set_id)<>'ready'
 OR (NEW.relation_set_id IS NOT NULL AND (SELECT state FROM relation_set WHERE relation_set_id=NEW.relation_set_id)<>'ready')
 OR (NEW.eval_id IS NOT NULL AND (SELECT state FROM eval_set WHERE eval_id=NEW.eval_id)<>'ready')
 THEN RAISE(ABORT,'unready publication') END;
END;
CREATE TRIGGER publish_update BEFORE UPDATE ON published
BEGIN
 SELECT CASE WHEN (SELECT state FROM fact_set WHERE fact_set_id=NEW.fact_set_id)<>'ready'
 OR (NEW.relation_set_id IS NOT NULL AND (SELECT state FROM relation_set WHERE relation_set_id=NEW.relation_set_id)<>'ready')
 OR (NEW.eval_id IS NOT NULL AND (SELECT state FROM eval_set WHERE eval_id=NEW.eval_id)<>'ready')
 THEN RAISE(ABORT,'unready publication') END;
END;
