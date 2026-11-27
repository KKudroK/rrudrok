CREATE TABLE eval_set (
    eval_id INTEGER PRIMARY KEY, relation_set_id INTEGER NOT NULL, fact_set_id INTEGER NOT NULL,
    catalog_version TEXT NOT NULL, rule_digest TEXT NOT NULL, parameter_digest TEXT NOT NULL, scope_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('building','ready','failed')),
    failure_reason TEXT,
    CHECK ((state='failed')=(failure_reason IS NOT NULL) AND (failure_reason IS NULL OR length(trim(failure_reason))>0)),
    UNIQUE (eval_id,relation_set_id,fact_set_id),
    FOREIGN KEY (relation_set_id,fact_set_id) REFERENCES relation_set(relation_set_id,fact_set_id)
) STRICT;
CREATE UNIQUE INDEX eval_live_key ON eval_set(relation_set_id,catalog_version,rule_digest,parameter_digest,scope_digest)
WHERE state<>'failed';
CREATE TABLE external_value (
    eval_id INTEGER NOT NULL REFERENCES eval_set, name TEXT NOT NULL, value_key TEXT NOT NULL, provenance TEXT NOT NULL,
    PRIMARY KEY (eval_id,name,value_key)
) STRICT;
-- The engine registers the full route before evaluating any subjects.
CREATE TABLE rule_route (
    eval_id INTEGER NOT NULL REFERENCES eval_set, technique_id TEXT NOT NULL, route TEXT NOT NULL,
    PRIMARY KEY(eval_id,technique_id,route)
) STRICT;
CREATE TABLE required_condition (
    eval_id INTEGER NOT NULL, technique_id TEXT NOT NULL, route TEXT NOT NULL,
    condition_key TEXT NOT NULL, expression TEXT NOT NULL,
    PRIMARY KEY(eval_id,technique_id,route,condition_key),
    FOREIGN KEY(eval_id,technique_id,route) REFERENCES rule_route
) STRICT;
CREATE TABLE decision (
    decision_id INTEGER PRIMARY KEY, eval_id INTEGER NOT NULL REFERENCES eval_set,
    technique_id TEXT NOT NULL, route TEXT NOT NULL, subject_key TEXT NOT NULL, occurrence_key TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('matched','not_matched','insufficient')),
    UNIQUE (eval_id,technique_id,route,subject_key,occurrence_key), UNIQUE (eval_id,decision_id),
    FOREIGN KEY(eval_id,technique_id,route) REFERENCES rule_route
) STRICT;
CREATE TABLE rule_check (
    check_id INTEGER PRIMARY KEY, eval_id INTEGER NOT NULL, decision_id INTEGER NOT NULL,
    condition_key TEXT NOT NULL, expression TEXT NOT NULL, result TEXT NOT NULL CHECK (result IN ('true','false','unknown')),
    UNIQUE (decision_id,condition_key), UNIQUE (eval_id,check_id),
    FOREIGN KEY (eval_id,decision_id) REFERENCES decision(eval_id,decision_id)
) STRICT;
CREATE TABLE operand (
    operand_id INTEGER PRIMARY KEY, eval_id INTEGER NOT NULL, check_id INTEGER NOT NULL, name TEXT NOT NULL,
    value_json TEXT CHECK (json_valid(value_json)), missing_reason TEXT,
    CHECK ((value_json IS NULL) != (missing_reason IS NULL)),
    UNIQUE (check_id,name), UNIQUE (eval_id,operand_id),
    FOREIGN KEY (eval_id,check_id) REFERENCES rule_check(eval_id,check_id)
) STRICT;
-- One operand may have several source rows, e.g. a count across failed logins.
CREATE TABLE operand_source (
    eval_id INTEGER NOT NULL, operand_id INTEGER NOT NULL, ordinal INTEGER NOT NULL CHECK (ordinal>=0),
    relation_set_id INTEGER NOT NULL, fact_set_id INTEGER NOT NULL,
    fact_id INTEGER, relation_id INTEGER, ext_name TEXT, ext_key TEXT, source_field TEXT NOT NULL,
    coverage_capture INTEGER, coverage_id INTEGER,
    CHECK ((fact_id IS NOT NULL)+(relation_id IS NOT NULL)+(ext_key IS NOT NULL)+(coverage_id IS NOT NULL)=1),
    CHECK ((ext_key IS NULL)=(ext_name IS NULL)),
    CHECK ((coverage_capture IS NULL)=(coverage_id IS NULL)),
    PRIMARY KEY (operand_id,ordinal),
    FOREIGN KEY (eval_id,operand_id) REFERENCES operand(eval_id,operand_id),
    FOREIGN KEY (eval_id,relation_set_id,fact_set_id) REFERENCES eval_set(eval_id,relation_set_id,fact_set_id),
    FOREIGN KEY (fact_set_id,fact_id) REFERENCES fact(fact_set_id,fact_id),
    FOREIGN KEY (relation_set_id,relation_id) REFERENCES relation(relation_set_id,relation_id),
    FOREIGN KEY (eval_id,ext_name,ext_key) REFERENCES external_value,
    FOREIGN KEY (fact_set_id,coverage_capture,coverage_id) REFERENCES read_coverage(fact_set_id,capture_id,coverage_id)
) STRICT;

-- A saved chain is an interpretation of several matched occurrences in this evaluation.
CREATE TABLE behavior_chain (
    chain_id INTEGER PRIMARY KEY, eval_id INTEGER NOT NULL REFERENCES eval_set,
    pattern_key TEXT NOT NULL, occurrence_key TEXT NOT NULL,
    UNIQUE(eval_id,pattern_key,occurrence_key), UNIQUE(eval_id,chain_id)
) STRICT;
CREATE TABLE chain_step (
    eval_id INTEGER NOT NULL, chain_id INTEGER NOT NULL, step_no INTEGER NOT NULL CHECK(step_no>=0),
    decision_id INTEGER NOT NULL, role TEXT NOT NULL,
    PRIMARY KEY(chain_id,step_no), UNIQUE(chain_id,decision_id), UNIQUE(eval_id,chain_id,step_no),
    FOREIGN KEY(eval_id,chain_id) REFERENCES behavior_chain(eval_id,chain_id),
    FOREIGN KEY(eval_id,decision_id) REFERENCES decision(eval_id,decision_id)
) STRICT;
CREATE TABLE chain_edge (
    eval_id INTEGER NOT NULL, chain_id INTEGER NOT NULL, from_step INTEGER NOT NULL, to_step INTEGER NOT NULL,
    relation_set_id INTEGER NOT NULL, fact_set_id INTEGER NOT NULL, fact_id INTEGER, relation_id INTEGER,
    pivot TEXT NOT NULL, time_order TEXT NOT NULL CHECK(time_order IN ('ordered','unordered','unknown')),
    CHECK(from_step<to_step), CHECK((fact_id IS NOT NULL)+(relation_id IS NOT NULL)=1),
    PRIMARY KEY(chain_id,from_step,to_step,pivot),
    FOREIGN KEY(eval_id,chain_id,from_step) REFERENCES chain_step(eval_id,chain_id,step_no),
    FOREIGN KEY(eval_id,chain_id,to_step) REFERENCES chain_step(eval_id,chain_id,step_no),
    FOREIGN KEY(eval_id,relation_set_id,fact_set_id) REFERENCES eval_set(eval_id,relation_set_id,fact_set_id),
    FOREIGN KEY(fact_set_id,fact_id) REFERENCES fact(fact_set_id,fact_id),
    FOREIGN KEY(relation_set_id,relation_id) REFERENCES relation(relation_set_id,relation_id)
) STRICT;
