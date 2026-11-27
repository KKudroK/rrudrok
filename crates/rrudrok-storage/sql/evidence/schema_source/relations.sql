-- Contracts are versioned data. An n-ary relation has role-named participants.
CREATE TABLE relation_set (
    relation_set_id INTEGER PRIMARY KEY, fact_set_id INTEGER NOT NULL REFERENCES fact_set,
    recipe_digest TEXT NOT NULL, scope_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('building','ready','failed')),
    failure_reason TEXT,
    CHECK ((state='failed')=(failure_reason IS NOT NULL) AND (failure_reason IS NULL OR length(trim(failure_reason))>0)),
    UNIQUE (relation_set_id,fact_set_id)
) STRICT;
CREATE UNIQUE INDEX relation_live_key ON relation_set(fact_set_id,recipe_digest,scope_digest) WHERE state<>'failed';
CREATE TABLE relation_type (
    relation_set_id INTEGER NOT NULL REFERENCES relation_set, name TEXT NOT NULL,
    scope_policy TEXT NOT NULL CHECK (scope_policy IN ('one_capture','cross_capture')),
    PRIMARY KEY (relation_set_id,name)
) STRICT;
CREATE TABLE relation_role (
    relation_set_id INTEGER NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
    required_kind TEXT NOT NULL REFERENCES fact_kind, min_count INTEGER NOT NULL CHECK (min_count>=0), max_count INTEGER CHECK (max_count>=min_count),
    PRIMARY KEY (relation_set_id,name,role),
    FOREIGN KEY (relation_set_id,name) REFERENCES relation_type
) STRICT;
CREATE TABLE relation (
    relation_id INTEGER PRIMARY KEY, relation_set_id INTEGER NOT NULL, fact_set_id INTEGER NOT NULL,
    name TEXT NOT NULL, instance_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('confirmed','candidate','ambiguous','rejected')),
    time_order TEXT NOT NULL CHECK (time_order IN ('unknown','ordered','unordered')),
    reason TEXT NOT NULL,
    UNIQUE (relation_set_id,name,instance_key), UNIQUE (relation_set_id,relation_id),
    UNIQUE (relation_id,relation_set_id,fact_set_id,name),
    FOREIGN KEY (relation_set_id,fact_set_id) REFERENCES relation_set(relation_set_id,fact_set_id),
    FOREIGN KEY (relation_set_id,name) REFERENCES relation_type
) STRICT;
CREATE TABLE relation_member (
    relation_id INTEGER NOT NULL, relation_set_id INTEGER NOT NULL, fact_set_id INTEGER NOT NULL,
    name TEXT NOT NULL, role TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK (ordinal>=0), fact_id INTEGER NOT NULL,
    PRIMARY KEY (relation_id,role,ordinal), UNIQUE (relation_id,role,fact_id),
    FOREIGN KEY (relation_set_id,name,role) REFERENCES relation_role,
    FOREIGN KEY (relation_id,relation_set_id,fact_set_id,name) REFERENCES relation(relation_id,relation_set_id,fact_set_id,name),
    FOREIGN KEY (fact_set_id,fact_id) REFERENCES fact(fact_set_id,fact_id)
) STRICT;
CREATE INDEX relation_reverse ON relation_member(fact_set_id,fact_id,relation_id);
