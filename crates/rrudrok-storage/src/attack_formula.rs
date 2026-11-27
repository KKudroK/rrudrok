//! The same comparison produces the verdict, the printable rule and its input values.
use super::Check;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operand {
    pub name: String,
    // None means the field was unavailable. JSON null is not a measured value.
    pub value: Option<Value>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    pub rule: String,
    pub operands: Vec<Operand>,
    pub origin: EvaluationOrigin,
}
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationOrigin {
    Evaluated,
    Archived,
}

impl Evaluation {
    pub fn actual(&self) -> String {
        self.operands
            .iter()
            .map(|o| {
                let value = match o.value.as_ref() {
                    None | Some(Value::Null) => "기록 없음".to_owned(),
                    Some(Value::String(s)) if s.is_empty() => "\"\"".into(),
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n))
                        if (o.name.ends_with("address")
                            || o.name.ends_with("mount_namespace")
                            || o.name.ends_with(".mnt")
                            || o.name.ends_with(".dentry"))
                            && n.as_u64().is_some() =>
                    {
                        format!("{:#x}", n.as_u64().unwrap())
                    }
                    Some(Value::Array(items)) => format!("배열 {}개 항목", items.len()),
                    Some(Value::Object(keys)) => format!("객체 {}개 필드", keys.len()),
                    Some(v) => v.to_string(),
                };
                format!("{}={value}", o.name)
            })
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

use Compare::*;
#[derive(Clone, Copy)]
enum Compare {
    Text(&'static str),
    Number(u64),
    Boolean(bool),
    OneOf(&'static [&'static str]),
    Same(&'static str),
    Different(&'static str),
    AtLeastField(&'static str),
    CoreOf(&'static str),
    Prefix(&'static str),
    Min(u64),
    Above(u64),
    Below(u64),
    Max(u64),
    NonEmpty,
    StringValue,
    Unsigned,
    Integer,
    Uuid,
    Digest,
    Hex64,
    HexAccount,
    Rfc3339,
    DifferentIgnoringCase(&'static str),
}
#[derive(Clone, Copy)]
struct Clause(&'static str, Compare);
#[derive(Clone, Copy)]
enum Expression {
    Test(Clause),
    All(Rule),
    Any(&'static [Rule]),
    Not(Rule),
}
type Rule = &'static [Expression];
macro_rules! clause {
    (all:$children:expr) => {
        Expression::All($children)
    };
    (any:$children:expr) => {
        Expression::Any($children)
    };
    (not:$children:expr) => {
        Expression::Not($children)
    };
    ($key:literal:$op:expr) => {
        Expression::Test(Clause($key, $op))
    };
}
macro_rules! rule { ($( $key:tt : $op:expr ),+ $(,)?) => { &[$(clause!($key:$op)),+] }; }

impl Expression {
    fn expression(self) -> String {
        match self {
            Self::Test(c) => c.expression(),
            Self::All(r) => expression(r),
            Self::Any(alternatives) => format!(
                "({})",
                alternatives
                    .iter()
                    .map(|r| expression(r))
                    .collect::<Vec<_>>()
                    .join(" ∨ ")
            ),
            Self::Not(r) => format!("¬({})", expression(r)),
        }
    }
    fn met<'a>(self, lookup: &impl Fn(&str) -> Option<&'a Value>) -> bool {
        match self {
            Self::All(r) => r.iter().all(|e| e.met(lookup)),
            Self::Test(c) => c.matches(lookup(c.0), c.other().and_then(lookup)),
            Self::Any(alternatives) => alternatives.iter().any(|r| r.iter().all(|e| e.met(lookup))),
            Self::Not(r) => !r.iter().all(|e| e.met(lookup)),
        }
    }
    fn visit(self, f: &mut impl FnMut(&'static str)) {
        match self {
            Self::Test(c) => {
                f(c.0);
                if let Some(k) = c.other() {
                    f(k);
                }
            }
            Self::Any(alternatives) => {
                for r in alternatives.iter() {
                    for e in r.iter() {
                        e.visit(f);
                    }
                }
            }
            Self::All(r) | Self::Not(r) => {
                for e in r {
                    e.visit(f);
                }
            }
        }
    }
}
impl Clause {
    fn other(self) -> Option<&'static str> {
        match self.1 {
            Same(k) | Different(k) | DifferentIgnoringCase(k) | AtLeastField(k) | CoreOf(k) => {
                Some(k)
            }
            _ => None,
        }
    }
    fn expression(self) -> String {
        let Self(k, op) = self;
        match op {
            Text(s) => format!("{k} == {s:?}"),
            Number(n) => format!("{k} == {n}"),
            Boolean(b) => format!("{k} == {b}"),
            OneOf(v) => format!(
                "{k} ∈ {{{}}}",
                v.iter()
                    .map(|s| format!("{s:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Same(rhs) => format!("{k} == {rhs}"),
            Different(rhs) => format!("{k} != {rhs}"),
            AtLeastField(rhs) => format!("{k} >= {rhs}"),
            CoreOf(rhs) => format!("{k} == \"core:\" + {rhs}"),
            Prefix(s) => format!("starts_with({k}, {s:?}) == true"),
            Min(n) => format!("{k} >= {n}"),
            Above(n) => format!("{k} > {n}"),
            Max(n) => format!("{k} <= {n}"),
            Below(n) => format!("{k} < {n}"),
            NonEmpty => format!("nonempty_text({k}) == true"),
            StringValue => format!("is_string({k}) == true"),
            Unsigned => format!("is_u64({k}) == true"),
            Integer => format!("is_i64({k}) == true"),
            Uuid => format!("uuid({k}) == true"),
            Digest => format!("valid_sha256({k}) == true"),
            Rfc3339 => format!("rfc3339({k}) == true"),
            HexAccount => format!("valid_account_address({k}) == true"),
            DifferentIgnoringCase(other) => format!("lower({k}) != lower({other})"),
            Hex64 => format!("hex_length({k}) == 64"),
        }
    }
    fn matches(self, a: Option<&Value>, b: Option<&Value>) -> bool {
        let Some(a) = a.filter(|v| !v.is_null()) else {
            return false;
        };
        match self.1 {
            Text(s) => a == s,
            Number(n) => a.as_u64() == Some(n),
            Boolean(v) => a.as_bool() == Some(v),
            OneOf(options) => a.as_str().is_some_and(|s| options.contains(&s)),
            Same(_) => Some(a) == b,
            Different(_) => b.is_some_and(|v| !v.is_null() && a != v),
            AtLeastField(_) => a
                .as_u64()
                .zip(b.and_then(Value::as_u64))
                .is_some_and(|(l, r)| l >= r),
            CoreOf(_) => a
                .as_str()
                .and_then(|s| s.strip_prefix("core:"))
                .zip(b.and_then(Value::as_str))
                .is_some_and(|(l, r)| l == r),
            Prefix(s) => a.as_str().is_some_and(|v| v.starts_with(s)),
            Min(n) => a.as_u64().is_some_and(|v| v >= n),
            Above(n) => a.as_u64().is_some_and(|v| v > n),
            Max(n) => a.as_u64().is_some_and(|v| v <= n),
            Below(n) => a.as_u64().is_some_and(|v| v < n),
            NonEmpty => a.as_str().is_some_and(|v| !v.is_empty()),
            StringValue => a.is_string(),
            Unsigned => a.is_u64(),
            Integer => a.is_i64(),
            Uuid => a.as_str().is_some_and(crate::attribution::audit_uuid),
            Digest => a.as_str().and_then(super::manifest_digest).is_some(),
            Rfc3339 => a
                .as_str()
                .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok()),
            HexAccount => a
                .as_str()
                .and_then(|s| s.strip_prefix("0x"))
                .is_some_and(|v| {
                    v.len() == 40
                        && v.bytes().all(|b| b.is_ascii_hexdigit())
                        && v.bytes().any(|b| b != b'0')
                }),
            DifferentIgnoringCase(_) => a
                .as_str()
                .zip(b.and_then(Value::as_str))
                .is_some_and(|(a, b)| !a.eq_ignore_ascii_case(b)),
            Hex64 => a
                .as_str()
                .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())),
        }
    }
}
fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key)
        .or_else(|| key.split('.').try_fold(v, |v, k| v.get(k)))
        .filter(|x| !x.is_null())
}
fn expression(rule: Rule) -> String {
    rule.iter()
        .map(|c| c.expression())
        .collect::<Vec<_>>()
        .join(" ∧ ")
}
fn apply(
    rule: Rule,
    requirement: (&'static str, &'static str),
    basis: &Value,
    facts: &Value,
) -> Check {
    let lookup = |k: &str| {
        if facts.get(k).is_some()
            || k.split_once('.')
                .is_some_and(|(root, _)| facts.get(root).is_some())
        {
            field(facts, k)
        } else {
            field(basis, k)
        }
    };
    let mut operands = Vec::<Operand>::new();
    let met = rule.iter().all(|e| e.met(&lookup));
    for term in rule {
        term.visit(&mut |k| {
            if !operands.iter().any(|o| o.name == k) {
                operands.push(Operand {
                    name: k.into(),
                    value: lookup(k).cloned(),
                });
            }
        });
    }
    Check {
        condition: requirement.0,
        label: requirement.1,
        met,
        evaluation: Evaluation {
            rule: expression(rule),
            operands,
            origin: EvaluationOrigin::Evaluated,
        },
    }
}
pub(super) fn evaluate(
    id: &str,
    route: &str,
    requirement: (&'static str, &'static str),
    basis: &Value,
    facts: &Value,
) -> Check {
    apply(
        definition(id, route, requirement.0),
        requirement,
        basis,
        facts,
    )
}
pub(super) fn checks(
    id: &str,
    route: &str,
    requirements: &[(&'static str, &'static str)],
    basis: &Value,
    facts: &Value,
) -> Vec<Check> {
    requirements
        .iter()
        .map(|&req| evaluate(id, route, req, basis, facts))
        .collect()
}

const RBAC: &[&str] = &[
    "roles",
    "clusterroles",
    "rolebindings",
    "clusterrolebindings",
];
const BINDINGS: &[&str] = &["rolebindings", "clusterrolebindings"];
const SHELLS: &[&str] = &[
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/dash",
    "/usr/bin/dash",
    "/usr/bin/zsh",
    "/bin/zsh",
];

fn definition(id: &str, route: &str, condition: &str) -> Rule {
    match condition {
        "same_boot" => {
            rule!("local_build_event.boot_id":Same("capture_boot"),"local_build_event.boot_id":NonEmpty)
        }
        "journal_event" => {
            rule!(
                "source": Text("podman_journal"),
                "local_build_event.file_id": NonEmpty,
                "local_build_event.entry_offset": Unsigned,
                "local_build_event.realtime_usec": Unsigned,
            )
        }
        "image_identity" => rule!("local_build_event.config_digest":Digest),
        "owner_links" => {
            rule!(
                "source": Text("metadata.ownerReferences"),
                "pod.kind": Text("Pod"),
                "job.kind": Text("Job"),
                "cron.kind": Text("CronJob"),
                "pod.namespace": NonEmpty,
                "job.namespace": Same("pod.namespace"),
                "cron.namespace": Same("pod.namespace"),
                "pod.name": NonEmpty,
                "job.name": NonEmpty,
                "cron.name": NonEmpty,
            )
        }
        "distinct_objects" => rule!("distinct_owner_uids":Number(3)),
        "captured_pod" => {
            rule!(
                "pod.uid": NonEmpty,
                "pod.uid": Same("chain.dst_pod_uid"),
                "pod.uid": Same("pod_uid"),
                "owner_count": Min(3),
            )
        }
        "capture_identity" => {
            rule!(
                "boot_id": NonEmpty,
                "boot_id": Same("capture_boot"),
                "capture_id": NonEmpty,
                "capture_id": Same("capture_id_from_db"),
            )
        }
        "go_objects" => {
            rule!(
                "source": Text("go_response_and_apiserver_audit"),
                "matched_go_task": Boolean(true),
                "target_id": NonEmpty,
                "process_key": NonEmpty,
                "request_address": Above(0),
                "response_address": Above(0),
                "request_ranges_match_core": Boolean(true),
                "response_ranges_match_core": Boolean(true),
            )
        }
        "pod_identity" if id == "T1610" => {
            rule!(
                "object_uid": NonEmpty,
                "object_uid": Same("chain.dst_pod_uid"),
                "object_uid": Same("workload_task.pod_uid"),
                "object_name": NonEmpty,
                "object_name": Same("workload_task.pod_name"),
                "namespace": NonEmpty,
                "namespace": Same("workload_task.namespace"),
            )
        }
        "pod_identity" => {
            rule!(
                "pod_uid": NonEmpty,
                "pod_uid": Same("chain.dst_pod_uid"),
                "pod_uid": Same("audit.bound_pod_uid"),
            )
        }
        "request_identity" => {
            rule!(
                "audit.source.type": Text("apiserver_audit"),
                "audit.source.file_id": NonEmpty,
                "audit.source.offset": Unsigned,
                "response_audit_id": NonEmpty,
                "response_audit_id": Same("audit.audit_id"),
            )
        }
        "successful_list" => {
            rule!(
                "audit.object.namespace": NonEmpty,
                "request_path": Same("namespace_pods_path"),
                "url_path_and_query": Same("audit.request_uri"),
                "method": Text("GET"),
                "response_status": Number(200),
                "audit.response_code": Number(200),
                "audit.verb": Text("list"),
                "audit.object.resource": Text("pods"),
            )
        }
        "created_pod" => {
            rule!(
                "namespace": NonEmpty,
                "request_path": Same("namespace_pods_path"),
                "source.type": Text("apiserver_audit"),
                "source.file_id": NonEmpty,
                "source.offset": Unsigned,
                "audit_id": NonEmpty,
                "verb": Text("create"),
                "response_code": Number(201),
                "authenticated_user": NonEmpty,
            )
        }
        "workload_task" => {
            rule!(
                "capture_boot": NonEmpty,
                "identity.workload_node_count": Number(1),
                "identity.match_status": Text("matched"),
                "workload_task.pid": Different("identity.pause_pid"),
                "identity.cgroup_pod_uid": Same("object_uid"),
                any:&[rule!("workload_task.core": Same("identity.expected_core")),rule!("workload_task.core":Same("identity.expected_node_core"))],
                "workload_task.pid": Above(0),
                "workload_task.start_ticks": Above(0),
                "workload_task.container_id": NonEmpty,
            )
        }
        "scheduler_origin" if route == "kernel_parent" => {
            rule!(
                "parent_process_key": NonEmpty,
                "process_key": NonEmpty,
                "parent_process_key": Different("process_key"),
            )
        }
        "scheduler_origin" => {
            rule!(
                "source.type": Text("cron_journal"),
                "boot_id": NonEmpty,
                "boot_id": Same("capture_boot"),
                "source.file_id": NonEmpty,
                "source.offset": Unsigned,
            )
        }
        "dispatched" if route == "kernel_parent" => rule!("process_key":NonEmpty),
        "dispatched" => {
            rule!("command":NonEmpty,"user":NonEmpty,"matching_offset_and_time":Boolean(true))
        }
        "captured_task" if route == "container_task" => {
            rule!(
                "boot_id": Same("capture_boot"),
                "match_status": Text("matched"),
                "target_id": Prefix("container:"),
                "cgroup_container_id": Same("container_id"),
                "container_id": NonEmpty,
                "core_input_id": CoreOf("target_id"),
                "starttime_ticks": Above(0),
                "host_pid": Above(0),
            )
        }
        "captured_task" => {
            rule!(
                "boot_id": Same("capture_boot"),
                "match_status": Text("matched"),
                "cgroup_pod_uid": Same("task.pod_uid"),
                "task.pod_uid": NonEmpty,
                "core_input_id": CoreOf("target_id"),
                "starttime_ticks": Above(0),
                "host_pid": Above(0),
                "container_id": NonEmpty,
            )
        }
        "producer" | "actor" | "action" => operation_rule(id, route, condition),
        pattern => local_rule(id, pattern),
    }
}
fn operation_rule(id: &str, route: &str, condition: &str) -> Rule {
    match (route, condition) {
        ("k8s_resource_operation", "producer") => {
            rule!(
                "source.type": Text("apiserver_audit"),
                "source.file_id": NonEmpty,
                "source.offset": Unsigned,
                "audit_id": Uuid,
                "time": NonEmpty,
            )
        }
        ("k8s_resource_operation", "actor") => {
            rule!(
                "authenticated_user": NonEmpty,
                "resource": Same("object.resource"),
                "group": Same("object_group"),
                "subresource": Same("object_subresource"),
                "path_matches_object": Boolean(true),
            )
        }
        ("k8s_resource_operation", "action") => match id {
            "T1069" => {
                rule!(
                    "group": Text("rbac.authorization.k8s.io"),
                    "subresource": Text(""),
                    "resource": OneOf(RBAC),
                    "verb": OneOf(&["get","list"]),
                    "response_code": Number(200),
                    not:rule!("direct_user": Boolean(true),"authenticated_user":OneOf(super::operations::INTERNAL_RECONCILERS)),
                )
            }
            "T1098" | "T1098.006" => {
                rule!(
                    "group": Text("rbac.authorization.k8s.io"),
                    "subresource": Text(""),
                    "resource": OneOf(BINDINGS),
                    "verb": Text("create"),
                    "response_code": Number(201),
                    "object_uid": Uuid,
                    "object_name": NonEmpty,
                    "role_ref.apiGroup": Same("group"),
                    "role_ref.kind": OneOf(&["Role","ClusterRole"]),
                    "role_ref.name": NonEmpty,
                    "has_named_subject": Boolean(true),
                )
            }
            "T1136" => {
                rule!(
                    "group": Text(""),
                    "resource": Text("serviceaccounts"),
                    "subresource": Text(""),
                    "verb": Text("create"),
                    "response_code": Number(201),
                    "object_uid": Uuid,
                    "object_name": NonEmpty,
                    not:rule!("direct_user": Boolean(true),"authenticated_user":Text("system:serviceaccount:kube-system:service-account-controller"),"object_name":Text("default")),
                )
            }
            "T1078.001" => {
                rule!(
                    "group": Text(""),
                    "resource": Text("pods"),
                    "subresource": Text("exec"),
                    "verb": OneOf(&["get","create"]),
                    "response_code": Number(101),
                    "object_name": NonEmpty,
                    "command_present": Boolean(true),
                    any:&[rule!("exec_command_present": Boolean(false)),rule!("first_argument":NonEmpty,"all_arguments_strings":Boolean(true))],
                    "authenticated_user": Prefix("system:serviceaccount:"),
                    "effective_user": Same("authenticated_user"),
                    "bound_pod_uid": Uuid,
                    "is_default_account": Boolean(true),
                )
            }
            "T1078" => {
                rule!(
                    "group": Text(""),
                    "resource": Text("pods"),
                    "subresource": Text("exec"),
                    "verb": OneOf(&["get","create"]),
                    "response_code": Number(101),
                    "object_name": NonEmpty,
                    "command_present": Boolean(true),
                    any:&[rule!("exec_command_present": Boolean(false)),rule!("first_argument":NonEmpty,"all_arguments_strings":Boolean(true))],
                    "authenticated_user": Prefix("system:serviceaccount:"),
                    "effective_user": Same("authenticated_user"),
                    "bound_pod_uid": Uuid,
                )
            }
            "T1059" | "T1059.013" | "T1609" => {
                rule!(
                    "group": Text(""),
                    "resource": Text("pods"),
                    "subresource": Text("exec"),
                    "verb": OneOf(&["get","create"]),
                    "response_code": Number(101),
                    "object_name": NonEmpty,
                    "command_present": Boolean(true),
                    any:&[rule!("exec_command_present": Boolean(false)),rule!("first_argument":NonEmpty,"all_arguments_strings":Boolean(true))],
                )
            }
            "T1552" | "T1552.007" => {
                rule!(
                    "group": Text(""),
                    "resource": Text("secrets"),
                    "subresource": Text(""),
                    "verb": OneOf(&["get","list"]),
                    "response_code": Number(200),
                    "credential_field_returned": Boolean(true),
                )
            }
            "T1070" => {
                rule!(
                    "group": OneOf(&["","events.k8s.io"]),
                    "resource": Text("events"),
                    "subresource": Text(""),
                    "verb": Text("delete"),
                    "response_code": Number(200),
                    "object_uid": Uuid,
                    "object_name": NonEmpty,
                    "deletion_complete": Boolean(true),
                )
            }
            "T1490" => {
                rule!(
                    "group": Text("snapshot.storage.k8s.io"),
                    "resource": OneOf(&["volumesnapshots","volumesnapshotcontents"]),
                    "subresource": Text(""),
                    "verb": Text("delete"),
                    "response_code": Number(200),
                    "object_uid": Uuid,
                    "object_name": NonEmpty,
                    "deletion_complete": Boolean(true),
                )
            }
            "T1543" | "T1543.005" => {
                rule!(
                    "group": Text("apps"),
                    "resource": Text("daemonsets"),
                    "subresource": Text(""),
                    "verb": Text("create"),
                    "response_code": Number(201),
                    "object_uid": Uuid,
                    "object_name": NonEmpty,
                    "workload_template": Boolean(true),
                )
            }
            "T1053" | "T1053.007" => {
                rule!(
                    "group": Text("batch"),
                    "resource": Text("cronjobs"),
                    "subresource": Text(""),
                    "verb": Text("create"),
                    "response_code": Number(201),
                    "object_uid": Uuid,
                    "object_name": NonEmpty,
                    "scheduled_template": Boolean(true),
                )
            }
            _ => unreachable!("unregistered API technique {id}"),
        },
        ("sampled_link_pressure", "producer") => {
            rule!("source":Text("local_sflow_agent"),"boot_id":Same("capture_boot"))
        }
        ("sampled_link_pressure", "actor") => rule!("sources":Min(16)),
        ("sampled_link_pressure", "action") => {
            rule!(
                "discarded": Above(0),
                "first_packet": NonEmpty,
                "last_packet": NonEmpty,
                "first_packet": Different("last_packet"),
            )
        }
        ("terminal_image_start", "producer") => {
            rule!(
                "boot_id": Same("capture_boot"),
                "source.type": Text("podman_journal"),
                "source.file_id": NonEmpty,
                "source.offset": Unsigned,
                "terminal_source.type": Text("linux_audit"),
                "terminal_source.file_id": StringValue,
                "terminal_source.offset": Unsigned,
            )
        }
        ("terminal_image_start", "actor") => {
            rule!("login_uid":Unsigned,"session":Unsigned,"container_id":Hex64)
        }
        ("terminal_image_start", "action") => {
            rule!("image_digest":Same("digest"),"digest":Same("matched_indicator"))
        }
        ("registry_manifest_put", "producer") => {
            rule!(
                "boot_id": Same("capture_boot"),
                "source.type": Text("registry_access"),
                "source.file_id": NonEmpty,
                "source.offset": Unsigned,
                "blob.type": Text("registry_blob"),
                "blob.file_id": StringValue,
                "repository_link.type": Text("registry_revision"),
                "repository_link.file_id": StringValue,
            )
        }
        ("registry_manifest_put", "actor") => rule!("registry_pod":Uuid,"request_id":Uuid),
        ("registry_manifest_put", "action") => {
            rule!("status":Number(201),"digest":Same("matched_indicator"))
        }
        ("k8s_serviceaccount_memory_chain", "producer") => {
            rule!(
                "source.capture_id": NonEmpty,
                "source.capture_id": Same("downstream.capture_id"),
                "source.boot_id": Same("downstream.boot_id"),
                "source.node": Same("downstream.node"),
            )
        }
        ("k8s_serviceaccount_memory_chain", "actor") => {
            rule!(
                "source_pod_uid": NonEmpty,
                "downstream_pod_uid": NonEmpty,
                "source_pod_uid": Different("downstream_pod_uid"),
                "service_account": NonEmpty,
            )
        }
        ("k8s_serviceaccount_memory_chain", "action") => {
            rule!(
                "serviceaccount_creation": Text("named_request_with_201_response"),
                "relation": Text("named_create_and_token_use_memory_correlation"),
                "source_method": Text("POST"),
                "response_status": Number(201),
                "downstream_status": Min(200),
                "downstream_status": Below(300),
                "token_id": NonEmpty,
            )
        }
        (_, "producer") => {
            rule!("source.type":Text("linux_audit"),"source.file_id":NonEmpty,"source.offset":Unsigned)
        }
        ("audited_service_probe", "actor") => rule!("executable":NonEmpty,"pid_at_event":NonEmpty),
        ("audit_policy_reduced", "actor") => rule!("event":NonEmpty,"login_uid":NonEmpty),
        ("similar_account_creation", "actor") => rule!("event":NonEmpty,"reference_event":NonEmpty),
        ("linux_password_pattern", "actor") => rule!("remote_address":NonEmpty),
        ("audited_file_change", "actor") => {
            rule!("event":NonEmpty,"executable":NonEmpty,"inode":Above(0))
        }
        (_, "actor") => {
            rule!(
                "event": NonEmpty,
                "executable": NonEmpty,
                any:&[rule!("account": NonEmpty),rule!("event_type":Text("ADD_USER"),"account_uid":Below(u32::MAX as u64))],
            )
        }
        ("audited_service_probe", "action") => {
            rule!(
                "distinct_destinations": Min(3),
                "complete_event_offsets": Boolean(true),
                "connected_events": Above(0),
                "refused_events": Above(0),
            )
        }
        ("audit_policy_reduced", "action") => {
            rule!(
                "result": Number(1),
                any:&[rule!("operation": Text("remove_rule")),rule!("enabled":Text("0"),"old":OneOf(&["1","2"]))],
            )
        }
        ("similar_account_creation", "action") => {
            rule!(
                "account": NonEmpty,
                "reference_account": NonEmpty,
                "account": Different("reference_account"),
                "reference_offset": Unsigned,
            )
        }
        ("linux_password_pattern", "action") => rule!("distinct_event_ids":Min(3)),
        ("audited_file_change", "action") if id == "T1485" => {
            rule!(
                "executable": OneOf(&["/usr/bin/shred","/bin/shred"]),
                "operation": Text("wrote"),
                "syscall": OneOf(&["1","18"]),
                "write_offset_bytes": Number(0),
                "bytes_written": Above(0),
            )
        }
        ("audited_file_change", "action") => {
            rule!(
                "operation": OneOf(&["created","wrote","renamed into place"]),
                "system_service_path": Boolean(true),
            )
        }
        ("linux_account_event", "action") if id == "T1136" || id == "T1136.001" => {
            rule!("event_type":Text("ADD_USER"),"success":Boolean(true))
        }
        ("linux_account_event", "action") if id == "T1098" => {
            rule!("event_type":Text("USER_CHAUTHTOK"),"success":Boolean(true))
        }
        ("linux_account_event", "action") if id == "T1078.003" => {
            rule!("event_type":Text("USER_AUTH"),"local_unix_auth":Boolean(true),"success":Boolean(true))
        }
        ("linux_unix_auth", "action") => {
            rule!("event_type":Text("USER_AUTH"),"local_unix_auth":Boolean(true),"success":Boolean(true))
        }
        ("linux_account_event", "action") => {
            rule!(
                "event_type": Text("USER_LOGIN"),
                "success": Boolean(true),
                "executable": Text("/usr/sbin/sshd"),
                "public_ipv4": Boolean(true),
            )
        }
        _ => unreachable!("unregistered operation {id} {route} {condition}"),
    }
}
const TASK_SCOPE: Rule = rule!(
    "record_boot":Same("task.boot_id"),"record_pid":Same("task.host_pid"),"record_key":Same("task.process_key"),
    any:&[rule!("record_pod_uid":Same("task.pod_uid")),rule!("record_pod_absent":Boolean(true),"task_pod_absent":Boolean(true),"container_id":Same("task.container_id"))]
);
const CREDENTIAL_READ: Rule = rule!(
    "core": CoreOf("process_key"),
    "pod_uid": Different("source_pod"),
    "request_has_credentials": Boolean(false),
    "response_status": Number(200),
    "response_bytes_match": Boolean(true),
    "credential_fields": Boolean(true),
);
const ACCOUNT_SWITCH: Rule = rule!("parent_process_key":Different("process_key"),"parent_exe":OneOf(&["/usr/bin/su","/bin/su"]),"account_uid":Same("child_euid"),"account_uid":Different("parent_euid"),"account_gid":Unsigned);

pub(super) fn task_scope(
    b: &Value,
    boot: &str,
    pid: i64,
    key: &str,
    uid: Option<&str>,
    container: &str,
    core: &str,
) -> Value {
    serde_json::json!({"record_boot":b["boot_id"],"task.boot_id":boot,"record_pid":b["pid"],"task.host_pid":pid,"record_key":b["process_key"],"task.process_key":key,
        "record_pod_uid":b["pod_uid"],"task.pod_uid":uid,"record_pod_absent":b["pod_uid"].is_null(),"task_pod_absent":uid.is_none(),"container_id":b["container_id"],"task.container_id":container,"record_core":b["core"],"task.core":core})
}

fn local_rule(id: &str, condition: &str) -> Rule {
    match condition {
        "bound_token_cross_pod" => {
            rule!(
                "core": CoreOf("process_key"),
                "request_address": Above(0),
                "response_address": Above(0),
                "request_address": Different("response_address"),
                "bound_pod": Uuid,
                "bound_pod": Different("pod_uid"),
                "bound_pod": Same("audit_bound_pod"),
                "service_account": Same("authenticated_user"),
                "response_audit_id": Same("server_audit_id"),
                "response_status": Number(200),
                "service_account":Prefix("system:serviceaccount:"),"audit_status":Number(200),
                "audit_operation":Same("client_operation"),"audit_resource":Same("client_resource"),"audit_path":Same("client_path"),
                "token_id":Same("request_token_id"),"token_id_suffix":Same("fingerprint"),"fingerprint":Hex64,
                "request_listed_in_token":Boolean(true),"matching_token_locations":Above(0),
            )
        }
        "cross_service_token_use" => {
            rule!(
                "core": CoreOf("process_key"),
                "pod_uid": Different("source_pod"),
                "pod_uid": Different("target_pod"),
                "source_pod": Different("target_pod"),
                "issuer_request_has_credentials": Boolean(false),
                "token_in_issuer_response": Boolean(true),
                "token_in_both_services": Boolean(true),
                "response_status": Min(200),
                "response_status": Below(300),
            )
        }
        "cross_service_credential_reuse" => {
            rule!(
                "core": CoreOf("process_key"),
                "pod_uid": Different("source_pod"),
                "pod_uid": Different("target_pod"),
                "source_pod": Different("target_pod"),
                "exported_pairs": Min(2),
                "matching_pairs": Min(2),
                "reply_authenticated": Boolean(true),
            )
        }
        "credential_response" if id == "T1552.007" => {
            rule!(all:CREDENTIAL_READ,"server_audit_id_present":Boolean(true),"request":Prefix("GET /api/v1/"),"has_secrets_segment":Boolean(true),"body_kind":Text("Secret"))
        }
        "credential_response" => CREDENTIAL_READ,
        "init_identity_mismatch" => {
            rule!(
                "argv0": Same("advertised"),
                "comm": Text("systemd"),
                "spoofed_comm": Boolean(true),
                "actual": Prefix("/"),
                "actual_is_systemd": Boolean(false),
            )
        }
        "process_identity_mismatch" => {
            rule!(
                "advertised": NonEmpty,
                "comm": NonEmpty,
                "actual": NonEmpty,
                "actual": Different("advertised"),
                "spoofed_comm": Boolean(true),
                "system_or_kthread_claim": Boolean(true),
                "comm_differs_from_exe": Boolean(true),
                "advertised_matches_comm": Boolean(true),
                "wrapper_excluded": Boolean(true),
            )
        }
        "host_root_transition_kernel_child" => {
            rule!(
                "parent_process_key": Same("process_key"),
                "child_process_key": Different("process_key"),
                "parent_mount_namespace": Different("host_mount_namespace"),
                "child_mount_namespace": Same("host_mount_namespace"),
                "host_root.mnt": Above(0),
                "host_root.dentry": Above(0),
                "child_root_matches_host": Boolean(true),
                "parent_root_matches_host": Boolean(false),
            )
        }
        "host_root_transition" => {
            rule!(
                "parent_process_key": Different("process_key"),
                "parent_mount_namespace": Different("host_mount_namespace"),
                "child_mount_namespace": Same("host_mount_namespace"),
                "host_root.mnt": Above(0),
                "host_root.dentry": Above(0),
                "child_root_matches_host": Boolean(true),
                "parent_root_matches_host": Boolean(false),
            )
        }
        "listener_request_drop" => {
            rule!("listener_process_key":Same("process_key"),"kernel_time_ns":AtLeastField("task_start_ns"))
        }
        "kernel_credential_corruption" => {
            rule!(
                "expected_euid": Above(0),
                "observed_euid": Number(0),
                "event_pid": Same("pid"),
                "kernel_time_ns": AtLeastField("task_start_ns"),
            )
        }
        "container_cron_dispatch" => {
            rule!(
                "parent_process_key": Different("process_key"),
                "parent_exe": OneOf(&["/usr/sbin/cron","/usr/sbin/crond","/sbin/crond"]),
                "child_exe": Prefix("/"),
                "parent_exe": Different("child_exe"),
                "child_start": AtLeastField("parent_start"),
            )
        }
        "shell_dispatch" => {
            rule!(
                "parent_process_key": Different("process_key"),
                "parent_exe": OneOf(SHELLS),
                "inline_command": NonEmpty,
                "child_exe": Prefix("/"),
                "child_start": AtLeastField("parent_start"),
            )
        }
        "unix_account_switch" if id == "T1078.003" => {
            rule!(all:ACCOUNT_SWITCH,"account_record.account":Same("account"),"account_record.uid":Same("account_uid"),"account_record.gid":Same("account_gid"),"account_record.container":Same("container_id"))
        }
        "unix_account_switch" => ACCOUNT_SWITCH,
        "provided_bandwidth" => {
            rule!(
                any:&[rule!("go_type": Text("github.com/mysteriumnetwork/node/tequilapi/contract.SessionDTO")),rule!("go_type":Text("contract.SessionDTO"),"producer_module":Text("github.com/mysteriumnetwork/node"))],
                "direction": Text("Provided"),
                "session_status": Text("Completed"),
                "session": Uuid,
                "service": OneOf(&["wireguard","openvpn"]),
                "provider": HexAccount,
                "consumer": HexAccount,
                "provider": DifferentIgnoringCase("consumer"),
                "created_at": Rfc3339,
                "received_bytes": Above(0),
                "sent_bytes": Above(0),
                "duration_seconds": Above(0),
            )
        }
        "typed_login_session" if id == "T1078.001" => {
            rule!(
                "attempt_authenticated": Boolean(true),
                "account_uid": Same("session_uid"),
                "source_ip": Same("session_ip"),
                "matching_accounts": Number(1),
                "default_account": Boolean(true),
            )
        }
        "typed_login_session" => {
            rule!(
                "attempt_authenticated": Boolean(true),
                "account_uid": Same("session_uid"),
                "source_ip": Same("session_ip"),
                "matching_accounts": Number(1),
            )
        }
        "typed_password_history" if id == "T1110.001" => {
            rule!("window_ns":Max(300_000_000_000),"max_passwords_per_account":Min(3))
        }
        "typed_password_history" if id == "T1110.003" => {
            rule!("window_ns":Max(300_000_000_000),"max_accounts_per_password":Min(3))
        }
        "typed_password_history" => {
            rule!("window_ns":Max(300_000_000_000),"failed_events":Min(3))
        }
        "unlinked_log_fd" => {
            rule!("unlinked":Boolean(true),"fd_process_key":Same("process_key"),"inode":NonEmpty)
        }
        "unlinked_active_executable" => {
            rule!("anomaly_kind":Text("UNLINKED_EXEC_ACTIVE"),"anomaly_pid":Same("pid"),"path":NonEmpty)
        }
        "go_client_response" if id == "T1069" => {
            rule!(
                "core": CoreOf("process_key"),
                "request_address": Above(0),
                "response_address": Above(0),
                "request_address": Different("response_address"),
                "method": Text("GET"),
                "response_status": Number(200),
                "group": Text("rbac.authorization.k8s.io"),
                "resource": OneOf(RBAC),
                "operation":OneOf(&["get","list"]),not:rule!("corroborated_actor":OneOf(super::operations::INTERNAL_RECONCILERS)),
                "response_audit_id": Uuid,
            )
        }
        "go_client_response" => {
            rule!(
                "core": CoreOf("process_key"),
                "request_address": Above(0),
                "response_address": Above(0),
                "request_address": Different("response_address"),
                "method": Text("GET"),
                "response_status": Number(200),
                "operation": Text("list"),
                any:&[rule!("group":Text(""),"resource":Text("pods")),rule!("audit_matches_task":Boolean(true),any:&[rule!("group":Text(""),"resource":OneOf(&["nodes","namespaces","services"])),rule!("group":Text("apps"),"resource":OneOf(&["deployments","daemonsets","statefulsets"]))])],
                "response_audit_id": Uuid,
            )
        }
        "credential_in_error" => {
            rule!(
                "sighting_location": Text("core_environ"),
                "error_matches_environment_entry": Boolean(true),
                "credential_length": Min(8),
            )
        }
        "open_credential_file" => {
            rule!(
                all:TASK_SCOPE,"record_core":Same("task.core"),
                "source.type": Text("kernel_file_cache"),
                "source.offset": Unsigned,
                "source.file_id": StringValue,
                "fd": Integer,
                "inode": Same("source.inode_address"),
                "core_address": StringValue,
                "credential_id": StringValue,
            )
        }
        "public_file_disclosure" => {
            rule!(
                all:TASK_SCOPE,"task.pod_uid":NonEmpty,
                "source.type": Text("modsecurity_transaction"),
                "source.offset": Unsigned,
                "status": Number(200),
                "response_length": Min(32),
                "fd": Integer,
                "inode": StringValue,
                "sock_address": StringValue,
            )
        }
        "accepted_mining_share" => {
            rule!(
                all:TASK_SCOPE,
                "source": Text("kernel_socket_queues"),
                "request_id": Unsigned,
                "fd": Integer,
                "job_skb": StringValue,
                "submit_skb": StringValue,
                "reply_skb": StringValue,
                "sock_address": StringValue,
            )
        }
        _ => unreachable!("unregistered local condition {id} {condition}"),
    }
}
pub fn account_checks(chain: &crate::account_chain::AccountChainView, b: &Value) -> Vec<Check> {
    let a = &chain.source_request;
    let d = &chain.new_account_request;
    let facts = serde_json::json!({"source.capture_id":a.capture_id,"downstream.capture_id":d.capture_id,
        "source.boot_id":a.boot_id.to_ascii_lowercase(),"downstream.boot_id":d.boot_id.to_ascii_lowercase(),
        "source.node":a.node_name.to_ascii_lowercase(),"downstream.node":d.node_name.to_ascii_lowercase(),
        "source_method":a.method.to_ascii_uppercase(),"response_status":a.http_status,"downstream_status":d.http_status,"relation":chain.relation,"serviceaccount_creation":chain.serviceaccount_creation});
    checks(
        "T1136",
        "k8s_serviceaccount_memory_chain",
        super::operation_requirements("T1136"),
        b,
        &facts,
    )
}

/// Re-evaluate a local cross-layer observation directly from its original database row.
pub fn saved_chain_observation(
    id: &str,
    kind: &str,
    source: &Value,
    task: &Check,
    key: &str,
) -> Option<Check> {
    let pattern = match kind {
        "web_file_disclosure" => "public_file_disclosure",
        "accepted_mining_share" => "accepted_mining_share",
        "open_credential_file" => "open_credential_file",
        _ => return None,
    };
    let req = super::local_requirement(id, pattern)?;
    let get = |k: &str| {
        task.evaluation
            .operands
            .iter()
            .find(|o| o.name == k)
            .and_then(|o| o.value.as_ref())
    };
    let facts = task_scope(
        source,
        get("capture_boot")?.as_str()?,
        get("host_pid")?.as_i64()?,
        key,
        get("task.pod_uid").and_then(Value::as_str),
        get("container_id")?.as_str()?,
        get("core_input_id")?.as_str()?,
    );
    Some(evaluate(id, pattern, req, source, &facts))
}

/// Historical exports lack the original detector inputs. Retain the archived outcome;
/// only display operands which were actually retained, without inferring a value from success.
pub fn archived_check(
    id: &str,
    req: (&'static str, &'static str),
    basis: &Value,
    met: bool,
) -> Option<Check> {
    let pattern = basis.get("pattern")?.as_str()?;
    if super::local_requirement(id, pattern) != Some(req) || pattern == "captured_task" {
        return None;
    }
    let mut inputs = serde_json::json!({});
    if pattern == "typed_password_history" {
        let span = match (basis["last_ns"].as_i64(), basis["first_ns"].as_i64()) {
            (Some(l), Some(f)) => (l >= f).then(|| l.abs_diff(f)),
            _ => basis["last_ns"]
                .as_u64()
                .zip(basis["first_ns"].as_u64())
                .and_then(|(l, f)| l.checked_sub(f)),
        };
        inputs["window_ns"] = serde_json::json!(span);
    }
    let mut check = evaluate(id, pattern, req, basis, &inputs);
    check.evaluation.origin = EvaluationOrigin::Archived;
    check.met = met;
    Some(check)
}

/// Templates describe one real route and have no measured operands.
pub fn template_rules(id: &str) -> Vec<(&'static str, String)> {
    let local = match id {
        "T1611" => Some("host_root_transition"),
        "T1068" => Some("kernel_credential_corruption"),
        "T1499" => Some("listener_request_drop"),
        "T1190" => Some("public_file_disclosure"),
        "T1496" | "T1496.001" => Some("accepted_mining_share"),
        "T1496.002" => Some("provided_bandwidth"),
        "T1528" | "T1550" | "T1550.001" => Some("bound_token_cross_pod"),
        "T1110.004" => Some("cross_service_credential_reuse"),
        "T1110.001" | "T1110.003" => Some("typed_password_history"),
        "T1036.005" => Some("process_identity_mismatch"),
        "T1552.001" => Some("open_credential_file"),
        _ => None,
    };
    if let Some(pattern) = local {
        return ["captured_task", pattern]
            .map(|k| (k, expression(definition(id, pattern, k))))
            .into();
    }
    let route = match id {
        "T1525" => "registry_manifest_put",
        "T1204" | "T1204.003" => "terminal_image_start",
        _ => super::operations::template_route(id).unwrap_or("native"),
    };
    super::requirements(id)
        .iter()
        .map(|&(k, _)| (k, expression(definition(id, route, k))))
        .collect()
}
/// Validate retained trace inputs against both the shared rule and the available evidence.
pub fn validate_retained_trace(
    id: &str,
    pattern: &str,
    check: &mut Check,
    saved: &Evaluation,
) -> bool {
    let known = &check.evaluation;
    if known.rule != saved.rule
        || known.operands.len() != saved.operands.len()
        || (known.origin == EvaluationOrigin::Evaluated
            && saved.origin != EvaluationOrigin::Evaluated)
        || !known.operands.iter().zip(&saved.operands).all(|(k, s)| {
            k.name == s.name
                && (k.value == s.value
                    || (known.origin == EvaluationOrigin::Archived && k.value.is_none()))
        })
    {
        return false;
    }
    if known.origin == EvaluationOrigin::Archived {
        if saved.origin == EvaluationOrigin::Archived && known.operands == saved.operands {
            return true;
        }
        let rule = definition(id, pattern, check.condition);
        let val = |key: &str| {
            saved
                .operands
                .iter()
                .find(|o| o.name == key)
                .and_then(|o| o.value.as_ref())
        };
        let passed = rule.iter().all(|e| e.met(&val));
        if passed != check.met {
            return false;
        }
        check.evaluation.operands.clone_from(&saved.operands);
    }
    true
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn live_rule_template_and_threshold_use_the_same_expression() {
        let id = "T1110.001";
        let pattern = "typed_password_history";
        let req = super::super::local_requirement(id, pattern).unwrap();
        for (count, window, expected) in [
            (2, 0u64, false),
            (3, 300_000_000_000, true),
            (3, 300_000_000_001, false),
        ] {
            let inputs = json!({"window_ns":window,"max_passwords_per_account":count});
            let row = evaluate(id, pattern, req, &Value::Null, &inputs);
            assert_eq!(row.met, expected);
            assert_eq!(row.evaluation.rule, template_rules(id)[1].1);
            for operand in row.evaluation.operands {
                assert_eq!(operand.value.as_ref(), inputs.get(&operand.name));
            }
        }
    }

    #[test]
    fn archive_does_not_substitute_global_password_count_for_per_account_count() {
        let id = "T1110.001";
        let pattern = "typed_password_history";
        let req = super::super::local_requirement(id, pattern).unwrap();
        let basis = json!({"pattern":pattern,"first_ns":0,"last_ns":9,"distinct_passwords":12});
        let mut row = archived_check(id, req, &basis, true).unwrap();
        assert!(row.met);
        assert_eq!(row.evaluation.origin, EvaluationOrigin::Archived);
        assert_eq!(row.evaluation.operands[1].value, None);
        let mut retained = evaluate(
            id,
            pattern,
            req,
            &basis,
            &json!({"window_ns":9,"max_passwords_per_account":3}),
        )
        .evaluation;
        retained.operands[1].value = Some(json!(2));
        assert!(!validate_retained_trace(id, pattern, &mut row, &retained));
        retained.operands[1].value = Some(json!(3));
        assert!(validate_retained_trace(id, pattern, &mut row, &retained));
        assert_eq!(row.evaluation.origin, EvaluationOrigin::Archived);
        assert!(!validate_retained_trace(
            id,
            pattern,
            &mut row,
            &archived_check(id, req, &basis, true).unwrap().evaluation
        ));

        let mut unpopulated = archived_check(id, req, &basis, true).unwrap();
        let saved_unpopulated = unpopulated.evaluation.clone();
        assert!(validate_retained_trace(
            id,
            pattern,
            &mut unpopulated,
            &saved_unpopulated
        ));

        let pre_epoch = archived_check(
            id,
            req,
            &json!({"pattern":pattern,"first_ns":-10_i64,"last_ns":-1_i64}),
            true,
        )
        .unwrap();
        assert_eq!(pre_epoch.evaluation.operands[0].value, Some(json!(9)));

        let mut evaluated_row = evaluate(
            id,
            pattern,
            req,
            &basis,
            &json!({"window_ns":9,"max_passwords_per_account":3}),
        );
        let mut spoofed = evaluated_row.evaluation.clone();
        spoofed.origin = EvaluationOrigin::Archived;
        assert!(!validate_retained_trace(
            id,
            pattern,
            &mut evaluated_row,
            &spoofed
        ));
    }

    #[test]
    fn missing_database_operand_cannot_be_substituted_from_evidence_json() {
        let basis = json!({"pod_uid":"p","chain.dst_pod_uid":"p","audit":{"bound_pod_uid":"p"}});
        let check = evaluate(
            "T1613",
            "list",
            ("pod_identity", ""),
            &basis,
            &json!({"chain.dst_pod_uid":null}),
        );
        assert!(!check.met);
        assert_eq!(check.evaluation.operands[1].value, None);
    }

    #[test]
    fn every_supported_technique_has_a_real_template_and_no_measured_values() {
        for tech in super::super::SUPPORTED {
            let terms = template_rules(tech.id);
            assert!(!terms.is_empty(), "{}", tech.id);
            assert!(terms.iter().all(|(_, rule)| !rule.is_empty()));
        }
        assert!(template_rules("unsupported").is_empty());
    }

    #[test]
    fn cross_condition_rules_bind_process_core_and_distinct_pods() {
        let basis = json!({
            "core": "core:10:1",
            "process_key": "10:1",
            "pod_uid": "pod-a",
            "source_pod": "pod-b",
            "target_pod": "pod-c",
        });
        let inputs = json!({
            "issuer_request_has_credentials": false,
            "token_in_issuer_response": true,
            "token_in_both_services": true,
            "response_status": 200,
        });
        let ok = evaluate(
            "T1528",
            "cross_service_token_use",
            ("cross_service_token_use", ""),
            &basis,
            &inputs,
        );
        assert!(ok.met);
        assert!(ok.evaluation.operands.iter().any(|o| o.name == "core"));
        assert!(ok
            .evaluation
            .operands
            .iter()
            .any(|o| o.name == "process_key"));

        let mut mismatch = basis.clone();
        mismatch["core"] = json!("core:99:9");
        assert!(
            !evaluate(
                "T1528",
                "cross_service_token_use",
                ("cross_service_token_use", ""),
                &mismatch,
                &inputs
            )
            .met
        );

        let shell_ok = evaluate(
            "T1059",
            "shell_dispatch",
            ("shell_dispatch", ""),
            &json!({"parent_process_key": "9:1", "process_key": "10:2"}),
            &json!({"parent_exe": "/bin/sh", "inline_command": "id", "child_exe": "/usr/bin/id", "child_start": 2, "parent_start": 1}),
        );
        assert!(shell_ok.met);
        let shell_same_key = evaluate(
            "T1059",
            "shell_dispatch",
            ("shell_dispatch", ""),
            &json!({"parent_process_key": "10:2", "process_key": "10:2"}),
            &json!({"parent_exe": "/bin/sh", "inline_command": "id", "child_exe": "/usr/bin/id", "child_start": 2, "parent_start": 1}),
        );
        assert!(!shell_same_key.met);
    }
}
