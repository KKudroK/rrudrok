//! Retain the fields needed to describe API operations. Secret bodies and authentication data
//! are never copied into these summaries. A response is an observation by the API server.
use super::{audit::uuid, Finding};
use serde_json::{json, Value};

pub(crate) fn path_matches(
    uri: &str,
    group: &str,
    version: &str,
    object: &Value,
    verb: &str,
) -> bool {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    if query.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("");
        key.eq_ignore_ascii_case("dryRun") || key.contains(['%', '+', ';']) || pair.contains(';')
    }) {
        return false;
    }
    let mut parts = if group.is_empty() {
        vec!["", "api", version]
    } else {
        vec!["", "apis", group, version]
    };
    if let Some(ns) = object["namespace"].as_str().filter(|s| !s.is_empty()) {
        parts.extend(["namespaces", ns]);
    }
    let Some(resource) = object["resource"].as_str() else {
        return false;
    };
    parts.push(resource);
    if let Some(name) = object["name"].as_str().filter(|n| !n.is_empty()) {
        if verb != "create"
            || object["subresource"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        {
            parts.push(name);
        }
    }
    if let Some(sub) = object["subresource"].as_str().filter(|s| !s.is_empty()) {
        parts.push(sub);
    }
    path == parts.join("/")
}

fn decode_percent(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_owned())
}

// Store presence and the response's data type only. Never persist a credential value in the finding.
fn secret_response(response: &Value) -> Option<(bool, bool)> {
    fn data(secret: &Value) -> (bool, bool) {
        let nonempty = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
        let Some(values) = secret["data"].as_object() else {
            return (false, false);
        };
        let key = match secret["type"].as_str() {
            Some("kubernetes.io/basic-auth") => "password",
            Some("kubernetes.io/ssh-auth") => "ssh-privatekey",
            Some("kubernetes.io/tls") => "tls.key",
            Some("kubernetes.io/service-account-token") => "token",
            _ => return (values.values().any(nonempty), false),
        };
        (
            values.values().any(nonempty),
            values.get(key).is_some_and(nonempty),
        )
    }
    match response["kind"].as_str()? {
        "Secret" => Some(data(response)),
        "SecretList" => Some(
            response["items"]
                .as_array()?
                .iter()
                .map(data)
                .fold((false, false), |(a, b), (x, y)| (a || x, b || y)),
        ),
        "PartialObjectMetadata" | "PartialObjectMetadataList" => Some((false, false)),
        _ => None,
    }
}

pub(super) fn operation(v: &Value) -> Option<Finding> {
    if v["kind"] != "Event"
        || v["apiVersion"] != "audit.k8s.io/v1"
        || v["stage"] != "ResponseComplete"
    {
        return None;
    }
    let id = v["auditID"].as_str().filter(|s| uuid(s))?;
    let verb = v["verb"].as_str()?;
    let obj = &v["objectRef"];
    let resource = obj["resource"].as_str()?;
    let group = obj["apiGroup"].as_str().unwrap_or("");
    let version = obj["apiVersion"].as_str().unwrap_or("v1");
    let sub = obj["subresource"].as_str().unwrap_or("");
    let eligible = match (group, resource, sub) {
        ("", "pods", "exec") => matches!(verb, "create" | "get"),
        ("", "pods", "") => matches!(verb, "create" | "list"),
        ("", "serviceaccounts", "token") => verb == "create",
        ("", "serviceaccounts", "") => verb == "create",
        ("", "secrets", "") => matches!(verb, "get" | "list"),
        ("", "events", "") | ("events.k8s.io", "events", "") => {
            matches!(verb, "delete" | "deletecollection")
        }
        (
            "rbac.authorization.k8s.io",
            "roles" | "clusterroles" | "rolebindings" | "clusterrolebindings",
            "",
        ) => matches!(verb, "get" | "list" | "create" | "update" | "patch"),
        ("apps", "daemonsets", "") if verb == "create" => true,
        ("batch", "cronjobs", "") if verb == "create" => true,
        ("", "nodes" | "namespaces" | "services", "")
        | ("apps", "deployments" | "daemonsets" | "statefulsets", "") => verb == "list",
        ("snapshot.storage.k8s.io", "volumesnapshots" | "volumesnapshotcontents", "") => {
            verb == "delete"
        }
        ("", "persistentvolumeclaims" | "persistentvolumes", "") => verb == "delete",
        ("", "pods", "log") => false,
        _ => false,
    };
    let status = v.pointer("/responseStatus/code")?.as_u64()?;
    if !eligible || !((200..300).contains(&status) || (sub == "exec" && status == 101)) {
        return None;
    }
    let uri = v["requestURI"].as_str()?;
    if !path_matches(uri, group, version, obj, verb) {
        return None;
    }
    let user = v
        .pointer("/user/username")?
        .as_str()
        .filter(|n| !n.is_empty())?;
    let response = &v["responseObject"];
    let name = obj["name"]
        .as_str()
        .or_else(|| response.pointer("/metadata/name").and_then(Value::as_str));
    let ns = obj["namespace"].as_str();
    if let (Some(id), Some(returned)) = (
        obj["uid"].as_str(),
        response.pointer("/metadata/uid").and_then(Value::as_str),
    ) {
        if id != returned {
            return None;
        }
    }
    let uid = obj["uid"]
        .as_str()
        .or_else(|| response.pointer("/metadata/uid").and_then(Value::as_str))
        .or_else(|| response.pointer("/details/uid").and_then(Value::as_str))
        .filter(|s| uuid(s));
    let bound = v
        .pointer("/user/extra/authentication.kubernetes.io~1pod-uid")
        .and_then(Value::as_array)
        .and_then(|a| match a.as_slice() {
            [v] => v.as_str().filter(|s| uuid(s)),
            _ => None,
        });
    let mut basis = json!({"audit_id":id,"verb":verb,"object":obj,"resource":resource,"group":group,"subresource":sub,
        "namespace":ns,"object_name":name,"object_uid":uid,"authenticated_user":user,"bound_pod_uid":bound,
        "effective_user":v.pointer("/impersonatedUser/username").and_then(Value::as_str).unwrap_or(user),
        "response_code":status,"time":v["stageTimestamp"].as_str()?,"request_path":uri.split('?').next()});
    if let (Some(expected), Some(actual)) = (
        obj["name"].as_str(),
        response.pointer("/metadata/name").and_then(Value::as_str),
    ) {
        if expected != actual {
            return None;
        }
    }
    if let (Some(expected), Some(actual)) = (
        ns,
        response
            .pointer("/metadata/namespace")
            .and_then(Value::as_str),
    ) {
        if expected != actual {
            return None;
        }
    }
    let containers = |pointer: &str| {
        response
            .pointer(pointer)
            .and_then(Value::as_array)
            .is_some_and(|xs| {
                xs.iter()
                    .any(|x| x["image"].as_str().is_some_and(|v| !v.is_empty()))
            })
    };
    if resource == "daemonsets"
        && response["kind"] == "DaemonSet"
        && response["apiVersion"] == "apps/v1"
    {
        basis["workload_template"] = json!(containers("/spec/template/spec/containers"));
    }
    if resource == "cronjobs"
        && response["kind"] == "CronJob"
        && response["apiVersion"] == "batch/v1"
    {
        basis["scheduled_template"] = json!(
            containers("/spec/jobTemplate/spec/template/spec/containers")
                && response
                    .pointer("/spec/schedule")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                && response.pointer("/spec/suspend") != Some(&Value::Bool(true))
        );
    }
    if verb == "delete" && response["kind"] == "Status" && response["status"] == "Success" {
        basis["deletion_complete"] = json!(
            uid.is_some()
                && response.pointer("/details/uid").and_then(Value::as_str) == uid
                && response.pointer("/details/name").and_then(Value::as_str) == name
        );
    }
    if resource == "secrets" {
        if let Some((has_data, has_credential)) = secret_response(response) {
            basis["secret_data_returned"] = json!(has_data);
            basis["credential_field_returned"] = json!(has_credential);
        }
    }
    if sub == "exec" {
        let cmds: Vec<String> = uri
            .split_once('?')
            .into_iter()
            .flat_map(|(_, q)| q.split('&'))
            .filter_map(|kv| kv.strip_prefix("command=").filter(|v| !v.is_empty()))
            .map(decode_percent)
            .collect();
        basis["command_present"] = json!(!cmds.is_empty());
        if !cmds.is_empty() {
            basis["exec_command"] = json!(cmds);
        }
    }
    if matches!(resource, "rolebindings" | "clusterrolebindings") {
        if let Some(role) = response.get("roleRef") {
            basis["role_ref"] = role.clone();
        }
        if let Some(subjects) = response["subjects"].as_array() {
            basis["subjects"]=json!(subjects.iter().filter_map(|s|Some(json!({"kind":s["kind"].as_str()?,"name":s["name"].as_str()?,"namespace":s["namespace"].as_str()}))).collect::<Vec<_>>());
        }
    }
    Some(Finding {
        kind: "k8s_resource_operation",
        actor: user.into(),
        subject: resource.into(),
        summary: format!("API server completed {verb} on {resource} (HTTP {status})."),
        basis,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_secret_read_needs_returned_data_and_rejects_denial_and_dry_run() {
        let event = json!({"kind":"Event","apiVersion":"audit.k8s.io/v1","stage":"ResponseComplete","auditID":"376e3924-871e-4140-92f3-b8480a040a70","verb":"get","requestURI":"/api/v1/namespaces/work/secrets/settings","stageTimestamp":"2026-11-01T00:00:00Z","objectRef":{"resource":"secrets","namespace":"work","name":"settings","apiVersion":"v1"},"user":{"username":"operator"},"responseStatus":{"code":200},"responseObject":{"kind":"Secret","apiVersion":"v1","metadata":{"name":"settings","namespace":"work"},"type":"kubernetes.io/basic-auth","data":{"password":"ZHVtbXk="}}});
        assert_eq!(
            operation(&event).unwrap().basis["credential_field_returned"],
            true
        );
        let mut metadata = event.clone();
        metadata["responseObject"] = json!({"kind":"PartialObjectMetadata","metadata":{"name":"settings","namespace":"work"}});
        assert_eq!(
            operation(&metadata).unwrap().basis["credential_field_returned"],
            false
        );
        for (path, val) in [
            ("/responseStatus/code", json!(403)),
            ("/stage", json!("RequestReceived")),
            (
                "/requestURI",
                json!("/api/v1/namespaces/work/secrets/settings?dryRun=All"),
            ),
            ("/responseObject/metadata/name", json!("other")),
        ] {
            let mut bad = event.clone();
            *bad.pointer_mut(path).unwrap() = val;
            assert!(operation(&bad).is_none());
        }
    }

    #[test]
    fn completed_exec_preserves_command_present_and_arguments() {
        let event = json!({
            "kind":"Event",
            "apiVersion":"audit.k8s.io/v1",
            "stage":"ResponseComplete",
            "auditID":"376e3924-871e-4140-92f3-b8480a040a70",
            "verb":"create",
            "requestURI":"/api/v1/namespaces/work/pods/target/exec?command=%2Fbin%2Fsh&command=-c&command=id",
            "stageTimestamp":"2026-11-01T00:00:00Z",
            "objectRef":{"resource":"pods","subresource":"exec","namespace":"work","name":"target","apiVersion":"v1"},
            "user":{"username":"operator"},
            "responseStatus":{"code":101}
        });
        let found = operation(&event).unwrap();
        assert_eq!(found.basis["command_present"], true);
        assert_eq!(found.basis["exec_command"], json!(["/bin/sh", "-c", "id"]));
    }
}
