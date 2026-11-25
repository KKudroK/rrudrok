//! Result-focused API token views. Raw tokens never reach this renderer.
use crate::render::{print_table, Colorizer};
use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::account_chain::AccountChainView;
use rrudrok_storage::api_usage::{ApiLocation, ApiRequestRecord, ApiTokenRecord, ApiUsageView};
use rrudrok_storage::image_flow::ImageFlowView;
macro_rules! println { ($($arg:tt)*) => {crate::terminal::line(format_args!($($arg)*))}; }

pub fn render_image_flows(flows: &[ImageFlowView], col: &Colorizer) {
    println!("{}", col.cyan("RRUDROK  Image to HTTP evidence"));
    println!("Showing {} image flow candidate(s)", flows.len());
    for (i, flow) in flows.iter().enumerate() {
        println!("");
        println!(
            "Candidate {}: {}  event={}",
            i + 1,
            text(flow.workload.pod_name.as_deref().unwrap_or("unknown")),
            text(&flow.event_marker)
        );
        if let Some(image) = &flow.image_identity {
            println!(
                "  Runtime image   {}  source={}",
                text(&image.digest),
                text(&image.artifact_id)
            );
        } else {
            println!("  Runtime image   not_recovered");
        }
        println!(
            "  Workload trace  {}  pid={}  address={}",
            text(&flow.workload.session_id),
            flow.workload
                .host_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".into()),
            text(
                flow.workload
                    .address_or_offset
                    .as_deref()
                    .unwrap_or("unknown")
            )
        );
        if let Some(sender) = &flow.workload_post {
            println!(
                "  Workload POST   {}  pid={}  path={}",
                text(&sender.session_id),
                sender
                    .host_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                text(sender.path.as_deref().unwrap_or("unknown"))
            );
        } else {
            println!("  Workload POST   not_recovered");
        }
        println!(
            "  Observed POST   {}  pod={}  path={}",
            text(&flow.receiver_post.session_id),
            text(flow.receiver_post.pod_name.as_deref().unwrap_or("unknown")),
            text(flow.receiver_post.path.as_deref().unwrap_or("unknown"))
        );
        if !flow.registry_manifest_candidates.is_empty() {
            println!(
                "  Registry digests {} unbound candidate(s)",
                flow.registry_manifest_candidates.len()
            );
            for image in &flow.registry_manifest_candidates {
                println!("    {}  {}", text(&image.digest), text(&image.artifact_id));
            }
        }
        println!("  Relation        {}", text(&flow.relation));
        for limit in &flow.limits {
            println!("  Missing/limit   {}", text(limit));
        }
    }
}

pub fn render_account_chains(flows: &[AccountChainView], col: &Colorizer) {
    println!("{}", col.cyan("RRUDROK  Cross-account Kubernetes evidence"));
    println!("Showing {} account flow candidate(s)", flows.len());
    if flows.is_empty() {
        println!("No cross-account candidate with an exact token-bound request and account-name evidence was found.");
        return;
    }
    for (i, flow) in flows.iter().enumerate() {
        println!("");
        println!(
            "{}",
            col.bold(&format!(
                "Candidate {}: {}/{} -> {}",
                i + 1,
                text(&flow.namespace),
                text(&flow.source_account),
                text(&flow.new_account_candidate)
            ))
        );
        println!(
            "  Source Pod       {}  pid={}",
            text(flow.source_request.pod_name.as_deref().unwrap_or("unknown")),
            flow.source_request.host_pid
        );
        println!(
            "  Source request   {} {}  status={}",
            text(&flow.source_request.method),
            text(&flow.source_request.url),
            flow.source_request
                .http_status
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not_observed".into())
        );
        println!(
            "  Source request ID {}  address={}",
            text(&flow.source_request.request_id),
            flow.source_request
                .request_address
                .map(|v| format!("{v:#x}"))
                .unwrap_or_else(|| "unknown".into())
        );
        if let Some(reference) = &flow.workload_account_reference {
            println!(
                "  Account mention  {}  address={}",
                text(&reference.session_id),
                text(reference.address_or_offset.as_deref().unwrap_or("unknown"))
            );
        }
        println!("  SA creation      {}", text(&flow.serviceaccount_creation));
        println!(
            "  New account Pod  {}  pid={}",
            text(
                flow.new_account_request
                    .pod_name
                    .as_deref()
                    .unwrap_or("unknown")
            ),
            flow.new_account_request.host_pid
        );
        println!(
            "  Follow-up        {} {}  status={}",
            text(&flow.new_account_request.method),
            text(&flow.new_account_request.url),
            flow.new_account_request
                .http_status
                .map(|v| v.to_string())
                .unwrap_or_else(|| "not_observed".into())
        );
        println!(
            "  Follow-up ID     {}  address={}",
            text(&flow.new_account_request.request_id),
            flow.new_account_request
                .request_address
                .map(|v| format!("{v:#x}"))
                .unwrap_or_else(|| "unknown".into())
        );
        println!("  Relation         {}", text(&flow.relation));
        for limit in &flow.limits {
            println!("  Missing/limit    {}", text(limit));
        }
    }
}
fn text(s: &str) -> String {
    safe_text(s)
}
fn pod(l: &ApiLocation) -> String {
    match (&l.namespace, &l.pod_name) {
        (Some(n), Some(p)) => text(&format!("{n}/{p}")),
        _ => text(l.pod_uid.as_deref().unwrap_or("unknown")),
    }
}
fn sa(t: &ApiTokenRecord) -> String {
    text(&format!(
        "{}/{}",
        t.claims.namespace.as_deref().unwrap_or("unknown"),
        t.claims.service_account.as_deref().unwrap_or("unknown")
    ))
}
fn value(s: Option<&str>) -> String {
    text(s.unwrap_or("unknown"))
}
fn token_summary(t: &ApiTokenRecord, col: &Colorizer) {
    println!("{}", col.cyan(&text(&t.id)));
    println!("  SA claim      {}", sa(t));
    println!(
        "  Bound Pod     {}",
        value(t.claims.bound_pod_name.as_deref())
    );
    println!("  Signature     {}", text(&t.signature));
    for l in &t.locations {
        println!(
            "  Observed      {}  {} pid={}  {}",
            pod(l),
            text(&l.comm),
            l.host_pid,
            text(&l.source)
        );
        if !l.claim_time_state.is_empty() {
            println!("  Token time    {}", text(&l.claim_time_state));
        }
    }
    if !t.also_observed_in.is_empty() {
        println!("  Also in       {}", text(&t.also_observed_in.join(", ")));
    }
    for finding in &t.findings {
        println!("  Finding       {}", text(finding));
    }
}
fn request_detail(r: &ApiRequestRecord, col: &Colorizer) {
    println!("{}", col.cyan(&text(&r.id)));
    println!("  Pod           {}", pod(&r.holder));
    println!(
        "  Process       {} pid={}",
        text(&r.holder.comm),
        r.holder.host_pid
    );
    println!(
        "  Request       {} {}",
        text(&r.artifact.method),
        text(&r.artifact.url)
    );
    println!("  API server    {}", text(&r.server_identity));
    println!("  Token         {}", text(&r.token_id));
    println!("  Token binding exact Authorization header match");
    if let Some(a) = &r.api {
        println!("  Operation     {}", text(&a.operation));
        if !a.command.is_empty() {
            println!(
                "  Command       {}",
                text(&serde_json::to_string(&a.command).unwrap_or_default())
            );
        }
    }
    if let Some(response) = &r.artifact.response {
        println!("  HTTP status   {}", response.status);
        println!("  Response kind {}", value(response.kind.as_deref()));
        if let Some(reason) = &response.reason {
            println!("  Reason        {}", text(reason));
        }
        println!("  Body complete {}", response.body_complete);
        println!("  Binding       http.Response.Request reference");
        if let Some(address) = response.address {
            println!("  http.Response {address:#x}");
        }
    } else {
        println!("  Response      not_observed");
    }
    if let Some(address) = r.artifact.request_address {
        println!("  Request addr  {address:#x}");
    }
    println!("  Source        {}", text(&r.artifact.source));
}
pub fn render(view: &ApiUsageView, col: &Colorizer) {
    println!("{}", col.cyan("RRUDROK  ServiceAccount token API usage"));
    println!("{}", col.badge(&view.feature_status.to_uppercase()));
    println!(
        "Tokens {}   Recovered requests {}   Linked responses {}",
        view.total_tokens,
        view.total_requests,
        view.requests
            .iter()
            .filter(|r| r.artifact.response.is_some())
            .count()
    );
    println!("\nTokens");
    print_table(
        &[
            "TOKEN",
            "SERVICEACCOUNT CLAIM",
            "OBSERVED POD",
            "PID",
            "REQUESTS",
        ],
        &view
            .tokens
            .iter()
            .flat_map(|t| {
                t.locations.iter().map(move |l| {
                    vec![
                        text(&t.id),
                        sa(t),
                        pod(l),
                        l.host_pid.to_string(),
                        l.request_ids.len().to_string(),
                    ]
                })
            })
            .collect::<Vec<_>>(),
        col,
    );
    println!("\nRequests");
    print_table(
        &["ID", "POD", "METHOD", "TARGET", "HTTP", "RECOVERED"],
        &view
            .requests
            .iter()
            .map(|r| {
                vec![
                    text(&r.id),
                    pod(&r.holder),
                    text(&r.artifact.method),
                    text(&r.artifact.url),
                    r.artifact
                        .response
                        .as_ref()
                        .map(|s| s.status.to_string())
                        .unwrap_or_else(|| "-".into()),
                    if r.artifact.response.is_some() {
                        "request+response"
                    } else {
                        "request"
                    }
                    .into(),
                ]
            })
            .collect::<Vec<_>>(),
        col,
    );
    if col.detail {
        for t in &view.tokens {
            println!("\n");
            token_summary(t, col);
        }
        for r in &view.requests {
            println!("\n");
            request_detail(r, col);
        }
    }
}
/// Extra detail inside the existing credential view.
pub fn render_secret_usage(view: &ApiUsageView, col: &Colorizer) {
    println!(
        "\n{}  {}",
        col.cyan("API usage"),
        col.badge(&view.feature_status.to_uppercase())
    );
    if view.feature_status == "unavailable" {
        println!("  Request/response observations unavailable in this result");
        return;
    }
    for token in &view.tokens {
        println!("  Token         {}", text(&token.id));
        println!("  Signature     {}", text(&token.signature));
    }
    println!(
        "  Recovered requests {}   Linked responses {}",
        view.total_requests,
        view.requests
            .iter()
            .filter(|r| r.artifact.response.is_some())
            .count()
    );
    if view.requests.is_empty() {
        println!("  No linked request observation in the selected scope");
    }
    for request in &view.requests {
        println!("\n");
        request_detail(request, col);
    }
}
