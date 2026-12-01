//! Result-focused API token views. Raw tokens never reach this renderer.
use crate::render::{print_table, Colorizer};
use rrudrok_core::elf_image::safe_text;
use rrudrok_storage::api_usage::{ApiLocation, ApiRequestRecord, ApiTokenRecord, ApiUsageView};
macro_rules! println { ($($arg:tt)*) => {crate::terminal::line(format_args!($($arg)*))}; }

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
