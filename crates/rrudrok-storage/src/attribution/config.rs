use super::{DcacheFileRecord, Finding, KernelAnalysisReport};
use rrudrok_kernel::page_cache::recover_file_bytes;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct ScheduleLine {
    path: String,
    file_id: String,
    line: usize,
    text: String,
}

#[derive(Default)]
pub(super) struct Schedules(BTreeMap<(String, String), BTreeSet<ScheduleLine>>);

impl Schedules {
    pub(super) fn attach(&self, events: &mut [Finding]) {
        for event in events.iter_mut().filter(|e| e.kind == "host_cron_chain") {
            if let Some(paths) = self.0.get(&(event.actor.clone(), event.subject.clone())) {
                event.summary.push_str(&format!(
                    "; {} captured schedule line(s) match the account and full command",
                    paths.len()
                ));
                event.basis["matching_schedules"] = json!(paths);
            }
        }
    }
}

enum CronFile<'a> {
    System,
    User(&'a str),
}
fn cron_file(path: &str) -> Option<CronFile<'_>> {
    if path == "/etc/crontab" {
        return Some(CronFile::System);
    }
    if let Some(name) = path.strip_prefix("/etc/cron.d/") {
        return (!name.is_empty() && !name.contains('/')).then_some(CronFile::System);
    }
    let name = path
        .strip_prefix("/var/spool/cron/crontabs/")
        .or_else(|| path.strip_prefix("/var/spool/cron/"))?;
    (!name.is_empty() && !name.contains('/')).then_some(CronFile::User(name))
}

fn word<'a>(rest: &mut &'a str) -> Option<&'a str> {
    *rest = rest.trim_start_matches([' ', '\t']);
    if rest.is_empty() {
        return None;
    }
    let (w, remaining) = rest.split_at(rest.find([' ', '\t']).unwrap_or(rest.len()));
    *rest = remaining;
    Some(w)
}

fn time_field(token: &str, min: u8, max: u8, names: &[&str]) -> bool {
    let number = |s: &str| {
        s.parse::<u8>()
            .ok()
            .or_else(|| {
                names
                    .iter()
                    .position(|n| n.eq_ignore_ascii_case(s))
                    .map(|n| min + n as u8)
            })
            .filter(|v| (min..=max).contains(v))
    };
    token.split(',').all(|item| {
        let range = if let Some((r, step)) = item.split_once('/') {
            if !step.parse::<u8>().is_ok_and(|n| n > 0) {
                return false;
            }
            r
        } else {
            item
        };
        if range == "*" {
            return true;
        }
        if let Some((lo, hi)) = range.split_once('-') {
            return number(lo).zip(number(hi)).is_some_and(|(lo, hi)| lo <= hi);
        }
        number(range).is_some()
    })
}

fn schedule<'a>(line: &'a str, file: &CronFile<'a>) -> Option<(&'a str, &'a str)> {
    let mut rest = line;
    let first = word(&mut rest)?;
    if first.starts_with('@') {
        if !matches!(
            first,
            "@reboot"
                | "@yearly"
                | "@annually"
                | "@monthly"
                | "@weekly"
                | "@daily"
                | "@midnight"
                | "@hourly"
        ) {
            return None;
        }
    } else {
        const MONTHS: &[&str] = &[
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        const DAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        if !time_field(first, 0, 59, &[]) {
            return None;
        }
        for (min, max, names) in [
            (0, 23, &[][..]),
            (1, 31, &[][..]),
            (1, 12, MONTHS),
            (0, 7, DAYS),
        ] {
            if !time_field(word(&mut rest)?, min, max, names) {
                return None;
            }
        }
    }
    let user = match file {
        CronFile::System => word(&mut rest)?,
        CronFile::User(user) => user,
    };
    let cmd = rest.trim_start_matches([' ', '\t']);
    (!cmd.is_empty() && !cmd.contains('%')).then_some((user, cmd))
}

// The first authorized_keys column can be an option list containing quoted
// spaces. Only examine the key columns; a comment or command string is not a key.
fn key_fields(line: &str) -> Option<(&str, &str)> {
    let s = line.trim_start_matches([' ', '\t']);
    if s.starts_with('#') {
        return None;
    }
    let mut quoted = false;
    let mut escaped = false;
    let mut end = s.len();
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && c == '\\' {
            escaped = true;
            continue;
        }
        if c == '"' {
            quoted = !quoted;
        }
        if !quoted && matches!(c, ' ' | '\t') {
            end = i;
            break;
        }
    }
    if quoted || escaped {
        return None;
    }
    let first = &s[..end];
    let mut rest = &s[end..];
    let algo = if first.starts_with("ssh-") || first.starts_with("ecdsa-") {
        first
    } else {
        // Unknown prefixes could be arbitrary file contents, not key options.
        let option = first.split(['=', ',']).next()?;
        if !matches!(
            option,
            "restrict"
                | "command"
                | "from"
                | "environment"
                | "expiry-time"
                | "permitopen"
                | "permitlisten"
                | "principals"
                | "tunnel"
                | "cert-authority"
                | "no-agent-forwarding"
                | "no-port-forwarding"
                | "no-pty"
                | "no-user-rc"
                | "no-X11-forwarding"
                | "agent-forwarding"
                | "port-forwarding"
                | "pty"
                | "user-rc"
                | "X11-forwarding"
                | "no-touch-required"
                | "verify-required"
        ) {
            return None;
        }
        word(&mut rest)?
    };
    let encoded = word(&mut rest)?;
    let unpadded = encoded.trim_end_matches('=');
    if encoded.len() - unpadded.len() > 2
        || !unpadded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        || (!encoded.eq(unpadded) && encoded.len() % 4 != 0)
        || unpadded.len() % 4 == 1
    {
        return None;
    }
    Some((algo, encoded))
}

pub(super) fn read(
    report: &KernelAnalysisReport,
    file: &DcacheFileRecord,
    schedules: &mut Schedules,
    out: &mut Vec<Finding>,
) {
    let cron = cron_file(&file.path);
    let keys = file.path.ends_with("/.ssh/authorized_keys");
    if (cron.is_none() && !keys)
        || !(1..=1024 * 1024).contains(&file.size_bytes)
        || file.cached_bytes < file.size_bytes
    {
        return;
    }
    let Ok(bytes) = recover_file_bytes(&report.kernel.case, file.size_bytes as u64, &file.extents)
    else {
        return;
    };
    let mut seen = BTreeSet::new();
    for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
        let Ok(text) = std::str::from_utf8(line) else {
            continue;
        };
        let text = text.trim_end_matches('\r');
        if let Some(ref f) = cron {
            if let Some((user, cmd)) = schedule(text, f) {
                schedules
                    .0
                    .entry((user.into(), cmd.into()))
                    .or_default()
                    .insert(ScheduleLine {
                        path: file.path.clone(),
                        file_id: file.file_id.clone(),
                        line: i + 1,
                        text: text.to_owned(),
                    });
            }
        } else if let Some((algorithm, encoded)) = key_fields(text) {
            let Some(fp) = rrudrok_kernel::carve::ssh_public_key_fingerprint(algorithm, encoded)
            else {
                continue;
            };
            if !seen.insert(fp.clone()) {
                continue;
            }
            out.push(Finding {
                kind: "authorized_key_present",
                actor: file.path.clone(),
                subject: fp.clone(),
                summary: format!(
                    "Complete {algorithm} public key in {} at line {}",
                    file.path,
                    i + 1
                ),
                basis: json!({"source":super::source("complete_cached_file",file,None),
                    "line":i+1,"key_sha256_hex":fp,"algorithm":algorithm}),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crontab_keeps_account_and_entire_shell_command() {
        assert_eq!(
            schedule(
                "1-10/2 * * Jan-Mar Mon,Fri guest /bin/sh -c 'x y'",
                &CronFile::System
            ),
            Some(("guest", "/bin/sh -c 'x y'"))
        );
        assert_eq!(
            schedule("@hourly /usr/bin/test a", &CronFile::User("other")),
            Some(("other", "/usr/bin/test a"))
        );
        for text in [
            "# * * * * * guest task",
            "65 * * * * guest task",
            "PATH=/bin",
            "* * * * * guest echo %input",
            "5 0 32 * * guest task",
        ] {
            assert_eq!(schedule(text, &CronFile::System), None);
        }
    }
    #[test]
    fn only_the_authorized_keys_key_columns_count() {
        let fields =
            key_fields(r#"command="echo fake ssh-rsa xxxx" ssh-ed25519 AQID comment"#).unwrap();
        assert_eq!(fields, ("ssh-ed25519", "AQID"));
        assert!(key_fields("# ssh-ed25519 AQID").is_none());
        assert!(key_fields("ignored ssh-ed25519 AQID").is_none());
        assert!(key_fields("ssh-ed25519 AA==trailing").is_none());
        assert!(rrudrok_kernel::carve::ssh_public_key_fingerprint(fields.0, fields.1).is_none());
    }
}
