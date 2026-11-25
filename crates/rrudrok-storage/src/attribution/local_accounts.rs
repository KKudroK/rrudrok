use super::Finding;
use anyhow::Result;
use rrudrok_core::elf_core::{ElfCore, PodTarget};
use rrudrok_kernel::KernelAnalysisReport;
use serde_json::json;
use std::collections::BTreeSet;
pub(crate) fn su_account(args: &[&str]) -> Option<String> {
    let (program, rest) = args.split_first()?;
    if program.rsplit('/').next() != Some("su") {
        return None;
    }
    let mut rest = rest.iter();
    let mut account = None;
    while let Some(&arg) = rest.next() {
        match arg {
            "-" | "-l" | "--login" => {}
            "-c" | "--command" | "-s" | "--shell" => {
                rest.next()?;
            }
            s if !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                && !s.starts_with('-')
                && account.is_none() =>
            {
                account = Some(s.to_owned())
            }
            _ => return None,
        }
    }
    account
}
pub(crate) fn collect(
    targets: &[PodTarget],
    report: &KernelAnalysisReport,
    out: &mut Vec<Finding>,
) -> Result<()> {
    for p in report.processes.iter().filter(|p| {
        matches!(p.exe_path.as_deref(), Some("/usr/bin/su" | "/bin/su")) && p.pod_uid.is_some()
    }) {
        let Some(t) = targets.iter().find(|t| {
            t.host_pid == p.host_pid
                && t.starttime_ticks == p.starttime_ticks
                && t.pod_uid == p.pod_uid
                && t.container_id == p.container_id
        }) else {
            continue;
        };
        let core = ElfCore::open_with_mappings(&t.core_path, &t.manifest_mappings)?;
        let args = rrudrok_runtime::native_rt::extract_initial_stack_argv(&core);
        let Some(user) = args
            .as_ref()
            .and_then(|v| v["argv"].as_array())
            .and_then(|values| {
                su_account(
                    &values
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect::<Vec<_>>(),
                )
            })
            .or_else(|| su_account(&t.args.iter().map(String::as_str).collect::<Vec<_>>()))
        else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for seg in core
            .segments
            .iter()
            .filter(|s| s.p_flags & 2 != 0 && s.p_filesz <= 128 * 1024 * 1024)
        {
            let Some(data) = core.slice_virt(seg.p_vaddr, seg.p_filesz as usize) else {
                continue;
            };
            for (offset, _) in data
                .windows(user.len() + 1)
                .enumerate()
                .filter(|(_, s)| s.starts_with(user.as_bytes()) && s.last() == Some(&b':'))
            {
                if offset == 0 || !matches!(data[offset - 1], 0 | b'\n') {
                    continue;
                }
                let tail = &data[offset..];
                let Some(end) = tail.iter().take(1024).position(|b| *b == b'\n') else {
                    continue;
                };
                let Ok(line) = std::str::from_utf8(&tail[..end]) else {
                    continue;
                };
                let fields = line.split(':').collect::<Vec<_>>();
                let [name, "x", uid, gid, _, home, shell] = fields.as_slice() else {
                    continue;
                };
                let (Ok(uid), Ok(gid)) = (uid.parse::<u32>(), gid.parse::<u32>()) else {
                    continue;
                };
                if *name != user
                    || !home.starts_with('/')
                    || !shell.starts_with('/')
                    || !seen.insert((uid, gid))
                {
                    continue;
                }
                out.push(Finding{kind:"local_account_record",actor:p.process_key.clone(),subject:user.clone(),summary:"The account switcher's writable Core contained a matching UNIX account record.".into(),basis:json!({"boot_id":report.boot_id,"pod_uid":t.pod_uid,"container":t.container_id,"parent_key":p.process_key,"core":format!("core:{}",t.target_id),"core_address":seg.p_vaddr+offset as u64,"account":user,"uid":uid,"gid":gid})});
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn login_name_is_not_the_command_or_shell() {
        assert_eq!(
            su_account(&["/usr/bin/su", "-c", "/usr/bin/id", "-", "example"]).as_deref(),
            Some("example")
        );
        for args in [
            &["sudo", "example"][..],
            &["su", "-c", "id"][..],
            &["su", "--unknown", "example"][..],
            &["su", "user", "other"][..],
        ] {
            assert!(su_account(args).is_none());
        }
    }
}
