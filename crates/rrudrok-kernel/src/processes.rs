use anyhow::Result;
use rrudrok_core::elf_core::extract_pod_uid_from_cgroup;
use rrudrok_core::linux::LinuxKernel;
use rrudrok_core::paging::PageTable;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessRecord {
    pub process_key: String,
    pub task_address: String,
    pub host_pid: i64,
    pub host_tgid: i64,
    pub ppid: i64,
    pub comm: String,
    pub starttime_ticks: i64,
    pub cgroup_path: Option<String>,
    pub pod_uid: Option<String>,
    pub container_id: Option<String>,
    pub mm_address: u64,
    pub mm_pgd_phys: Option<u64>,
    pub exe_path: Option<String>,
    pub argv: Vec<String>,
    pub environ: Vec<String>,
    pub uts_nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelThreadActivityRecord {
    pub process_key: String,
    pub tid: i64,
    pub syscall_nr: Option<i64>,
    pub syscall_name: Option<String>,
    pub wait_channel: Option<String>,
    pub fd_hint: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelSyscallBufferRecord {
    pub process_key: String,
    pub tid: i64,
    pub syscall_nr: i64,
    pub direction: String,
    pub fd: Option<i64>,
    pub requested_bytes: i64,
    pub preview_text: String,
    pub data_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelFdRecord {
    pub process_key: String,
    pub host_pid: i64,
    pub fd: i64,
    pub file_address: String,
    pub kind: String,
    pub path: String,
    pub inode_address: Option<String>,
    pub inode_number: Option<String>,
    pub sk_address: Option<String>,
    pub filesystem_magic: Option<u64>,
    pub unlinked: Option<i64>,
    pub superblock_address: Option<String>,
    pub mapping_address: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelThreadRecord {
    pub process_key: String,
    pub tid: i64,
    pub task_address: String,
    pub comm: String,
    pub rip: Option<String>,
    pub rsp: Option<String>,
    pub rbp: Option<String>,
}

pub struct ProcessScanResult {
    pub processes: Vec<ProcessRecord>,
    pub fds: Vec<KernelFdRecord>,
    pub threads: Vec<KernelThreadRecord>,
    pub thread_activities: Vec<KernelThreadActivityRecord>,
    pub syscall_buffers: Vec<KernelSyscallBufferRecord>,
    pub live_task_addrs: HashSet<u64>,
    pub live_nsproxy_addrs: HashSet<u64>,
}

pub fn scan_processes(
    kernel: &LinuxKernel,
    target_pids: &HashSet<i64>,
) -> Result<ProcessScanResult> {
    let init_va = kernel.init_task_va()?;
    let tasks_off = kernel.field_off("task_struct", "tasks")?;
    let pid_off = kernel.field_off("task_struct", "pid")?;
    let tgid_off = kernel.field_off("task_struct", "tgid")?;
    let comm_off = kernel.field_off("task_struct", "comm")?;
    let real_parent_off = kernel.field_off("task_struct", "real_parent").ok();
    let start_boot_off = kernel
        .field_off("task_struct", "start_boottime")
        .or_else(|_| kernel.field_off("task_struct", "real_start_time"))
        .ok();
    let mm_off = kernel.field_off("task_struct", "mm").ok();
    let files_off = kernel.field_off("task_struct", "files").ok();
    let cgroups_off = kernel.field_off("task_struct", "cgroups").ok();
    let nsproxy_off = kernel.field_off("task_struct", "nsproxy").ok();
    let thread_group_off = kernel
        .field_off("task_struct", "thread_node")
        .or_else(|_| kernel.field_off("task_struct", "thread_group"))
        .ok();
    let stack_off = kernel.field_off("task_struct", "stack").ok();

    let uts_off = kernel.isf.field_offset("nsproxy", "uts_ns");
    let uts_nodename_off = kernel.isf.nested_offset("uts_namespace", "name.nodename");
    let ns_net_off = kernel.isf.field_offset("nsproxy", "net_ns");
    let ns_mnt_off = kernel.isf.field_offset("nsproxy", "mnt_ns");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let mnt_inum_off = kernel.isf.nested_offset("mnt_namespace", "ns.inum");

    let mm_pgd_off = kernel.isf.field_offset("mm_struct", "pgd");
    let mm_arg_start_off = kernel.isf.field_offset("mm_struct", "arg_start");
    let mm_arg_end_off = kernel.isf.field_offset("mm_struct", "arg_end");
    let mm_env_start_off = kernel.isf.field_offset("mm_struct", "env_start");
    let mm_env_end_off = kernel.isf.field_offset("mm_struct", "env_end");
    let mm_exe_file_off = kernel.isf.field_offset("mm_struct", "exe_file");
    let f_path_dentry_off = kernel.isf.nested_offset("file", "f_path.dentry");
    let f_path_mnt_off = kernel.isf.nested_offset("file", "f_path.mnt");

    let mut processes = Vec::new();
    let mut fds = Vec::new();
    let mut threads = Vec::new();
    let mut thread_activities = Vec::new();
    let mut syscall_buffers = Vec::new();
    let mut live_task_addrs = HashSet::new();
    let mut live_nsproxy_addrs = HashSet::new();

    let mut seen = HashSet::new();
    let mut cur = init_va;
    let max_tasks = 16384usize;

    for _ in 0..max_tasks {
        if !seen.insert(cur) {
            break;
        }
        live_task_addrs.insert(cur);

        let pid = kernel.layer.read_i32(cur + pid_off).unwrap_or(-1) as i64;
        let tgid = kernel.layer.read_i32(cur + tgid_off).unwrap_or(-1) as i64;
        let comm = kernel
            .layer
            .read_cstring(cur + comm_off, 16)
            .unwrap_or_default();

        let ns_va = nsproxy_off
            .and_then(|o| kernel.layer.read_u64(cur + o).ok())
            .filter(|&v| is_kvaddr(v));
        if let Some(nv) = ns_va {
            live_nsproxy_addrs.insert(nv);
        }

        if pid > 0 && pid == tgid {
            let ppid = real_parent_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|p| kernel.layer.read_i32(p + tgid_off).ok())
                .unwrap_or(0) as i64;

            let starttime_ns = start_boot_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .unwrap_or(0);
            let starttime_ticks = (starttime_ns / 10_000_000) as i64;

            let mm_address = mm_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .unwrap_or(0);

            let cgroup_path = cgroups_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|css_set| read_cgroup_path(kernel, css_set));

            let pod_uid = cgroup_path.as_deref().and_then(extract_pod_uid_from_cgroup);
            let container_id = cgroup_path
                .as_deref()
                .and_then(extract_container_id_from_cgroup);

            let uts_nodename = ns_va
                .and_then(|nv| uts_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&uv| is_kvaddr(uv))
                .and_then(|uv| {
                    uts_nodename_off.and_then(|o| kernel.layer.read_cstring(uv + o, 65).ok())
                })
                .filter(|s| !s.is_empty());
            let netns_inum = ns_va
                .and_then(|nv| ns_net_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v))
                .and_then(|v| net_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);
            let mntns_inum = ns_va
                .and_then(|nv| ns_mnt_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v))
                .and_then(|v| mnt_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);

            let mut mm_pgd_phys = None;
            let mut exe_path = None;
            let mut argv = Vec::new();
            let mut environ = Vec::new();

            if is_kvaddr(mm_address) {
                if let Some(exe_off) = mm_exe_file_off {
                    if let Ok(exe_file_va) = kernel.layer.read_u64(mm_address + exe_off) {
                        if is_kvaddr(exe_file_va) {
                            let dentry_va = f_path_dentry_off
                                .and_then(|o| kernel.layer.read_u64(exe_file_va + o).ok())
                                .filter(|&v| is_kvaddr(v));
                            let mnt_va = f_path_mnt_off
                                .and_then(|o| kernel.layer.read_u64(exe_file_va + o).ok())
                                .filter(|&v| is_kvaddr(v));
                            if let Some(dv) = dentry_va {
                                let p = resolve_dentry_path(kernel, dv, mnt_va);
                                if !p.is_empty() {
                                    exe_path = Some(p);
                                }
                            }
                        }
                    }
                }
                if let Some(pgd_off) = mm_pgd_off {
                    if let Ok(pgd_va) = kernel.layer.read_u64(mm_address + pgd_off) {
                        if is_kvaddr(pgd_va) {
                            if let Ok(phys) = kernel.layer.translate(pgd_va) {
                                mm_pgd_phys = Some(phys);
                                let pt = PageTable::new(Arc::clone(&kernel.case), phys);
                                if let (Some(as_off), Some(ae_off)) =
                                    (mm_arg_start_off, mm_arg_end_off)
                                {
                                    let a0 =
                                        kernel.layer.read_u64(mm_address + as_off).unwrap_or(0);
                                    let a1 =
                                        kernel.layer.read_u64(mm_address + ae_off).unwrap_or(0);
                                    argv = read_nul_strings(&pt, a0, a1, 32768);
                                }
                                if let (Some(es_off), Some(ee_off)) =
                                    (mm_env_start_off, mm_env_end_off)
                                {
                                    let e0 =
                                        kernel.layer.read_u64(mm_address + es_off).unwrap_or(0);
                                    let e1 =
                                        kernel.layer.read_u64(mm_address + ee_off).unwrap_or(0);
                                    environ = read_nul_strings(&pt, e0, e1, 65536);
                                }
                            }
                        }
                    }
                }
            }

            let process_key = format!("{pid}:{starttime_ticks}");
            let is_target = target_pids.is_empty() || target_pids.contains(&pid);

            if is_target {
                if let Some(f_off) = files_off {
                    if let Ok(files_va) = kernel.layer.read_u64(cur + f_off) {
                        if is_kvaddr(files_va) {
                            collect_process_fds(kernel, &process_key, pid, files_va, &mut fds);
                        }
                    }
                }
                if let Some(tg_off) = thread_group_off {
                    collect_process_threads(
                        kernel,
                        &process_key,
                        cur,
                        pid,
                        &comm,
                        tg_off,
                        pid_off,
                        comm_off,
                        stack_off,
                        mm_pgd_phys,
                        &mut threads,
                        &mut thread_activities,
                        &mut syscall_buffers,
                    );
                }
            }

            processes.push(ProcessRecord {
                process_key,
                task_address: format!("{cur:#x}"),
                host_pid: pid,
                host_tgid: tgid,
                ppid,
                comm,
                starttime_ticks,
                cgroup_path,
                pod_uid,
                container_id,
                mm_address,
                mm_pgd_phys,
                exe_path,
                argv,
                environ,
                uts_nodename,
                netns_inum,
                mntns_inum,
            });
        }

        let next_list = match kernel.layer.read_u64(cur + tasks_off) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
        let next_task = next_list.wrapping_sub(tasks_off);
        if next_task == init_va || !is_kvaddr(next_task) {
            break;
        }
        cur = next_task;
    }

    Ok(ProcessScanResult {
        processes,
        fds,
        threads,
        thread_activities,
        syscall_buffers,
        live_task_addrs,
        live_nsproxy_addrs,
    })
}

fn read_nul_strings(pt: &PageTable, start: u64, end: u64, cap: usize) -> Vec<String> {
    if start == 0 || end <= start {
        return Vec::new();
    }
    let len = (end - start).min(cap as u64) as usize;
    let Ok(bytes) = pt.read(start, len) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn syscall_name_x64(nr: i64) -> Option<&'static str> {
    Some(match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        7 => "poll",
        16 => "ioctl",
        17 => "pread64",
        18 => "pwrite64",
        19 => "readv",
        20 => "writev",
        23 => "select",
        35 => "nanosleep",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        59 => "execve",
        61 => "wait4",
        202 => "futex",
        230 => "clock_nanosleep",
        232 => "epoll_wait",
        257 => "openat",
        281 => "epoll_pwait",
        288 => "accept4",
        _ => return None,
    })
}

pub fn read_cgroup_path(kernel: &LinuxKernel, css_set_va: u64) -> Option<String> {
    let dfl_off = kernel.isf.field_offset("css_set", "dfl_cgrp")?;
    let cgrp_va = kernel.layer.read_u64(css_set_va + dfl_off).ok()?;
    if !is_kvaddr(cgrp_va) {
        return None;
    }
    let kn_off = kernel.isf.field_offset("cgroup", "kn")?;
    let kn_va = kernel.layer.read_u64(cgrp_va + kn_off).ok()?;
    if !is_kvaddr(kn_va) {
        return None;
    }
    read_kernfs_path(kernel, kn_va)
}

pub fn read_kernfs_path(kernel: &LinuxKernel, mut kn_va: u64) -> Option<String> {
    let name_off = kernel.isf.field_offset("kernfs_node", "name")?;
    let parent_off = kernel
        .isf
        .field_offset("kernfs_node", "parent")
        .or_else(|| kernel.isf.field_offset("kernfs_node", "__parent"))?;
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..32 {
        if !is_kvaddr(kn_va) || !seen.insert(kn_va) {
            break;
        }
        let name_ptr = kernel.layer.read_u64(kn_va + name_off).unwrap_or(0);
        if is_kvaddr(name_ptr) {
            if let Ok(name) = kernel.layer.read_cstring(name_ptr, 256) {
                if !name.is_empty() && name != "/" {
                    parts.push(name);
                }
            }
        }
        let parent = kernel.layer.read_u64(kn_va + parent_off).unwrap_or(0) & !3u64;
        if !is_kvaddr(parent) || parent == kn_va {
            break;
        }
        kn_va = parent;
    }
    if parts.is_empty() {
        return Some("/".to_string());
    }
    parts.reverse();
    Some(format!("/{}", parts.join("/")))
}

fn collect_process_fds(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    files_va: u64,
    out: &mut Vec<KernelFdRecord>,
) {
    let fdt_off = match kernel.isf.field_offset("files_struct", "fdt") {
        Some(o) => o,
        None => return,
    };
    let fdt_va = match kernel.layer.read_u64(files_va + fdt_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return,
    };
    let max_fds_off = kernel.isf.field_offset("fdtable", "max_fds").unwrap_or(0);
    let fd_arr_off = kernel.isf.field_offset("fdtable", "fd").unwrap_or(8);
    let max_fds = kernel
        .layer
        .read_u32(fdt_va + max_fds_off)
        .unwrap_or(0)
        .min(4096) as usize;
    let fd_arr_va = match kernel.layer.read_u64(fdt_va + fd_arr_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return,
    };
    let ptrs_bytes = match kernel.layer.read(fd_arr_va, max_fds * 8) {
        Ok(b) => b,
        Err(_) => return,
    };

    let f_path_dentry_off = kernel.isf.nested_offset("file", "f_path.dentry");
    let f_path_mnt_off = kernel.isf.nested_offset("file", "f_path.mnt");
    let f_inode_off = kernel.isf.field_offset("file", "f_inode");
    let f_mapping_off = kernel.isf.field_offset("file", "f_mapping");
    let f_priv_off = kernel.isf.field_offset("file", "private_data");

    let mut dentry_cache: HashMap<u64, String> = HashMap::new();

    for (fd, chunk) in ptrs_bytes.chunks_exact(8).enumerate() {
        let file_va = u64::from_le_bytes(chunk.try_into().unwrap());
        if !is_kvaddr(file_va) {
            continue;
        }
        let dentry_va = f_path_dentry_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));
        let mnt_va = f_path_mnt_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));

        let path = if let Some(d_va) = dentry_va {
            if let Some(cached) = dentry_cache.get(&d_va) {
                cached.clone()
            } else {
                let p = resolve_dentry_path(kernel, d_va, mnt_va);
                dentry_cache.insert(d_va, p.clone());
                p
            }
        } else {
            String::new()
        };

        let inode_va = f_inode_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));

        let (inode_number, i_mode, i_nlink, sb_va, s_magic) = if let Some(ino_va) = inode_va {
            let ino = kernel
                .isf
                .field_offset("inode", "i_ino")
                .and_then(|o| kernel.layer.read_u64(ino_va + o).ok());
            let mode = kernel
                .isf
                .field_offset("inode", "i_mode")
                .and_then(|o| kernel.layer.read_u16(ino_va + o).ok());
            let nlink = kernel
                .isf
                .field_offset("inode", "i_nlink")
                .and_then(|o| kernel.layer.read_u32(ino_va + o).ok());
            let sb = kernel
                .isf
                .field_offset("inode", "i_sb")
                .and_then(|o| kernel.layer.read_u64(ino_va + o).ok())
                .filter(|&v| is_kvaddr(v));
            let magic = sb.and_then(|s| {
                kernel
                    .isf
                    .field_offset("super_block", "s_magic")
                    .and_then(|o| kernel.layer.read_u64(s + o).ok())
            });
            (ino, mode, nlink, sb, magic)
        } else {
            (None, None, None, None, None)
        };

        let is_sock = i_mode.map(|m| (m & 0o170000) == 0o140000).unwrap_or(false)
            || path.starts_with("socket:[");
        let sk_address = if is_sock {
            f_priv_off
                .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
                .filter(|&sock_va| is_kvaddr(sock_va))
                .and_then(|sock_va| {
                    let sk_off = kernel.isf.field_offset("socket", "sk")?;
                    kernel
                        .layer
                        .read_u64(sock_va + sk_off)
                        .ok()
                        .filter(|&sk| is_kvaddr(sk))
                        .map(|sk| format!("{sk:#x}"))
                })
        } else {
            None
        };

        let kind = if is_sock {
            "socket"
        } else if path.starts_with("pipe:[") {
            "pipe"
        } else if path.starts_with("anon_inode:") {
            "anon_inode"
        } else {
            "file"
        }
        .to_string();

        let mapping_va = f_mapping_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));

        out.push(KernelFdRecord {
            process_key: process_key.to_string(),
            host_pid,
            fd: fd as i64,
            file_address: format!("{file_va:#x}"),
            kind,
            path,
            inode_address: inode_va.map(|v| format!("{v:#x}")),
            inode_number: inode_number.map(|v| v.to_string()),
            sk_address,
            filesystem_magic: s_magic,
            unlinked: i_nlink.map(|n| if n == 0 { 1 } else { 0 }),
            superblock_address: sb_va.map(|v| format!("{v:#x}")),
            mapping_address: mapping_va.map(|v| format!("{v:#x}")),
        });
    }
}

pub fn resolve_dentry_path(
    kernel: &LinuxKernel,
    mut dentry_va: u64,
    mnt_va: Option<u64>,
) -> String {
    let d_parent_off = match kernel.isf.field_offset("dentry", "d_parent") {
        Some(o) => o,
        None => return String::new(),
    };
    let d_name_name_off = match kernel.isf.nested_offset("dentry", "d_name.name") {
        Some(o) => o,
        None => return String::new(),
    };

    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if !is_kvaddr(dentry_va) || !seen.insert(dentry_va) {
            break;
        }
        let parent = kernel.layer.read_u64(dentry_va + d_parent_off).unwrap_or(0);
        let name_ptr = kernel
            .layer
            .read_u64(dentry_va + d_name_name_off)
            .unwrap_or(0);
        let name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 256).unwrap_or_default()
        } else {
            String::new()
        };
        if parent == dentry_va || !is_kvaddr(parent) {
            if !name.is_empty() && name != "/" {
                parts.push(name);
            }
            break;
        }
        if !name.is_empty() && name != "/" {
            parts.push(name);
        }
        dentry_va = parent;
    }
    let _ = mnt_va;
    if parts.is_empty() {
        return "/".to_string();
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

#[allow(clippy::too_many_arguments)]
fn collect_process_threads(
    kernel: &LinuxKernel,
    process_key: &str,
    leader_va: u64,
    leader_pid: i64,
    leader_comm: &str,
    tg_off: u64,
    pid_off: u64,
    comm_off: u64,
    stack_off: Option<u64>,
    mm_pgd_phys: Option<u64>,
    out: &mut Vec<KernelThreadRecord>,
    activities: &mut Vec<KernelThreadActivityRecord>,
    syscall_buffers: &mut Vec<KernelSyscallBufferRecord>,
) {
    let pt_regs_size = kernel.isf.type_size("pt_regs").unwrap_or(168);
    let rip_off = kernel.isf.field_offset("pt_regs", "ip").unwrap_or(128);
    let rsp_off = kernel.isf.field_offset("pt_regs", "sp").unwrap_or(152);
    let rbp_off = kernel.isf.field_offset("pt_regs", "bp").unwrap_or(32);
    let orig_ax_off = kernel.isf.field_offset("pt_regs", "orig_ax").unwrap_or(120);
    let di_off = kernel.isf.field_offset("pt_regs", "di").unwrap_or(112);
    let si_off = kernel.isf.field_offset("pt_regs", "si").unwrap_or(104);
    let dx_off = kernel.isf.field_offset("pt_regs", "dx").unwrap_or(96);
    let cs_off = kernel.isf.field_offset("pt_regs", "cs").unwrap_or(136);

    let pt_opt = mm_pgd_phys.map(|pgd| PageTable::new(Arc::clone(&kernel.case), pgd));

    let mut seen = HashSet::new();
    let mut cur = leader_va;
    for _ in 0..256 {
        if !seen.insert(cur) {
            break;
        }
        let tid = kernel
            .layer
            .read_i32(cur + pid_off)
            .unwrap_or(leader_pid as i32) as i64;
        let comm = kernel
            .layer
            .read_cstring(cur + comm_off, 16)
            .unwrap_or_else(|_| leader_comm.to_string());

        let (rip, rsp, rbp) = if let Some(s_off) = stack_off {
            if let Ok(stack_va) = kernel.layer.read_u64(cur + s_off) {
                if is_kvaddr(stack_va) {
                    // x86-64 THREAD_SIZE is 16384
                    let regs_va = stack_va + 16384 - pt_regs_size;
                    let rip_u = kernel.layer.read_u64(regs_va + rip_off).ok();
                    let rsp_u = kernel.layer.read_u64(regs_va + rsp_off).ok();
                    let rbp_u = kernel.layer.read_u64(regs_va + rbp_off).ok();
                    let cs = kernel.layer.read_u64(regs_va + cs_off).unwrap_or(0);
                    let orig_ax = kernel
                        .layer
                        .read_u64(regs_va + orig_ax_off)
                        .ok()
                        .map(|v| v as i64);
                    if cs == 0x33 {
                        if let Some(nr) = orig_ax.filter(|&n| (0..=512).contains(&n)) {
                            let di = kernel.layer.read_u64(regs_va + di_off).unwrap_or(0);
                            let si = kernel.layer.read_u64(regs_va + si_off).unwrap_or(0);
                            let dx = kernel.layer.read_u64(regs_va + dx_off).unwrap_or(0);
                            let sc_name = syscall_name_x64(nr).map(str::to_string);
                            let fd_hint = match nr {
                                0 | 1 | 3 | 17 | 18 | 19 | 20 | 42..=47 | 288
                                    if (di as i64) >= 0 && di < 65536 =>
                                {
                                    Some(di as i64)
                                }
                                _ => None,
                            };
                            activities.push(KernelThreadActivityRecord {
                                process_key: process_key.to_string(),
                                tid,
                                syscall_nr: Some(nr),
                                syscall_name: sc_name,
                                wait_channel: None,
                                fd_hint,
                            });
                            if matches!(nr, 0 | 1 | 44 | 45) && si > 0x1000 && dx > 0 && dx <= 65536
                            {
                                if let Some(ref pt) = pt_opt {
                                    if let Ok(bytes) = pt.read(si, (dx as usize).min(4096)) {
                                        let preview: String =
                                            String::from_utf8_lossy(&bytes[..bytes.len().min(256)])
                                                .into_owned();
                                        let digest = hex::encode(Sha256::digest(&bytes));
                                        syscall_buffers.push(KernelSyscallBufferRecord {
                                            process_key: process_key.to_string(),
                                            tid,
                                            syscall_nr: nr,
                                            direction: if matches!(nr, 1 | 44) {
                                                "write"
                                            } else {
                                                "read"
                                            }
                                            .to_string(),
                                            fd: fd_hint,
                                            requested_bytes: dx as i64,
                                            preview_text: preview,
                                            data_sha256: digest,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    (
                        rip_u.map(|v| format!("{v:#x}")),
                        rsp_u.map(|v| format!("{v:#x}")),
                        rbp_u.map(|v| format!("{v:#x}")),
                    )
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

        out.push(KernelThreadRecord {
            process_key: process_key.to_string(),
            tid,
            task_address: format!("{cur:#x}"),
            comm,
            rip,
            rsp,
            rbp,
        });

        let next_tg = match kernel.layer.read_u64(cur + tg_off) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
        let next_task = next_tg.wrapping_sub(tg_off);
        if next_task == leader_va || !is_kvaddr(next_task) {
            break;
        }
        cur = next_task;
    }
}

pub fn extract_container_id_from_cgroup(cg: &str) -> Option<String> {
    for part in cg.split('/') {
        if let Some(rest) = part.strip_prefix("cri-containerd-") {
            let cid = rest.trim_end_matches(".scope");
            if cid.len() >= 12 {
                return Some(cid.to_string());
            }
        }
        if let Some(rest) = part.strip_prefix("docker-") {
            let cid = rest.trim_end_matches(".scope");
            if cid.len() >= 12 {
                return Some(cid.to_string());
            }
        }
    }
    None
}

#[inline]
pub fn is_kvaddr(addr: u64) -> bool {
    addr >= 0xFFFF_0000_0000_0000 && addr != u64::MAX
}
