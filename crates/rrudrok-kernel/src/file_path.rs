//! Reviewed backing-file flags and synthetic dentry names (KKudroK b2a3f69).
use anyhow::{ensure, Context, Result};
use rrudrok_core::linux::LinuxKernel;

pub fn backing_flag(banner: &str) -> Option<u64> {
    let release = banner
        .strip_prefix("Linux version ")?
        .split_whitespace()
        .next()?;
    match release {
        "4.18.0-553.184.1.el8_10.x86_64"
        | "5.14.0-687.65.1.el9_8.x86_64"
        | "5.14.0-687.66.1.el9_8.x86_64"
        | "6.12.0-211.73.1.el10_2.x86_64"
        | "6.12.0-211.74.1.el10_2.x86_64"
        | "6.8.0-1067-aws" => return Some(1 << 25),
        "6.1.189-236.400.amzn2023.x86_64" => return Some(0),
        "7.0.0-1014-aws" | "7.0.0-38-generic" | "7.0.0-42-generic" => return Some(1 << 24),
        _ => {}
    }
    // Unreviewed vendor builds cannot inherit an upstream flag assignment.
    if release.contains('-') {
        return None;
    }
    let mut parts = release.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().unwrap_or("0").parse().ok()?;
    if major != 6 || !(5..=18).contains(&minor) {
        return None;
    }
    Some(
        1 << if minor >= 14 || (minor == 12 && patch >= 105) {
            24
        } else {
            25
        },
    )
}

pub fn mapped_path_address(kernel: &LinuxKernel, file: u64) -> Result<(u64, &'static str)> {
    let normal = kernel
        .isf
        .field_offset("file", "f_path")
        .context("Missing file.f_path")?;
    if kernel.isf.type_size("backing_file").is_none() {
        return Ok((file + normal, "file.f_path"));
    }
    let mode_off = kernel
        .isf
        .field_offset("file", "f_mode")
        .context("Missing file.f_mode")?;
    let mode = kernel.layer.read_u32(file + mode_off)? as u64;
    let flag = backing_flag(kernel.case.kernel_banner().unwrap_or(""));
    if flag.is_none() && mode & ((1 << 24) | (1 << 25)) != 0 {
        anyhow::bail!("Unreviewed backing-file flag for this kernel build");
    }
    if flag.is_some_and(|f| mode & f != 0) {
        let embedded = kernel
            .isf
            .field_offset("backing_file", "file")
            .context("Missing backing_file.file")?;
        let user_path = kernel
            .isf
            .field_offset("backing_file", "user_path")
            .context("Missing backing_file.user_path")?;
        let base = file
            .checked_sub(embedded)
            .context("Invalid backing file pointer")?;
        return Ok((base + user_path, "backing_file.user_path"));
    }
    Ok((file + normal, "file.f_path"))
}

/// None means a normal pathname; Some(Err) prevents inventing a path for a callback.
pub fn special_dentry(
    kernel: &LinuxKernel,
    dentry: u64,
    mount: Option<u64>,
) -> Option<Result<String>> {
    let parent = kernel.isf.field_offset("dentry", "d_parent")?;
    if kernel.layer.read_u64(dentry + parent).ok()? != dentry {
        return None;
    }
    if let (Some(mnt), Some(root)) = (mount, kernel.isf.field_offset("vfsmount", "mnt_root")) {
        if kernel.layer.read_u64(mnt + root).ok() == Some(dentry) {
            return None;
        }
    }
    let ops = kernel
        .layer
        .read_u64(dentry + kernel.isf.field_offset("dentry", "d_op")?)
        .ok()?;
    if ops == 0 {
        return None;
    }
    let callback = kernel
        .layer
        .read_u64(ops + kernel.isf.field_offset("dentry_operations", "d_dname")?)
        .ok()?;
    if callback == 0 {
        return None;
    }
    Some((|| {
        if kernel.symbol_va("sockfs_dname") == Some(callback) {
            let inode = kernel.layer.read_u64(
                dentry
                    + kernel
                        .isf
                        .field_offset("dentry", "d_inode")
                        .context("Missing d_inode")?,
            )?;
            ensure!(inode != 0, "Socket dentry has no inode");
            let mode = kernel.layer.read_u16(
                inode
                    + kernel
                        .isf
                        .field_offset("inode", "i_mode")
                        .context("Missing i_mode")?,
            )?;
            let number = kernel.layer.read_u64(
                inode
                    + kernel
                        .isf
                        .field_offset("inode", "i_ino")
                        .context("Missing i_ino")?,
            )?;
            return socket_label(mode, number);
        }
        ensure!(
            kernel.symbol_va("simple_dname") == Some(callback),
            "Unsupported d_dname callback"
        );
        let name = kernel.layer.read_u64(
            dentry
                + kernel
                    .isf
                    .nested_offset("dentry", "d_name.name")
                    .context("Missing d_name.name")?,
        )?;
        let length = kernel.layer.read_u32(
            dentry
                + kernel
                    .isf
                    .nested_offset("dentry", "d_name.len")
                    .context("Missing d_name.len")?,
        )?;
        ensure!(
            (1..=4096).contains(&length),
            "Invalid synthetic name length"
        );
        let bytes = kernel.layer.read(name, length as usize)?;
        ensure!(!bytes.contains(&0), "Embedded NUL in synthetic name");
        let value = String::from_utf8_lossy(&bytes);
        Ok(format!("/{value} (deleted)"))
    })())
}

fn socket_label(mode: u16, number: u64) -> Result<String> {
    ensure!(
        mode & 0o170000 == 0o140000 && number > 0,
        "Invalid socket inode"
    );
    Ok(format!("socket:[{number}]"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vendor_backports_and_nonotify_are_not_guessed() {
        for build in [
            "4.18.0-553.184.1.el8_10.x86_64",
            "5.14.0-687.65.1.el9_8.x86_64",
            "5.14.0-687.66.1.el9_8.x86_64",
            "6.12.0-211.73.1.el10_2.x86_64",
            "6.12.0-211.74.1.el10_2.x86_64",
        ] {
            assert_eq!(
                backing_flag(&format!("Linux version {build} test")),
                Some(1 << 25)
            );
        }
        assert_eq!(backing_flag("Linux version 6.12.104"), Some(1 << 25));
        assert_eq!(backing_flag("Linux version 6.12.105"), Some(1 << 24));
        assert_eq!(
            backing_flag("Linux version 6.1.189-236.400.amzn2023.x86_64"),
            Some(0)
        );
        assert_eq!(backing_flag("Linux version 5.14.0-unknown"), None);
        assert_eq!(backing_flag("Linux version 6.12.200-unreviewed"), None);
        assert_eq!(
            (1u64 << 26) & backing_flag("Linux version 6.8.0-1067-aws").unwrap(),
            0
        );
    }
    #[test]
    fn socket_names_require_socket_mode_and_nonzero_inode() {
        assert_eq!(socket_label(0o140777, 12345).unwrap(), "socket:[12345]");
        assert!(socket_label(0o100644, 12345).is_err());
        assert!(socket_label(0o140777, 0).is_err());
    }
}
