use std::process::{Command, Output, Stdio};

fn rencfs(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rencfs"))
        .args(args)
        .env("RENCFS_PASSWORD", "test-password")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn help_lists_subcommands() {
    let out = rencfs(&["--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("mount"), "{stdout}");
    assert!(stdout.contains("passwd"), "{stdout}");
}

/// Without a terminal it can't read the passwords, but it must get as far as asking for them.
#[cfg(target_os = "linux")]
#[test]
fn passwd_is_dispatched() {
    use std::os::unix::process::CommandExt;

    let data_dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rencfs"));
    cmd.args(["passwd", "--data-dir", data_dir.path().to_str().unwrap()])
        .stdin(Stdio::null());
    // detach from the terminal, otherwise it would wait for input when the tests run from one
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Enter old password"), "{stdout}");
    assert!(!stdout.contains("Invalid subcommand"), "{stdout}");
}

#[cfg(target_os = "windows")]
#[test]
fn mount_reports_unsupported_platform() {
    let data_dir = tempfile::tempdir().unwrap();
    let out = rencfs(&[
        "mount",
        "--mount-point",
        "X:",
        "--data-dir",
        data_dir.path().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("not supported on this platform"),
        "{stdout}"
    );
}
