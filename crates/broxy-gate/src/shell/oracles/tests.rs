use super::*;
use std::os::unix::fs::PermissionsExt;

fn write_exec(path: &Path, body: &str) -> Result<()> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn uv_command_strips_config_env_and_passes_no_config() {
    let dir = Path::new("/tmp/broxy-oracle-check");
    let cmd = uv_with(Path::new("uv"), dir);
    assert_eq!(cmd.get_current_dir(), Some(dir));
    assert!(cmd.get_args().any(|a| a == OsStr::new("--no-config")));
    let envs: Vec<_> = cmd.get_envs().collect();
    for key in [
        "UV_CONFIG_FILE",
        "UV_PROJECT",
        "UV_ENV_FILE",
        "UV_PROJECT_ENVIRONMENT",
        "UV_NO_CONFIG",
    ] {
        assert!(
            envs.iter()
                .any(|(k, v)| *k == OsStr::new(key) && v.is_none()),
            "uv must clear {key}"
        );
    }
    let py_cmd = uv_python_cmd(Path::new("uv"), dir);
    let py_args: Vec<&OsStr> = py_cmd.get_args().collect();
    assert_eq!(
        py_args,
        [
            "--no-config",
            "run",
            "--offline",
            "--no-project",
            "--no-env-file",
            "python3",
            "-I"
        ]
        .map(OsStr::new)
    );
}

#[test]
fn python_probe_falls_back_only_on_missing_uv_and_fails_closed_on_uv_error() -> Result<()> {
    let base = std::env::temp_dir().join(format!("broxy-oracle-probe-{}", std::process::id()));
    if base.exists() {
        fs::remove_dir_all(&base)?;
    }
    let res = (|| -> Result<()> {
        let (d_ok, d_miss, d_fail) = (base.join("ok"), base.join("miss"), base.join("fail"));
        for d in [&d_ok, &d_miss, &d_fail] {
            fs::create_dir_all(d)?;
        }
        let py_ok = "#!/bin/sh\necho Python 3.12.0\n";
        write_exec(&d_ok.join("uv"), "#!/bin/sh\necho uv-stub-ok\n")?;
        write_exec(&d_ok.join("python3"), "#!/bin/sh\nexit 99\n")?;
        write_exec(&d_miss.join("python3"), py_ok)?;
        write_exec(
            &d_fail.join("uv"),
            "#!/bin/sh\necho 'uv-probe-broken' >&2\nexit 2\n",
        )?;
        write_exec(&d_fail.join("python3"), py_ok)?;
        let uv_list = [PathBuf::from("uv")];
        let chosen_uv = python_with(
            &d_ok,
            &uv_list,
            Path::new("python3"),
            Some(d_ok.as_os_str()),
        )?;
        assert_eq!(chosen_uv.get_program(), OsStr::new("uv"));
        let chosen_py = python_with(
            &d_miss,
            &uv_list,
            Path::new("python3"),
            Some(d_miss.as_os_str()),
        )?;
        assert_eq!(chosen_py.get_program(), OsStr::new("python3"));
        let err = python_with(
            &d_fail,
            &uv_list,
            Path::new("python3"),
            Some(d_fail.as_os_str()),
        )
        .err()
        .ok_or("broken uv must fail closed instead of falling back to python3")?;
        assert!(
            err.to_string().contains("uv-probe-broken"),
            "missing uv diagnostic: {err}"
        );
        Ok(())
    })();
    let clean = fs::remove_dir_all(&base);
    res?;
    clean?;
    Ok(())
}
