#[cfg(windows)]
use crate::security::enforce_owner_only_acl;
use std::path::Path;

/// Check whether SwitchGate is currently registered for Windows logon autostart.
pub fn is_autostart_enabled(data_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let vbs_exists = data_dir.join("start-hidden.vbs").exists();
        let reg_ok = std::process::Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "SwitchGate",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        vbs_exists && reg_ok
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        false
    }
}

/// Register SwitchGate to start silently at Windows logon (no console window).
pub fn install_autostart(data_dir: &Path) -> Result<String, String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let vbs_path = data_dir.join("start-hidden.vbs");
        let escaped_exe = exe.display().to_string().replace('"', "\"\"");
        let vbs = format!(
            "Set sh = CreateObject(\"WScript.Shell\")\r\nsh.Run \"\"\"{escaped_exe}\"\" serve\", 0, False\r\n"
        );
        std::fs::write(&vbs_path, vbs).map_err(|e| e.to_string())?;
        let _ = enforce_owner_only_acl(&vbs_path);

        let cmd_val = format!("wscript.exe \"{}\"", vbs_path.display());
        let out = std::process::Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "SwitchGate",
                "/t",
                "REG_SZ",
                "/d",
                &cmd_val,
                "/f",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).to_string());
        }
        Ok(vbs_path.display().to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Err("autostart is currently implemented for Windows only".into())
    }
}

/// Deactivate and remove SwitchGate from Windows logon startup.
pub fn uninstall_autostart(data_dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "SwitchGate",
                "/f",
            ])
            .output();
        let _ = std::fs::remove_file(data_dir.join("start-hidden.vbs"));
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Err("autostart is currently implemented for Windows only".into())
    }
}
