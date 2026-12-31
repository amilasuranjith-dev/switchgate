#[cfg(windows)]
use crate::security::write_private_file;
use std::path::Path;

#[cfg(windows)]
fn system32_exe(name: &str) -> std::path::PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    std::path::PathBuf::from(root).join("System32").join(name)
}

/// Check whether SwitchGate is currently registered for Windows logon autostart.
pub fn is_autostart_enabled(data_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let vbs_exists = data_dir.join("start-hidden.vbs").exists();
        let reg_ok = std::process::Command::new(system32_exe("reg.exe"))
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
/// Uses full System32 paths and UTF-16LE BOM for VBScript Unicode path safety.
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
        // Write UTF-16LE with BOM so Windows Script Host handles non-ASCII paths cleanly
        let mut utf16_bytes = Vec::with_capacity(2 + vbs.len() * 2);
        utf16_bytes.extend_from_slice(&[0xFF, 0xFE]);
        for u in vbs.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        write_private_file(&vbs_path, &utf16_bytes).map_err(|e| e.to_string())?;

        let wscript = system32_exe("wscript.exe");
        let cmd_val = format!("\"{}\" \"{}\"", wscript.display(), vbs_path.display());
        let out = std::process::Command::new(system32_exe("reg.exe"))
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
        let _ = std::process::Command::new(system32_exe("reg.exe"))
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
