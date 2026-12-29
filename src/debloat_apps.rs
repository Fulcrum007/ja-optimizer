//! Debloat app catalogue and Windows PowerShell Appx removal.
//!
//! Removal is intentionally a separate explicit action; it is not snapshot-
//! reversible and removed apps may need to be reinstalled from Microsoft Store.

use std::fs;
use std::os::windows::process::CommandExt;
use std::process::Command;

use crate::debloat_apps_data::{DebloatApp, APPS};
use crate::win::CREATE_NO_WINDOW;

pub fn apps() -> &'static [DebloatApp] {
    APPS
}

pub fn find(id: &str) -> Option<&'static DebloatApp> {
    APPS.iter().find(|app| app.id == id)
}

/// Removes the selected current-user Appx packages. When `all_users` is true,
/// it also removes all-user package registrations and provisioned packages
/// (requires an elevated process).
pub fn remove_apps(ids: &[String], all_users: bool) -> (usize, usize, Vec<String>) {
    if ids.is_empty() {
        return (0, 0, Vec::new());
    }
    // Ids come from the generated catalogue. Validate anyway before embedding
    // them in the temporary PowerShell script.
    let mut targets = Vec::new();
    for id in ids {
        if let Some(app) = find(id) {
            if !app
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                continue;
            }
            let escaped = app.id.replace('\'', "''");
            targets.push(format!("'{escaped}'"));
        }
    }
    if targets.is_empty() {
        return (0, 0, vec!["no valid app ids".into()]);
    }
    let script = format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$targets = @({targets})
$allUsers = ${all_users}
foreach ($name in $targets) {{
    $packages = @(Get-AppxPackage -Name $name)
    if ($packages.Count -eq 0) {{
        Write-Output ("MISSING|" + $name)
        continue
    }}
    if ($allUsers) {{
        $packages | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue
    }} else {{
        $packages | Remove-AppxPackage -ErrorAction SilentlyContinue
    }}
    $remaining = @(Get-AppxPackage -Name $name)
    if ($remaining.Count -eq 0) {{
        Write-Output ("OK|" + $name)
    }} else {{
        Write-Output ("FAIL|" + $name)
    }}
}}
if ($allUsers) {{
    foreach ($name in $targets) {{
        $provisioned = @(Get-AppxProvisionedPackage -Online | Where-Object {{ $_.DisplayName -eq $name }})
        if ($provisioned.Count -gt 0) {{
            $provisioned | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null
        }}
    }}
}}
"#,
        targets = targets.join(","),
        all_users = if all_users { "true" } else { "false" }
    );
    let script_path = std::env::temp_dir().join(format!(
        "ja-remove-apps-{}-{}.ps1",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    ));
    if let Err(e) = fs::write(&script_path, script) {
        return (0, 0, vec![format!("write PowerShell script: {e}")]);
    }
    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = fs::remove_file(&script_path);
    match output {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let mut removed = 0usize;
            let mut missing = 0usize;
            let mut errors = Vec::new();
            for line in text.lines() {
                let line = line.trim();
                if let Some(id) = line.strip_prefix("OK|") {
                    removed += 1;
                    let _ = id;
                } else if line.starts_with("MISSING|") {
                    missing += 1;
                } else if let Some(id) = line.strip_prefix("FAIL|") {
                    errors.push(format!("could not remove {id} (installed or in use?)"));
                }
            }
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                errors.push(format!(
                    "PowerShell exited {}: {}",
                    output.status.code().unwrap_or(-1),
                    stderr.trim()
                ));
            }
            if removed == 0 && missing == 0 && errors.is_empty() {
                errors.push("PowerShell produced no removal results".into());
            }
            (removed, missing, errors)
        }
        Err(e) => (0, 0, vec![format!("run PowerShell: {e}")]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn app_catalogue_has_unique_ids() {
        let mut ids = HashSet::new();
        for app in apps() {
            assert!(ids.insert(app.id), "duplicate app {}", app.id);
            assert!(!app.id.is_empty());
        }
        assert!(ids.len() >= 100);
    }
}
