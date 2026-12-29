// Auto-update (agent side): check GitHub releases, download the zip +
// SHA256SUMS.txt, verify the hash, stage under <data>/updates/<version>
// and hand off to an update.cmd helper that waits for this process to
// exit, extracts, runs the packaged install.ps1 and restarts the agent.
//
// Safety rules:
// - Only https://github.com/Nima389/muse-desk release assets, redirects
//   only to GitHub's asset hosts (net::http_get_bytes allowlist).
// - The zip is never executed unless its SHA-256 matches SHA256SUMS.txt
//   from the same release AND the user confirmed update.apply in the
//   panel (Confirm class, high risk).
// - If a signature asset (*.zip.sig) exists but signature verification
//   is not implemented yet, apply REFUSES rather than ignoring it.
// - On Linux (no WinHTTP) check/apply return a graceful error.
use crate::crypto::*;
use crate::json::{self, Value};
use crate::net;
use crate::state::Shared;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

pub type CmdResult = Result<Value, (String, String)>;

fn err(code: &str, msg: impl Into<String>) -> (String, String) {
    (code.to_string(), msg.into())
}

const RELEASES_API: &str = "https://api.github.com/repos/Nima389/muse-desk/releases/latest";
const DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const MAX_ZIP_BYTES: usize = 256 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub tag: String,
    pub latest: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub sha256_url: Option<String>,
    pub sig_url: Option<String>,
    pub html_url: Option<String>,
}

/// Compare dotted numeric versions ("v0.2.0" vs "0.1.0"); non-numeric
/// suffixes are ignored per component. Returns -1/0/1.
pub fn compare_versions(a: &str, b: &str) -> i32 {
    let parse = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches('v')
            .split('.')
            .map(|part| {
                part.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .unwrap_or(0)
            })
            .collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let (x, y) = (va.get(i).copied().unwrap_or(0), vb.get(i).copied().unwrap_or(0));
        if x != y {
            return if x > y { 1 } else { -1 };
        }
    }
    0
}

pub fn update_available(current: &str, latest: &str) -> bool {
    compare_versions(latest, current) > 0
}

/// Pick the Windows zip + SHA256SUMS.txt (+ optional .sig) out of a
/// GitHub "latest release" JSON payload. Pure; unit-tested.
pub fn parse_release(payload: &Value) -> Result<ReleaseInfo, String> {
    let tag = payload
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or("پاسخ گیت‌هاب tag_name ندارد")?
        .to_string();
    let latest = tag.trim_start_matches('v').to_string();
    let mut info = ReleaseInfo {
        tag,
        latest,
        asset_name: None,
        asset_url: None,
        sha256_url: None,
        sig_url: None,
        html_url: payload.get("html_url").and_then(|v| v.as_str()).map(|s| s.to_string()),
    };
    if let Some(assets) = payload.get("assets").and_then(|v| v.as_arr()) {
        for asset in assets {
            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let lower = name.to_lowercase();
            if lower == "sha256sums.txt" {
                info.sha256_url = url;
            } else if lower.ends_with(".zip.sig") {
                info.sig_url = url;
            } else if lower.ends_with(".zip") {
                // Prefer the Live portable zip
                // (MuseDesk-<v>-live-windows-x64.zip); accept the old
                // MuseDesk-<v>-windows-x64.zip name too. Keep the
                // first other zip seen as a fallback.
                let rank = if lower.contains("musedesk") && lower.contains("-live-") {
                    3
                } else if lower.contains("musedesk") || lower.contains("2bdesk") {
                    2
                } else {
                    1
                };
                let current_rank = info
                    .asset_name
                    .as_deref()
                    .map(|n| {
                        let n = n.to_lowercase();
                        if n.contains("musedesk") && n.contains("-live-") {
                            3
                        } else if n.contains("musedesk") || n.contains("2bdesk") {
                            2
                        } else {
                            1
                        }
                    })
                    .unwrap_or(0);
                if rank > current_rank {
                    info.asset_name = Some(name.to_string());
                    info.asset_url = url;
                }
            }
        }
    }
    Ok(info)
}

/// Find the expected hash for `asset_name` in SHA256SUMS.txt content
/// ("<hex>  <name>" or "<hex> *<name>" lines). Pure; unit-tested.
pub fn expected_sha256(sums: &str, asset_name: &str) -> Option<String> {
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim().to_lowercase();
        let name = parts.next()?.trim().trim_start_matches('*').trim();
        // Sums files sometimes carry a path prefix; compare basenames.
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if base == asset_name
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash);
        }
    }
    None
}

fn fetch_release() -> Result<ReleaseInfo, (String, String)> {
    let (status, body) = net::http_request_accept(
        "GET",
        RELEASES_API,
        None,
        30,
        "application/vnd.github+json",
    )
    .map_err(|e| err("update_check_failed", e))?;
    if status >= 300 {
        return Err(err(
            "update_check_failed",
            format!("GitHub API {}: {}", status, body.chars().take(200).collect::<String>()),
        ));
    }
    let payload = json::parse(&body).map_err(|e| err("update_check_failed", e))?;
    parse_release(&payload).map_err(|e| err("update_check_failed", e))
}

fn check_json(info: &ReleaseInfo) -> Value {
    let current = env!("CARGO_PKG_VERSION");
    Value::obj(vec![
        ("current", Value::from(current)),
        ("latest", Value::from(info.latest.clone())),
        ("tag", Value::from(info.tag.clone())),
        (
            "update_available",
            Value::from(update_available(current, &info.latest)),
        ),
        (
            "asset_name",
            info.asset_name.clone().map(Value::from).unwrap_or(Value::Null),
        ),
        (
            "asset_url",
            info.asset_url.clone().map(Value::from).unwrap_or(Value::Null),
        ),
        (
            "sha256_url",
            info.sha256_url.clone().map(Value::from).unwrap_or(Value::Null),
        ),
        (
            "signature_present",
            Value::from(info.sig_url.is_some()),
        ),
        (
            "html_url",
            info.html_url.clone().map(Value::from).unwrap_or(Value::Null),
        ),
    ])
}

pub fn update_check() -> CmdResult {
    let info = fetch_release()?;
    Ok(check_json(&info))
}

fn validate_asset_url(url: &str) -> Result<(), (String, String)> {
    // browser_download_url for our repo only; the redirect allowlist in
    // http_get_bytes covers the CDN hop.
    if url.starts_with("https://github.com/Nima389/muse-desk/releases/download/") {
        Ok(())
    } else {
        Err(err(
            "update_refused",
            format!("آدرس دانلود خارج از مخزن رسمی است: {}", url),
        ))
    }
}

/// The helper script run after the agent exits. ASCII only (terminal
/// safety). It stops any running agent, extracts the verified zip,
/// runs the packaged install.ps1 if present, and relaunches MuseDesk.
pub fn update_cmd_script(staging: &str, zip_name: &str) -> String {
    format!(
        "@echo off\r\n\
         rem MuseDesk auto-update helper (generated; hash already verified)\r\n\
         set \"STAGE={staging}\"\r\n\
         set \"ZIP=%STAGE%\\{zip_name}\"\r\n\
         timeout /t 3 /nobreak >nul\r\n\
         taskkill /IM MuseDesk.exe /F >nul 2>&1\r\n\
         taskkill /IM 2BDesk.exe /F >nul 2>&1\r\n\
         timeout /t 2 /nobreak >nul\r\n\
         if exist \"%STAGE%\\extracted\" rmdir /S /Q \"%STAGE%\\extracted\"\r\n\
         powershell -NoProfile -ExecutionPolicy Bypass -Command \"Expand-Archive -LiteralPath '%ZIP%' -DestinationPath '%STAGE%\\extracted' -Force\"\r\n\
         if errorlevel 1 exit /b 1\r\n\
         for /r \"%STAGE%\\extracted\" %%F in (install.ps1) do (\r\n\
         \x20 powershell -NoProfile -ExecutionPolicy Bypass -File \"%%F\" -Update\r\n\
         \x20 goto :installed\r\n\
         )\r\n\
         :installed\r\n\
         if exist \"%LOCALAPPDATA%\\MuseDesk\\MuseDesk.exe\" (\r\n\
         \x20 start \"\" \"%LOCALAPPDATA%\\MuseDesk\\MuseDesk.exe\"\r\n\
         ) else if exist \"%STAGE%\\extracted\\MuseDesk.exe\" (\r\n\
         \x20 start \"\" \"%STAGE%\\extracted\\MuseDesk.exe\"\r\n\
         )\r\n",
        staging = staging,
        zip_name = zip_name
    )
}

pub fn update_apply(shared: &Arc<Shared>, params: &Value) -> CmdResult {
    let force = params.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
    let info = fetch_release()?;
    let current = env!("CARGO_PKG_VERSION");
    if !force && !update_available(current, &info.latest) {
        let mut out = check_json(&info);
        out.set("applied", Value::from(false));
        out.set("reason", Value::from("up_to_date"));
        return Ok(out);
    }
    // A signature we cannot verify yet must stop the update, not be
    // silently ignored.
    if info.sig_url.is_some() {
        return Err(err(
            "signature_unverified",
            "این ریلیز فایل امضا (.sig) دارد ولی تأیید امضا هنوز پیاده نشده است؛ به‌روزرسانی خودکار رد شد و باید دستی نصب شود",
        ));
    }
    let asset_name = info
        .asset_name
        .clone()
        .ok_or_else(|| err("update_refused", "در ریلیز فایل zip پیدا نشد"))?;
    let asset_url = info
        .asset_url
        .clone()
        .ok_or_else(|| err("update_refused", "آدرس دانلود zip نیست"))?;
    let sha256_url = info
        .sha256_url
        .clone()
        .ok_or_else(|| err("update_refused", "SHA256SUMS.txt در ریلیز نیست؛ بدون تأیید هش نصب نمی‌شود"))?;
    validate_asset_url(&asset_url)?;
    validate_asset_url(&sha256_url)?;
    if asset_name.contains(['/', '\\']) || asset_name.contains("..") {
        return Err(err("update_refused", "نام فایل ریلیز نامعتبر است"));
    }

    let (status, sums_bytes) =
        net::http_get_bytes(&sha256_url, MAX_SUMS_BYTES, DOWNLOAD_HOSTS, 60)
            .map_err(|e| err("update_download_failed", e))?;
    if status >= 300 {
        return Err(err("update_download_failed", format!("SHA256SUMS HTTP {}", status)));
    }
    let sums = String::from_utf8_lossy(&sums_bytes).to_string();
    let expected = expected_sha256(&sums, &asset_name).ok_or_else(|| {
        err(
            "update_refused",
            format!("هش {} در SHA256SUMS.txt پیدا نشد", asset_name),
        )
    })?;

    let (status, zip_bytes) =
        net::http_get_bytes(&asset_url, MAX_ZIP_BYTES, DOWNLOAD_HOSTS, 300)
            .map_err(|e| err("update_download_failed", e))?;
    if status >= 300 {
        return Err(err("update_download_failed", format!("zip HTTP {}", status)));
    }
    let actual = sha256_hex(&zip_bytes);
    if actual != expected {
        shared.audit(
            "update.apply",
            "hash-mismatch",
            &format!("{} expected {} got {}", asset_name, expected, actual),
        );
        return Err(err(
            "hash_mismatch",
            "هش SHA-256 فایل دانلودشده با SHA256SUMS.txt یکی نیست؛ نصب رد شد",
        ));
    }

    // Stage under <data>/updates/<latest>/ and write the helper.
    let staging: PathBuf = shared.data_dir.join("updates").join(&info.latest);
    std::fs::create_dir_all(&staging).map_err(|e| err("update_stage_failed", e.to_string()))?;
    let zip_path = staging.join(&asset_name);
    std::fs::write(&zip_path, &zip_bytes)
        .map_err(|e| err("update_stage_failed", e.to_string()))?;
    std::fs::write(staging.join("SHA256SUMS.txt"), &sums_bytes)
        .map_err(|e| err("update_stage_failed", e.to_string()))?;
    let cmd_path = staging.join("update.cmd");
    {
        let mut f = std::fs::File::create(&cmd_path)
            .map_err(|e| err("update_stage_failed", e.to_string()))?;
        f.write_all(update_cmd_script(&staging.to_string_lossy(), &asset_name).as_bytes())
            .map_err(|e| err("update_stage_failed", e.to_string()))?;
    }
    shared.audit(
        "update.apply",
        "staged",
        &format!("{} -> {} sha256 {}", current, info.latest, actual),
    );

    #[cfg(windows)]
    {
        // Launch the helper detached, then exit so it can replace the
        // exe. The short delay lets this response reach the client.
        let launched = std::process::Command::new("cmd.exe")
            .args(["/C", "start", "", "/min", &cmd_path.to_string_lossy()])
            .spawn()
            .is_ok();
        if !launched {
            return Err(err(
                "update_stage_failed",
                format!(
                    "فایل تأیید و آماده شد ولی اجرای update.cmd ناموفق بود: {}",
                    cmd_path.display()
                ),
            ));
        }
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(3));
            std::process::exit(0);
        });
        let mut out = check_json(&info);
        out.set("applied", Value::from(true));
        out.set("staged", Value::from(true));
        out.set("sha256", Value::from(actual));
        out.set("staging_dir", Value::from(staging.to_string_lossy().to_string()));
        out.set("installer_launched", Value::from(true));
        out.set("restarting", Value::from(true));
        Ok(out)
    }
    #[cfg(not(windows))]
    {
        let _ = cmd_path;
        Err(err(
            "unsupported",
            "نصب به‌روزرسانی فقط روی ویندوز انجام می‌شود",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(update_available("0.1.0", "0.2.0"));
        assert!(update_available("0.1.0", "v0.1.1"));
        assert!(!update_available("0.2.0", "0.2.0"));
        assert!(!update_available("0.2.0", "0.1.9"));
        assert!(update_available("0.9.9", "1.0.0"));
        assert_eq!(compare_versions("v1.2", "1.2.0"), 0);
    }

    #[test]
    fn parse_release_picks_assets() {
        let payload = json::parse(
            r#"{"tag_name":"v0.2.0","html_url":"https://github.com/Nima389/muse-desk/releases/tag/v0.2.0","assets":[
              {"name":"other.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/other.zip"},
              {"name":"MuseDesk-0.2.0-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-windows-x64.zip"},
              {"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/SHA256SUMS.txt"}
            ]}"#,
        )
        .unwrap();
        let info = parse_release(&payload).unwrap();
        assert_eq!(info.latest, "0.2.0");
        assert_eq!(info.asset_name.as_deref(), Some("MuseDesk-0.2.0-windows-x64.zip"));
        assert!(info.sha256_url.is_some());
        assert!(info.sig_url.is_none());
    }

    #[test]
    fn parse_release_prefers_live_zip() {
        let payload = json::parse(
            r#"{"tag_name":"v0.2.0","assets":[
              {"name":"MuseDesk-0.2.0-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-windows-x64.zip"},
              {"name":"MuseDesk-0.2.0-live-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-live-windows-x64.zip"},
              {"name":"MuseDesk-0.2.0-setup.exe","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk-0.2.0-setup.exe"}
            ]}"#,
        )
        .unwrap();
        let info = parse_release(&payload).unwrap();
        assert_eq!(
            info.asset_name.as_deref(),
            Some("MuseDesk-0.2.0-live-windows-x64.zip")
        );
    }

    #[test]
    fn parse_release_detects_signature() {
        let payload = json::parse(
            r#"{"tag_name":"v0.3.0","assets":[
              {"name":"MuseDesk-0.3.0-windows-x64.zip","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/MuseDesk-0.3.0-windows-x64.zip"},
              {"name":"MuseDesk-0.3.0-windows-x64.zip.sig","browser_download_url":"https://github.com/Nima389/muse-desk/releases/download/v0.3.0/MuseDesk-0.3.0-windows-x64.zip.sig"}
            ]}"#,
        )
        .unwrap();
        let info = parse_release(&payload).unwrap();
        assert!(info.sig_url.is_some());
    }

    #[test]
    fn expected_sha256_parsing() {
        let hash = "a".repeat(64);
        let sums = format!("{}  MuseDesk-0.2.0-windows-x64.zip\n{} *other.zip\n", hash, "b".repeat(64));
        assert_eq!(
            expected_sha256(&sums, "MuseDesk-0.2.0-windows-x64.zip").as_deref(),
            Some(hash.as_str())
        );
        assert!(expected_sha256(&sums, "missing.zip").is_none());
        assert!(expected_sha256("not-a-hash  x.zip", "x.zip").is_none());
    }

    #[test]
    fn asset_url_validation() {
        assert!(validate_asset_url(
            "https://github.com/Nima389/muse-desk/releases/download/v0.2.0/MuseDesk.zip"
        )
        .is_ok());
        assert!(validate_asset_url("https://evil.example/MuseDesk.zip").is_err());
        assert!(validate_asset_url(
            "https://github.com/someone-else/muse-desk/releases/download/v0.2.0/x.zip"
        )
        .is_err());
    }
}
