#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{Config, TailscaleMode};
use crate::json::JsonValue;

pub(crate) static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(not(unix))]
pub(crate) fn terminate_process_group(pgid: i32) {
    if pgid > 0 {
        terminate_pid(pgid as u32);
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_process_group(pgid: i32) {
    if pgid > 0 {
        kill_pid_tree(pgid as u32);
    }
}

#[cfg(unix)]
pub(crate) fn terminate_process_group(pgid: i32) {
    if pgid <= 0 {
        return;
    }
    let cmd = format!("kill -TERM -{pgid} 2>/dev/null || kill -TERM {pgid} 2>/dev/null");
    let _ = Command::new("sh")
        .args(["-c", &cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(unix)]
pub(crate) fn kill_process_group(pgid: i32) {
    if pgid <= 0 {
        return;
    }
    let cmd = format!("kill -KILL -{pgid} 2>/dev/null || kill -KILL {pgid} 2>/dev/null");
    let _ = Command::new("sh")
        .args(["-c", &cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub(crate) fn terminate_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(unix)]
    {
        let cmd = format!("kill -TERM {pid} 2>/dev/null");
        let _ = Command::new("sh")
            .args(["-c", &cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_pid_tree(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub(crate) fn install_signal_handlers() {}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TailscaleStatusInfo {
    pub(crate) dns_name: String,
}

pub(crate) fn parse_tailscale_status_json(raw: &str) -> Result<TailscaleStatusInfo, String> {
    let parsed = JsonValue::parse(raw)
        .map_err(|e| format!("failed to parse `tailscale status --json`: {e}"))?;
    let backend_state = parsed
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    if backend_state != "Running" {
        return Err(format!(
            "Tailscale is not running (BackendState: {backend_state}). Run `tailscale up` first, or pass `--tailscale off`."
        ));
    }
    let dns_name = parsed
        .get("Self")
        .and_then(|s| s.get("DNSName"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "Tailscale `Self.DNSName` is missing (enable MagicDNS in Tailscale admin console, or pass `--public-url`)."
                .to_string()
        })?;
    Ok(TailscaleStatusInfo {
        dns_name: dns_name.to_string(),
    })
}

pub(crate) fn format_tailscale_public_url(dns_name: &str, https_port: u16) -> String {
    let host = dns_name.trim_end_matches('.');
    if https_port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{https_port}")
    }
}

pub(crate) fn tailscale_proxy_target(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => format!("http://127.0.0.1:{}", addr.port()),
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => format!("http://127.0.0.1:{}", addr.port()),
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

pub(crate) fn build_tailscale_args(
    mode: TailscaleMode,
    https_port: u16,
    bg: bool,
    target: &str,
) -> Result<Vec<String>, String> {
    let sub = mode
        .subcommand()
        .ok_or_else(|| "Tailscale mode is off".to_string())?;
    let mut args = vec![sub.to_string()];
    if bg {
        args.push("--bg".to_string());
    }
    args.push("--yes".to_string());
    if https_port != 443 {
        args.push(format!("--https={https_port}"));
    }
    args.push(target.to_string());
    Ok(args)
}

pub(crate) fn inspect_tailscale_status(tailscale_bin: &str) -> Result<TailscaleStatusInfo, String> {
    let output = Command::new(tailscale_bin)
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            format!(
                "failed to run `{tailscale_bin} status --json`: {e} (is Tailscale installed? Pass `--tailscale off` to disable)"
            )
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`{tailscale_bin} status --json` failed (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_tailscale_status_json(&stdout)
}

pub(crate) struct TailscaleGuard {
    pub(crate) child: Option<Child>,
}

impl TailscaleGuard {
    pub(crate) fn start(config: &Config, local_addr: SocketAddr) -> Result<Option<Self>, String> {
        if config.tailscale_mode == TailscaleMode::Off {
            return Ok(None);
        }

        let target = tailscale_proxy_target(local_addr);
        let args = build_tailscale_args(
            config.tailscale_mode,
            config.tailscale_https_port,
            config.tailscale_bg,
            &target,
        )?;

        eprintln!(
            "[tailscale] running: {} {}",
            config.tailscale_bin,
            args.join(" ")
        );

        if config.tailscale_bg {
            let output = Command::new(&config.tailscale_bin)
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("failed to run `{}`: {e}", config.tailscale_bin))?;
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                if !line.trim().is_empty() {
                    eprintln!("[tailscale] {line}");
                }
            }
            for line in String::from_utf8_lossy(&output.stderr).lines() {
                if !line.trim().is_empty() {
                    eprintln!("[tailscale] {line}");
                }
            }
            if !output.status.success() {
                return Err(format!(
                    "`{} {}` failed with exit code {:?}",
                    config.tailscale_bin,
                    args.join(" "),
                    output.status.code()
                ));
            }
            return Ok(None);
        }

        let mut child = Command::new(&config.tailscale_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn `{}`: {e}", config.tailscale_bin))?;

        if let Some(stdout) = child.stdout.take() {
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if !line.trim().is_empty() {
                        eprintln!("[tailscale] {line}");
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if !line.trim().is_empty() {
                        eprintln!("[tailscale] {line}");
                    }
                }
            });
        }

        // Brief startup check so immediate CLI/permission errors surface right away
        thread::sleep(Duration::from_millis(250));
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "`{} {}` exited immediately with status {status}",
                config.tailscale_bin,
                args.join(" ")
            ));
        }

        Ok(Some(Self { child: Some(child) }))
    }

    pub(crate) fn check_exited(&mut self) -> Option<String> {
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.child = None;
                Some(format!("tailscale process exited unexpectedly ({status})"))
            }
            Ok(None) => None,
            Err(e) => {
                self.child = None;
                Some(format!("failed to poll tailscale process: {e}"))
            }
        }
    }

    pub(crate) fn shutdown(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        eprintln!("[tailscale] stopping managed tailscale process...");
        terminate_pid(child.id());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for TailscaleGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}
