pub mod gitleaks;
pub mod opengrep;
pub mod osv;

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScannerKind {
    Gitleaks,
    Osv,
    Opengrep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScannerStatus {
    Completed,
    Skipped,
    Timeout,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerRunSummary {
    pub scanner: ScannerKind,
    pub status: ScannerStatus,
    pub reason: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub finding_count: usize,
    pub notes: Vec<String>,
}

pub struct CommandExecOutput {
    pub exit_code: Option<i32>,
    pub stderr_truncated: String,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
}

/// Run a scanner binary in an isolated empty cwd with timeout, cancellation, and bounded stderr/stdout.
pub async fn run_command_bounded(
    program: &Path,
    args: &[String],
    cwd: &Path,
    timeout_secs: u64,
    max_stderr_bytes: usize,
    cancel: CancellationToken,
) -> std::io::Result<CommandExecOutput> {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    // Drain stdout/stderr concurrently to avoid pipe deadlocks, capped in memory.
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout {
            let mut limited = out.take(64 * 1024);
            let _ = limited.read_to_end(&mut buf).await;
            let _ = tokio::io::copy(out, &mut tokio::io::sink()).await;
        }
        buf
    });

    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr {
            let mut limited = err.take(max_stderr_bytes as u64);
            let _ = limited.read_to_end(&mut buf).await;
            let _ = tokio::io::copy(err, &mut tokio::io::sink()).await;
        }
        buf
    });

    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let mut cancelled = false;
    let mut exit_code = None;

    tokio::select! {
        res = child.wait() => {
            if let Ok(status) = res {
                exit_code = status.code();
            }
        }
        _ = tokio::time::sleep(timeout) => {
            timed_out = true;
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        _ = cancel.cancelled() => {
            cancelled = true;
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    let _ = stdout_task.await;
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    let stderr_truncated = String::from_utf8_lossy(&stderr_bytes).to_string();

    Ok(CommandExecOutput {
        exit_code,
        stderr_truncated,
        timed_out,
        cancelled,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}
