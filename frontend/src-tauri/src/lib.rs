use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};

/// The running engine process, if any, so a second command can stop it.
#[derive(Default)]
struct Running(Arc<Mutex<Option<Child>>>);

impl Running {
    fn kill(&self) {
        if let Some(mut child) = self.0.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Engine output is forwarded in chunks. One IPC message per line would mean
/// one webview wake-up per hit, and a scan can produce thousands a second.
const FLUSH_EVERY: Duration = Duration::from_millis(50);
const FLUSH_BYTES: usize = 256 * 1024;

/// Finds `ffig_core`: an explicit override, then next to this executable,
/// then a `build/` directory above it (the layout of a source checkout), and
/// finally whatever is on PATH.
fn core_path() -> PathBuf {
    if let Ok(p) = std::env::var("FFIG_CORE") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(|p| p.to_path_buf());
        let mut first = true;
        while let Some(d) = dir {
            let candidate = if first {
                d.join("ffig_core")
            } else {
                d.join("build").join("ffig_core")
            };
            if candidate.is_file() {
                return candidate;
            }
            first = false;
            dir = d.parent().map(|p| p.to_path_buf());
        }
    }
    PathBuf::from("ffig_core")
}

#[tauri::command]
async fn run_fuzzer(
    app: AppHandle,
    running: State<'_, Running>,
    args: Vec<String>,
) -> Result<i32, String> {
    let slot = running.0.clone();
    if slot.lock().unwrap().is_some() {
        return Err("A scan is already running.".into());
    }

    let path = core_path();
    let mut child = Command::new(&path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start {}: {}", path.display(), e))?;

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    *slot.lock().unwrap() = Some(child);

    // stderr has to be drained too, or the engine blocks once the pipe fills.
    let err_app = app.clone();
    let err_thread = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = err_app.emit("fuzzer-batch", line);
        }
    });

    tauri::async_runtime::spawn_blocking(move || {
        let mut reader = BufReader::with_capacity(64 * 1024, stdout);
        let mut pending = String::new();
        let mut last_flush = Instant::now();
        loop {
            match reader.read_line(&mut pending) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if pending.len() >= FLUSH_BYTES || last_flush.elapsed() >= FLUSH_EVERY {
                let _ = app.emit("fuzzer-batch", std::mem::take(&mut pending));
                last_flush = Instant::now();
            }
        }
        if !pending.is_empty() {
            let _ = app.emit("fuzzer-batch", pending);
        }
        let _ = err_thread.join();

        // Taken out of the slot before waiting, so the lock is not held while
        // the process exits. If stop_fuzzer got there first, it reaped it.
        let child = slot.lock().unwrap().take();
        match child {
            Some(mut c) => c
                .wait()
                .map(|s| s.code().unwrap_or(-1))
                .map_err(|e| e.to_string()),
            None => Ok(-1),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn stop_fuzzer(running: State<'_, Running>) {
    running.kill();
}

/// Test hook: when FFIG_AUTORUN holds a JSON config, the UI starts that scan
/// on launch and calls `autorun_report` once the results are on screen. Used
/// by benchmarks/app_memory.py; unset in normal use.
#[tauri::command]
fn autorun_config() -> Option<String> {
    std::env::var("FFIG_AUTORUN").ok()
}

#[tauri::command]
fn autorun_report(msg: String) {
    eprintln!("AUTORUN {}", msg);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(Running::default())
        .plugin(tauri_plugin_fs::init())
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            run_fuzzer,
            stop_fuzzer,
            autorun_config,
            autorun_report
        ])
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            // Closing the window must not leave a scan running in the background.
            if let RunEvent::Exit = event {
                app.state::<Running>().kill();
            }
        });
}
