// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
use tauri::{Manager, RunEvent, State};

/// The running engine process, if any, so a second command can stop it.
#[derive(Default)]
struct Running(Arc<Mutex<Option<Child>>>);

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

impl Running {
    /// Asks the engine to end the scan. It then writes out what it still holds
    /// and exits, and run_fuzzer reaps it. A second request ends it at once.
    fn stop(&self) {
        #[cfg(unix)]
        if let Some(child) = self.0.lock().unwrap().as_ref() {
            const SIGTERM: i32 = 15;
            // SAFETY: the child has not been reaped yet, so the pid is still its own.
            unsafe { kill(child.id() as i32, SIGTERM) };
        }
        #[cfg(not(unix))]
        self.kill();
    }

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

/// Finds `ffig`: an explicit override, then next to this executable,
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
                d.join("ffig")
            } else {
                d.join("build").join("ffig")
            };
            if candidate.is_file() {
                return candidate;
            }
            first = false;
            dir = d.parent().map(|p| p.to_path_buf());
        }
    }
    PathBuf::from("ffig")
}

#[tauri::command]
async fn run_fuzzer(
    running: State<'_, Running>,
    args: Vec<String>,
    password: String,
    output: Channel<String>,
) -> Result<i32, String> {
    let slot = running.0.clone();
    let (stdout, stderr) = {
        let mut current = slot.lock().unwrap();
        if current.is_some() {
            return Err("A scan is already running.".into());
        }
        let path = core_path();
        let mut child = Command::new(&path)
            .args(args)
            .env("FFIG_PASSWORD", password)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Could not start {}: {}", path.display(), e))?;
        let pipes = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        *current = Some(child);
        pipes
    };

    // stderr has to be drained too, or the engine blocks once the pipe fills.
    // Neither stream is sure to be UTF-8: results repeat bytes from wordlists
    // and from the target.
    let err_output = output.clone();
    let err_thread = std::thread::spawn(move || {
        for line in BufReader::new(stderr).split(b'\n').map_while(Result::ok) {
            let _ = err_output.send(String::from_utf8_lossy(&line).into_owned());
        }
    });

    tauri::async_runtime::spawn_blocking(move || {
        let mut reader = BufReader::with_capacity(64 * 1024, stdout);
        let mut pending = Vec::new();
        let flush = |pending: &mut Vec<u8>| {
            let _ = output.send(String::from_utf8_lossy(pending).into_owned());
            pending.clear();
        };
        let mut last_flush = Instant::now();
        loop {
            match reader.read_until(b'\n', &mut pending) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if pending.len() >= FLUSH_BYTES || last_flush.elapsed() >= FLUSH_EVERY {
                flush(&mut pending);
                last_flush = Instant::now();
            }
        }
        if !pending.is_empty() {
            flush(&mut pending);
        }
        let _ = err_thread.join();

        // Taken out of the slot before waiting, so the lock is not held while
        // the process exits. It is gone already if the app is closing.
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
    running.stop();
}

/// Runs an engine command such as --update and returns what it printed.
fn run_engine(arg: &str) -> Result<String, String> {
    let out = Command::new(core_path())
        .arg(arg)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
    if out.status.success() {
        Ok(text(&out.stdout))
    } else {
        Err(text(&out.stderr))
    }
}

/// Installs the latest release, if there is a newer one. This window keeps
/// running the old version until it is started again.
#[tauri::command]
async fn update_app() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| run_engine("--update"))
        .await
        .map_err(|e| e.to_string())?
}

/// Set when the saved settings have to go as well. The webview writes them
/// until the very end, so they are deleted after it has closed.
#[derive(Default)]
struct ForgetSettings(AtomicBool);

#[tauri::command]
async fn uninstall_app(app: tauri::AppHandle, settings_too: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(|| run_engine("--uninstall"))
        .await
        .map_err(|e| e.to_string())??;
    app.state::<ForgetSettings>()
        .0
        .store(settings_too, Ordering::Relaxed);
    app.exit(0);
    Ok(())
}

/// The child processes that have not ended.
#[cfg(unix)]
fn children() -> Vec<i32> {
    let me = std::process::id().to_string();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    procs
        .flatten()
        .filter_map(|p| {
            let pid = p.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(p.path().join("stat")).ok()?;
            // "pid (name) state parent ...", and a name can hold anything.
            let mut rest = stat.rsplit_once(')')?.1.split_whitespace();
            (rest.next()? != "Z" && rest.next()? == me).then_some(pid)
        })
        .collect()
}

fn forget_settings(app: &tauri::AppHandle) {
    // The webview's processes save things once this one is gone, which would
    // bring the directory back.
    #[cfg(unix)]
    for _ in 0..50 {
        let left = children();
        if left.is_empty() {
            break;
        }
        for pid in left {
            const SIGKILL: i32 = 9;
            // SAFETY: a child's pid stays its own until this process reaps it.
            unsafe { kill(pid, SIGKILL) };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let path = app.path();
    for dir in [
        path.app_data_dir(),
        path.app_config_dir(),
        path.app_cache_dir(),
    ]
    .into_iter()
    .flatten()
    {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Test hook: when FFIG_AUTORUN holds a JSON config, the UI starts that scan
/// on launch and calls `autorun_report` once the results are on screen, or
/// uninstalls itself if it holds {"uninstall": true}. Used by
/// benchmarks/app_memory.py and tests/test_install.py; unset in normal use.
#[tauri::command]
fn autorun_config() -> Option<String> {
    std::env::var("FFIG_AUTORUN").ok()
}

#[tauri::command]
fn autorun_report(msg: String) {
    eprintln!("AUTORUN {}", msg);
}

/// Two settings that each save about 45 MB, measured with an empty window.
/// They have to be made before the webview starts its processes, which inherit
/// them.
#[cfg(target_os = "linux")]
fn save_memory() {
    extern "C" {
        fn prctl(option: i32, ...) -> i32;
    }
    const PR_SET_THP_DISABLE: i32 = 41;
    // Transparent huge pages round every small heap up to 2 MB.
    // SAFETY: takes plain integers and only changes this process's paging.
    unsafe { prctl(PR_SET_THP_DISABLE, 1usize, 0usize, 0usize, 0usize) };

    // The window is text and boxes, which do not need GPU buffers.
    const RENDERER: &str = "WEBKIT_DISABLE_DMABUF_RENDERER";
    if std::env::var_os(RENDERER).is_none() {
        std::env::set_var(RENDERER, "1");
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "linux")]
    save_memory();
    tauri::Builder::default()
        .manage(Running::default())
        .manage(ForgetSettings::default())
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
            update_app,
            uninstall_app,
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
                if app.state::<ForgetSettings>().0.load(Ordering::Relaxed) {
                    forget_settings(app);
                }
            }
        });
}
