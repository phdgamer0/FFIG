use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use tauri::{AppHandle, Emitter};

#[tauri::command]
async fn run_fuzzer(app: AppHandle, args: Vec<String>) -> Result<String, String> {
    let mut cmd = Command::new("/home/phd/Desktop/CppStuff/Projects/FFIG/build/ffig_core");
    cmd.args(args);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("Failed to spawn: {}", e))?;

    let stdout = child.stdout.take().unwrap();
    let reader = BufReader::new(stdout);

    // Read stdout line by line
    for line in reader.lines() {
        if let Ok(l) = line {
            // Check if it's a JSON line
            if l.starts_with('{') {
                let _ = app.emit("fuzzer-hit", l.clone());
            } else {
                let _ = app.emit("fuzzer-log", l.clone());
            }
        }
    }

    let status = child.wait().map_err(|e| format!("Failed to wait: {}", e))?;
    
    if status.success() {
        Ok("Fuzzing finished successfully.".to_string())
    } else {
        Err("Fuzzing failed.".to_string())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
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
        .invoke_handler(tauri::generate_handler![run_fuzzer])
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
