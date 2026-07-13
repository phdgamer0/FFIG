use std::process::Command;

#[tauri::command]
async fn run_fuzzer(args: Vec<String>) -> Result<String, String> {
    // IMPORTANT: This assumes your compiled C++ binary is named "ffig_core" 
    // and is placed in the root of your project folder (or system PATH).
    // Adjust the path "./ffig_core" if it lives somewhere else!
    let output = Command::new("/home/phd/Desktop/CppStuff/Projects/FFIG/build/ffig_core")
        .args(args)
        .output()
        .map_err(|e| format!("Failed to spawn C++ engine: {}", e))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  tauri::Builder::default()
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
