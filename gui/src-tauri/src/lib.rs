mod commands;
mod error;
mod locations;
mod qr;
mod settings;
mod state;

pub use commands::*;
pub use error::CmdError;
pub use settings::Settings;
pub use state::{
    AppState, SyncEvent, SyncResult, SyncStatus, UnlockedInfo, IDLE_LOCK_SECS, SYNC_INTERVAL_SECS,
};

use proofcore::vault::now;
use std::time::Duration;
use tauri::Manager;

/// Attach every command to a Tauri builder. Shared by the app and the command-layer tests.
pub fn configure<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.invoke_handler(tauri::generate_handler![
        commands::get_status,
        commands::create_vault,
        commands::unlock,
        commands::lock,
        commands::touch_activity,
        commands::restore_backup,
        commands::list_projects,
        commands::register,
        commands::version_detail,
        commands::export_bundle,
        commands::add_timestamp,
        commands::create_witness,
        commands::add_witness,
        commands::renew,
        commands::resubmit,
        commands::verify_bundle,
        commands::sync_now,
        commands::update_settings,
        commands::export_backup,
        commands::check_vault,
        commands::list_devices,
        commands::revoke_device,
        commands::save_revocation_file,
        commands::pick_files,
        commands::pick_folder,
        commands::pick_open_file,
        commands::pick_save,
    ])
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    configure(
        tauri::Builder::default()
            .plugin(tauri_plugin_dialog::init())
            .plugin(tauri_plugin_android_fs::init()),
    )
    .setup(|app| {
        let data_dir = app.path().app_data_dir()?;
        std::fs::create_dir_all(&data_dir)?;
        let state = AppState::new(data_dir);
        state.attach_app(app.handle().clone());
        app.manage(state.clone());
        secure_window(app.handle());
        start_background(state);
        Ok(())
    })
    .run(tauri::generate_context!())
    .expect("error while running ProofCore");
}

/// Idle lock every 10 seconds and the hourly network check.
fn start_background(state: AppState) {
    let _ = std::thread::Builder::new()
        .name("proofcore-background".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(10));
            let at = now();
            if state.lock_if_idle(at) {
                state.emit("vault-locked", ());
            }
            if state.is_unlocked() && state.sync_due(at) {
                state.spawn_sync();
            }
        });
}

/// On Android, set FLAG_SECURE so the 24 words and the vault never appear in
/// screenshots, screen recordings or the recent-apps preview.
#[cfg(target_os = "android")]
fn secure_window(app: &tauri::AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        for _ in 0..50 {
            if let Some(window) = app.get_webview_window("main") {
                let done = window.with_webview(|webview| {
                    webview.jni_handle().exec(|env, activity, _webview| {
                        let result = (|| -> jni::errors::Result<()> {
                            let window = env.call_method(
                                activity,
                                "getWindow",
                                "()Landroid/view/Window;",
                                &[],
                            )?.l()?;
                            env.call_method(
                                &window,
                                "addFlags",
                                "(I)V",
                                &[jni::objects::JValue::Int(0x2000)],
                            )?;
                            Ok(())
                        })();
                        let _ = result;
                    });
                });
                if done.is_ok() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
}

#[cfg(not(target_os = "android"))]
fn secure_window(_app: &tauri::AppHandle) {}
