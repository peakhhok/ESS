//! The content check of the folder compare (read-only): SHA-256 of files with the same name and size
//! on this PC and on the server. Nothing is written, moved or deleted on either side.

use crate::{e, AppState, R};
use ess_core::hashcmp::{self, HashPair};
use std::path::Path;
use tauri::State;

/// Hash `names` in the PC folder `local_dir` (which must be the folder the "내 PC" panel lists) and in
/// the server folder `server_dir`, and say for each name whether the content is the same.
#[tauri::command]
pub async fn compare_hashes(state: State<'_, AppState>, id: String, server_dir: String, local_dir: String, names: Vec<String>) -> R<Vec<HashPair>> {
    let local_path = state.svc.panel_target(&local_dir)?;
    if local_path != Path::new(&local_dir) {
        return Err("로컬 디렉토리 패널의 폴더가 바뀌었습니다. 새로고침한 뒤 다시 시도해 주세요".into());
    }
    let browser = state.svc.browser(&id).await.map_err(e)?;
    let local_names = names.clone();
    let local = tauri::async_runtime::spawn_blocking(move || hashcmp::local_hashes(&local_path, &local_names));
    let remote = browser.sha256_files(&server_dir, &names).await.map_err(e)?; // (the PC side runs meanwhile)
    let local = local.await.map_err(|x| x.to_string())?;
    Ok(local.iter().zip(&remote).map(|(l, r)| hashcmp::pair(l, r)).collect())
}
