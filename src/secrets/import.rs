//! Import `.env` files into the encrypted vault, write stubs, update `.gitignore`,
//! manage `.clickguard.json`, and restore plaintext files.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::rules::Severity;
use crate::secrets::discover::{self, find_roots, normalize_canon, read_sensitive_file, validate_scanned_path, STUB_MARKER};
use crate::secrets::dotenv::{DotenvDoc, DotenvEntry};
use crate::secrets::vault::{
    self, cache_unlocked_key, create_vault, decrypt_with_key, encrypt_and_save, get_cached_key,
    load_vault_file, unwrap_data_key, vault_path, VaultMode, VaultPayload,
};
use crate::store::{self, EventMeta};

pub const STUB_CONTENT: &str = "\
# This project's secrets are protected by ClickGuard Vault.
# Start your app with:  clickguard run -- <command>
# Restore the plaintext file: clickguard secrets restore
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConflictPrefer {
    Vault,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub needs_resolution: bool,
    pub conflicts: Vec<String>,
    pub project_id: String,
    pub project_name: String,
    pub project_root: String,
    pub key_count: usize,
    pub merged: bool,
    pub gitignore_added: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMarker {
    pub project_id: String,
}

fn read_project_marker(dir: &Path) -> Option<String> {
    let p = dir.join(".clickguard.json");
    let text = fs::read_to_string(p).ok()?;
    let m: ProjectMarker = serde_json::from_str(&text).ok()?;
    Some(m.project_id)
}

fn write_project_marker(dir: &Path, project_id: &str) -> anyhow::Result<()> {
    let p = dir.join(".clickguard.json");
    let json = serde_json::to_string_pretty(&ProjectMarker {
        project_id: project_id.to_string(),
    })?;
    fs::write(p, format!("{json}\n"))?;
    Ok(())
}

/// Find `.clickguard.json` in `start_dir` or any ancestor.
pub fn find_project_id_from_dir(start_dir: &Path) -> Option<(String, PathBuf)> {
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        if let Some(id) = read_project_marker(dir) {
            return Some((id, dir.to_path_buf()));
        }
        cur = dir.parent();
    }
    None
}

/// Ensure `.env*` (except `!.env.example`) and `.clickguard.json` are in `.gitignore`. Idempotent.
pub fn ensure_gitignore(repo_root: &Path) -> anyhow::Result<Vec<String>> {
    let gi_path = repo_root.join(".gitignore");
    let existing = fs::read_to_string(&gi_path).unwrap_or_default();
    let lines: HashSet<String> = existing.lines().map(|l| l.trim().to_string()).collect();

    let desired = [".env*", "!.env.example", ".clickguard.json"];
    let mut added = Vec::new();
    for entry in desired {
        if !lines.contains(entry) {
            added.push(entry.to_string());
        }
    }
    if added.is_empty() {
        return Ok(added);
    }

    let mut out = existing;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for entry in &added {
        out.push_str(entry);
        out.push('\n');
    }
    fs::write(&gi_path, out)?;
    Ok(added)
}

fn overwrite_with_zeros_then_write_stub(path: &Path) -> anyhow::Result<()> {
    let orig_len = fs::metadata(path).map(|m| m.len() as usize).unwrap_or(0);
    if orig_len > 0 {
        let mut f = OpenOptions::new().write(true).open(path)?;
        let zeros = vec![0u8; orig_len.min(64 * 1024)];
        let mut rem = orig_len;
        while rem > 0 {
            let chunk = rem.min(zeros.len());
            f.write_all(&zeros[..chunk])?;
            rem -= chunk;
        }
        f.sync_all()?;
    }
    let mut f = File::create(path)?;
    f.write_all(STUB_CONTENT.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

fn is_allowed_import_name(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
        return false;
    };
    if name != ".env" && !name.starts_with(".env.") {
        return false;
    }
    !matches!(
        name.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) && !name.ends_with(".example")
        && !name.ends_with(".sample")
        && !name.ends_with(".template")
}

/// Import a `.env` file into a per-project vault, merge if the project already has one,
/// update `.gitignore` (when in a git repo), write `.clickguard.json`, and replace the file with a stub.
#[allow(clippy::too_many_arguments)]
pub fn import_env(
    path: &Path,
    mode: VaultMode,
    passphrase: Option<Zeroizing<String>>,
    default_prefer: Option<ConflictPrefer>,
    resolutions: Option<HashMap<String, ConflictPrefer>>,
    enforce_scan_set: bool,
    cache_unlock: bool,
) -> anyhow::Result<ImportResult> {
    import_env_profile(
        path,
        None,
        mode,
        passphrase,
        default_prefer,
        resolutions,
        enforce_scan_set,
        cache_unlock,
    )
}

/// Infer a profile name from a `.env*` filename (`.env` -> `"default"`, `.env.production` -> `"production"`).
pub fn profile_from_filename(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    if lower == ".env" || lower.is_empty() {
        "default".into()
    } else if let Some(rest) = lower.strip_prefix(".env.") {
        if rest.is_empty() || rest == "default" {
            "default".into()
        } else {
            rest.to_string()
        }
    } else {
        "default".into()
    }
}

/// Import a `.env*` file into a named profile (`profile: None` infers from filename),
/// creating/merging the per-project vault, updating `.gitignore`, writing `.clickguard.json`, and stubbing.
#[allow(clippy::too_many_arguments)]
pub fn import_env_profile(
    path: &Path,
    profile: Option<&str>,
    mode: VaultMode,
    passphrase: Option<Zeroizing<String>>,
    default_prefer: Option<ConflictPrefer>,
    resolutions: Option<HashMap<String, ConflictPrefer>>,
    enforce_scan_set: bool,
    cache_unlock: bool,
) -> anyhow::Result<ImportResult> {
    anyhow::ensure!(path.is_file(), "file not found: {}", path.display());
    anyhow::ensure!(
        is_allowed_import_name(path),
        "only .env and .env.* files (excluding examples/templates) can be imported"
    );

    let canon = if enforce_scan_set {
        validate_scanned_path(path)?.0
    } else {
        let c = normalize_canon(path)?;
        let key = c.to_string_lossy().to_lowercase();
        let win = crate::util::windows_dir();
        anyhow::ensure!(
            !crate::util::under(&key, &win)
                && !crate::util::program_files_dirs().iter().any(|d| crate::util::under(&key, d)),
            "refusing to import files from Windows or Program Files"
        );
        c
    };

    let raw_text = read_sensitive_file(&canon)
        .ok_or_else(|| anyhow::anyhow!("file could not be read as text or exceeds 1 MiB"))?;
    anyhow::ensure!(
        !raw_text.as_str().contains(STUB_MARKER),
        "this file is already a ClickGuard Vault stub"
    );

    let doc = DotenvDoc::parse(raw_text.as_str());
    anyhow::ensure!(
        !doc.entries.is_empty(),
        "no KEY=value entries found in {}",
        canon.display()
    );

    let (found_proj, git_repo) = find_roots(&canon);
    let project_root = found_proj
        .or_else(|| canon.parent().map(Path::to_path_buf))
        .ok_or_else(|| anyhow::anyhow!("could not determine project folder"))?;
    let project_name = project_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "project".into());
    let source_name = canon
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| ".env".into());
    let inferred_prof = profile_from_filename(&source_name);
    let target_profile = VaultPayload::normalize_profile(Some(profile.unwrap_or(&inferred_prof)));

    let existing_id = read_project_marker(&project_root);
    let mut merged = false;
    let project_id: String;
    let final_key_count: usize;
    let key_names: Vec<String>;

    if let Some(eid) = existing_id.filter(|id| vault_path(id).map(|p| p.is_file()).unwrap_or(false)) {
        merged = true;
        let vf = load_vault_file(&eid)?;
        let data_key = match get_cached_key(&eid) {
            Ok(k) => k,
            Err(_) => unwrap_data_key(&vf, passphrase.as_deref().map(|s| s.as_str()))?,
        };
        let mut payload = decrypt_with_key(&vf, &data_key)?;

        let existing_profile_opt = payload.profiles.get(&target_profile).cloned();
        let existing_map: HashMap<String, String> = existing_profile_opt
            .as_ref()
            .map(|p| {
                p.entries
                    .iter()
                    .map(|e| (e.key.clone(), e.value.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut conflicts = Vec::new();
        for entry in &doc.entries {
            if let Some(old_val) = existing_map.get(&entry.key) {
                if old_val != entry.value.as_str() {
                    let has_choice = resolutions
                        .as_ref()
                        .is_some_and(|m| m.contains_key(&entry.key))
                        || default_prefer.is_some();
                    if !has_choice {
                        conflicts.push(entry.key.clone());
                    }
                }
            }
        }
        if !conflicts.is_empty() {
            return Ok(ImportResult {
                needs_resolution: true,
                conflicts,
                project_id: vf.project_id,
                project_name: vf.name,
                project_root: vf.root,
                key_count: vf.key_count,
                merged: true,
                gitignore_added: vec![],
            });
        }

        let prof_ref = payload.profile_mut(Some(&target_profile), &source_name);
        let mut merged_doc = if existing_profile_opt.is_some() {
            DotenvDoc::from_parts(std::mem::take(&mut prof_ref.entries), prof_ref.layout.clone())
        } else {
            prof_ref.source_name = source_name.clone();
            DotenvDoc::from_parts(Vec::new(), doc.layout.clone())
        };
        for entry in &doc.entries {
            let prefer = resolutions
                .as_ref()
                .and_then(|m| m.get(&entry.key).copied())
                .or(default_prefer)
                .unwrap_or(ConflictPrefer::Vault);
            let exists = existing_map.contains_key(&entry.key);
            if !exists || prefer == ConflictPrefer::File {
                merged_doc.set(&entry.key, entry.value.to_string());
            }
        }
        key_names = merged_doc.entries.iter().map(|e| e.key.clone()).collect();
        final_key_count = merged_doc.entries.len();
        prof_ref.entries = merged_doc.entries;
        prof_ref.layout = merged_doc.layout;
        if prof_ref.source_name.is_empty() {
            prof_ref.source_name = source_name.clone();
        }
        encrypt_and_save(vf, &data_key, &payload)?;
        project_id = eid;
        if cache_unlock {
            cache_unlocked_key(&project_id, data_key);
        }
    } else {
        key_names = doc.entries.iter().map(|e| e.key.clone()).collect();
        final_key_count = doc.entries.len();
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(
            target_profile.clone(),
            crate::secrets::vault::VaultProfile {
                entries: doc.entries,
                layout: doc.layout,
                source_name,
            },
        );
        let payload = VaultPayload { v: 2, profiles };
        let (vf, data_key) = create_vault(
            project_name.clone(),
            project_root.display().to_string(),
            mode,
            passphrase,
            &payload,
        )?;
        project_id = vf.project_id;
        if cache_unlock {
            cache_unlocked_key(&project_id, data_key);
        }
    }

    write_project_marker(&project_root, &project_id)?;

    let gitignore_added = if let Some(repo) = git_repo {
        ensure_gitignore(&repo)?
    } else if project_root.join(".git").exists() {
        ensure_gitignore(&project_root)?
    } else {
        vec![]
    };

    overwrite_with_zeros_then_write_stub(&canon)?;
    crate::secrets::watch::ensure_decoys_if_auto();

    // Remove imported path from cached scan results if present.
    let mut cfg = discover::load_config();
    let key_l = canon.to_string_lossy().to_lowercase();
    cfg.last_scan_paths.retain(|p| !p.eq_ignore_ascii_case(&key_l));
    if let Some(last) = &mut cfg.last_scan {
        last.files.retain(|f| !f.path.eq_ignore_ascii_case(&key_l));
    }
    let _ = discover::save_config(&cfg);

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Protected {final_key_count} secret(s) in vault for {project_name}"),
        &canon.display().to_string(),
        EventMeta {
            kind: Some("secret-import".into()),
            path: Some(canon.display().to_string()),
            target: Some(project_name.clone()),
            rules: key_names,
            ..Default::default()
        },
    );

    Ok(ImportResult {
        needs_resolution: false,
        conflicts: vec![],
        project_id,
        project_name,
        project_root: project_root.display().to_string(),
        key_count: final_key_count,
        merged,
        gitignore_added,
    })
}

/// Restore the plaintext `.env` file with its original layout.
pub fn restore_project(
    project_id: Option<&str>,
    passphrase: Option<Zeroizing<String>>,
    delete_vault: bool,
) -> anyhow::Result<PathBuf> {
    restore_project_profile(project_id, None, passphrase, delete_vault)
}

/// Restore the encrypted vault profile's original plaintext `.env*` bytes byte-for-byte.
pub fn restore_project_profile(
    project_id: Option<&str>,
    profile: Option<&str>,
    passphrase: Option<Zeroizing<String>>,
    delete_vault: bool,
) -> anyhow::Result<PathBuf> {
    let pid = match project_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => {
            let cwd = std::env::current_dir()?;
            find_project_id_from_dir(&cwd)
                .map(|(id, _)| id)
                .ok_or_else(|| anyhow::anyhow!("no .clickguard.json found here; pass a project id"))?
        }
    };

    let vf = load_vault_file(&pid)?;
    let data_key = match get_cached_key(&pid) {
        Ok(k) => k,
        Err(_) => {
            if vf.mode == VaultMode::Strict && passphrase.is_none() {
                anyhow::bail!("project '{}' is in strict mode and locked — unlock or supply passphrase", vf.name);
            }
            unwrap_data_key(&vf, passphrase.as_deref().map(|s| s.as_str()))?
        }
    };

    let payload = decrypt_with_key(&vf, &data_key)?;
    let prof = payload.profile(profile)?;
    let key_names: Vec<String> = prof.entries.iter().map(|e| e.key.clone()).collect();
    let source_name = if prof.source_name.is_empty() {
        ".env".to_string()
    } else {
        prof.source_name.clone()
    };
    let dest = Path::new(&vf.root).join(&source_name);
    let doc = DotenvDoc::from_parts(prof.entries.clone(), prof.layout.clone());
    let serialized = doc.serialize();

    vault::atomic_write(&dest, serialized.as_bytes())?;

    if delete_vault {
        let vp = vault_path(&pid)?;
        let _ = fs::remove_file(vp);
        let marker = Path::new(&vf.root).join(".clickguard.json");
        if read_project_marker(Path::new(&vf.root)).as_deref() == Some(pid.as_str()) {
            let _ = fs::remove_file(marker);
        }
    }

    store::log_event_meta(
        "secrets",
        Severity::Medium,
        &format!("Restored plaintext {} for {}", source_name, vf.name),
        &dest.display().to_string(),
        EventMeta {
            kind: Some("secret-restore".into()),
            path: Some(dest.display().to_string()),
            target: Some(vf.name),
            rules: key_names,
            action: Some(if delete_vault { "deleted-vault".into() } else { "kept-vault".into() }),
            ..Default::default()
        },
    );

    Ok(dest)
}

pub fn prompt_passphrase(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let p = rpassword::prompt_password(prompt)?;
    Ok(Zeroizing::new(p))
}

/// Format entries for `DotenvEntry` export when mounting.
pub fn format_entries_as_dotenv(entries: &[DotenvEntry]) -> Zeroizing<String> {
    let mut doc = DotenvDoc::parse("");
    for e in entries {
        doc.set(&e.key, e.value.to_string());
    }
    doc.serialize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("cg-imp-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn import_stub_restore_is_byte_identical_and_gitignore_is_idempotent() {
        let proj = temp_dir("roundtrip");
        fs::create_dir_all(proj.join(".git")).unwrap();
        fs::write(proj.join("package.json"), "{}\n").unwrap();

        let val = format!("{}SecretValueForImportTest", "cg_imp_");
        let original = format!(
            "# Project config\r\nexport DEMO_KEY=\"{val}\"\r\nPLAIN=abc # note\r\n"
        );
        let env_path = proj.join(".env");
        fs::write(&env_path, original.as_bytes()).unwrap();

        let res = import_env(
            &env_path,
            VaultMode::Standard,
            None,
            Some(ConflictPrefer::Vault),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(!res.needs_resolution);
        assert_eq!(res.key_count, 2);
        assert_eq!(res.gitignore_added, vec![".env*", "!.env.example", ".clickguard.json"]);

        // Stub should be in place without secrets.
        let stub = fs::read_to_string(&env_path).unwrap();
        assert!(stub.contains(STUB_MARKER));
        assert!(!stub.contains(&val));

        // Importing a stub must be refused.
        let stub_err = import_env(
            &env_path,
            VaultMode::Standard,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(stub_err.to_string().contains("stub"));

        // .gitignore append is idempotent.
        let second = ensure_gitignore(&proj).unwrap();
        assert!(second.is_empty());

        // Restore must be byte-identical to original.
        let restored_path = restore_project(Some(&res.project_id), None, true).unwrap();
        assert_eq!(restored_path, env_path);
        let restored_bytes = fs::read(&env_path).unwrap();
        assert_eq!(restored_bytes, original.as_bytes());

        let _ = fs::remove_dir_all(&proj);
    }
}
