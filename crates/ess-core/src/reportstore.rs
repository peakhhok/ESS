//! 저장된 리포트: every security report that was run is kept (date, time and the whole checklist), so an
//! earlier state of a server can be opened again later.
//!
//! One file per report, `<root>/<server id>/<unix time>-<8 hex>.essrpt`: `"ESSRPT1\n"` and then
//! `nonce(24) || AEAD ciphertext` of `{ meta, report }` (JSON). The key comes from the vault's data key
//! ([`derive_key`]), so reports can be read only while the vault is unlocked. The report itself is kept
//! as the JSON the screen got (this module does not know its shape); the small [`Meta`] next to it is
//! what the list shows.

use crate::crypto::{self, SecretKey, KEY_LEN};
use crate::error::{Error, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"ESSRPT1\n";
/// Reports kept per server; the oldest go first.
pub const KEEP_PER_SERVER: usize = 300;
/// A report file is never read when it is larger than this.
const MAX_FILE: u64 = 8 * 1024 * 1024;

pub fn derive_key(dek: &SecretKey) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(Some(b"ESS saved report"), dek.as_slice());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"ESS saved report key v1", &mut *out).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

/// What the list shows about one saved report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub server_id: String,
    /// The server's name when the report was made.
    pub server_name: String,
    /// Unix seconds.
    pub at: u64,
    pub score: u8,
    pub good: u32,
    pub info: u32,
    pub warn: u32,
    pub bad: u32,
    pub unknown: u32,
    /// `linux` on a Linux report that holds the KISA items; scores counted differently are not compared.
    /// (`kisa-unix`: a KISA-only report of a test build.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard: Option<String>,
}

/// A listed report: `id` is what [`read`] and [`delete`] take.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Info {
    pub id: String,
    #[serde(flatten)]
    pub meta: Meta,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    meta: Meta,
    report: Value,
}

fn plain_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn file_for(root: &Path, id: &str) -> Result<PathBuf> {
    let (server, file) = id.split_once('/').ok_or_else(|| Error::Invalid("bad report id".into()))?;
    if !plain_name(server) || !plain_name(file) {
        return Err(Error::Invalid("bad report id".into()));
    }
    Ok(root.join(server).join(format!("{file}.essrpt")))
}

fn open_file(key: &SecretKey, path: &Path) -> Result<Stored> {
    if fs::metadata(path)?.len() > MAX_FILE {
        return Err(Error::Invalid("report file too large".into()));
    }
    let bytes = fs::read(path)?;
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::Invalid("not a saved report".into()));
    }
    let plain = crypto::open_bytes(key, MAGIC, &bytes[MAGIC.len()..])?;
    Ok(serde_json::from_slice(&plain)?)
}

/// Keep one report. Returns its id. Older reports beyond [`KEEP_PER_SERVER`] are removed.
pub fn save(root: &Path, key: &SecretKey, meta: &Meta, report: &Value) -> Result<String> {
    if !plain_name(&meta.server_id) {
        return Err(Error::Invalid("bad server id".into()));
    }
    let dir = root.join(&meta.server_id);
    fs::create_dir_all(&dir)?;
    let tag: [u8; 4] = crypto::random_bytes();
    let name = format!("{}-{}", meta.at, tag.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let json = serde_json::to_vec(&Stored { meta: meta.clone(), report: report.clone() })?;
    let blob = crypto::seal_bytes(key, MAGIC, &json)?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&blob);
    let tmp = dir.join(format!("{name}.tmp"));
    fs::write(&tmp, &out)?;
    fs::rename(&tmp, dir.join(format!("{name}.essrpt")))?;
    prune(&dir);
    Ok(format!("{}/{}", meta.server_id, name))
}

/// File names in a server's folder, oldest first (the unix time is the start of the name).
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<(u64, String)> = fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter_map(|f| {
                    let n = f.file_name().to_string_lossy().to_string();
                    let stem = n.strip_suffix(".essrpt")?;
                    Some((stem.split('-').next()?.parse().ok()?, stem.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.into_iter().map(|(_, n)| n).collect()
}

fn prune(dir: &Path) {
    let all = names(dir);
    for old in all.iter().take(all.len().saturating_sub(KEEP_PER_SERVER)) {
        let _ = fs::remove_file(dir.join(format!("{old}.essrpt")));
    }
}

/// Saved reports, newest first (one server, or all of them). Files that do not open are left out.
pub fn list(root: &Path, key: &SecretKey, server_id: Option<&str>) -> Vec<Info> {
    let servers: Vec<String> = match server_id {
        Some(s) if plain_name(s) => vec![s.to_string()],
        Some(_) => Vec::new(),
        None => fs::read_dir(root).map(|d| d.flatten().filter(|f| f.path().is_dir()).map(|f| f.file_name().to_string_lossy().to_string()).filter(|n| plain_name(n)).collect()).unwrap_or_default(),
    };
    let mut out = Vec::new();
    for s in servers {
        let dir = root.join(&s);
        for n in names(&dir) {
            if let Ok(st) = open_file(key, &dir.join(format!("{n}.essrpt"))) {
                out.push(Info { id: format!("{s}/{n}"), meta: st.meta });
            }
        }
    }
    out.sort_by(|a, b| b.meta.at.cmp(&a.meta.at).then_with(|| b.id.cmp(&a.id)));
    out
}

/// The newest saved report of ESS's own checklist for every server (for the dashboard and the overview).
pub fn latest(root: &Path, key: &SecretKey) -> Vec<Info> {
    let servers: Vec<String> = fs::read_dir(root).map(|d| d.flatten().filter(|f| f.path().is_dir()).map(|f| f.file_name().to_string_lossy().to_string()).filter(|n| plain_name(n)).collect()).unwrap_or_default();
    let mut out = Vec::new();
    for s in servers {
        let dir = root.join(&s);
        // the newest file that opens (a damaged newest one falls back to the one before it); reports of another
        // checklist are passed over, so that a server's score does not jump when one was run
        for n in names(&dir).iter().rev().take(30) {
            if let Ok(st) = open_file(key, &dir.join(format!("{n}.essrpt"))) {
                if st.meta.standard.as_deref() == Some("kisa-unix") {
                    continue;
                }
                out.push(Info { id: format!("{s}/{n}"), meta: st.meta });
                break;
            }
        }
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.meta.at));
    out
}

/// One saved report: its meta and the report JSON.
pub fn read(root: &Path, key: &SecretKey, id: &str) -> Result<(Meta, Value)> {
    let st = open_file(key, &file_for(root, id)?)?;
    Ok((st.meta, st.report))
}

pub fn delete(root: &Path, id: &str) -> Result<()> {
    let p = file_for(root, id)?;
    match fs::remove_file(&p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let _ = fs::remove_dir(p.parent().unwrap_or(root)); // only if empty
    Ok(())
}

/// Remove every saved report of a server.
pub fn delete_server(root: &Path, server_id: &str) -> Result<usize> {
    if !plain_name(server_id) {
        return Err(Error::Invalid("bad server id".into()));
    }
    let dir = root.join(server_id);
    let n = names(&dir).len();
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(b: u8) -> SecretKey {
        Zeroizing::new([b; KEY_LEN])
    }

    fn meta(server: &str, at: u64, score: u8) -> Meta {
        Meta { server_id: server.into(), server_name: format!("srv-{server}"), at, score, good: 5, info: 1, warn: 2, bad: 0, unknown: 0, standard: None }
    }

    #[test]
    fn reports_are_kept_listed_newest_first_and_encrypted() {
        let d = tempfile::tempdir().unwrap();
        let k = key(3);
        let a = save(d.path(), &k, &meta("web", 100, 70), &json!({ "sections": ["첫째"], "score": 70 })).unwrap();
        let b = save(d.path(), &k, &meta("web", 200, 90), &json!({ "sections": [], "score": 90 })).unwrap();
        save(d.path(), &k, &meta("db", 150, 50), &json!({ "score": 50 })).unwrap();
        let web = list(d.path(), &k, Some("web"));
        assert_eq!(web.iter().map(|i| (i.meta.at, i.meta.score)).collect::<Vec<_>>(), [(200, 90), (100, 70)]);
        assert_eq!(list(d.path(), &k, None).len(), 3);
        assert_eq!(list(d.path(), &k, None)[1].meta.server_id, "db", "all servers, newest first");
        let l = latest(d.path(), &k);
        assert_eq!(l.iter().map(|i| (i.meta.server_id.as_str(), i.meta.at)).collect::<Vec<_>>(), [("web", 200), ("db", 150)], "one newest report per server");
        assert!(latest(d.path(), &key(4)).is_empty());
        // a KISA-only report is listed, but it is not the server's "latest score"
        let other = Meta { standard: Some("kisa-unix".into()), ..meta("web", 300, 10) };
        let c = save(d.path(), &k, &other, &json!({})).unwrap();
        assert_eq!(list(d.path(), &k, Some("web")).len(), 3);
        assert_eq!(latest(d.path(), &k)[0].meta.at, 200);
        delete(d.path(), &c).unwrap();
        // today's Linux report carries a mark of its own and is the latest like any other
        let now = Meta { standard: Some("linux".into()), ..meta("web", 400, 60) };
        let n = save(d.path(), &k, &now, &json!({})).unwrap();
        assert_eq!(latest(d.path(), &k)[0].meta.at, 400);
        delete(d.path(), &n).unwrap();
        let (m, r) = read(d.path(), &k, &a).unwrap();
        assert_eq!((m.score, r["sections"][0].as_str()), (70, Some("첫째")));
        let disk = fs::read(d.path().join(format!("{a}.essrpt"))).unwrap();
        assert!(!String::from_utf8_lossy(&disk).contains("첫째") && !String::from_utf8_lossy(&disk).contains("srv-web"), "encrypted on disk");
        assert!(list(d.path(), &key(4), Some("web")).is_empty(), "another key opens nothing");
        assert!(read(d.path(), &key(4), &a).is_err());
        delete(d.path(), &b).unwrap();
        assert_eq!(list(d.path(), &k, Some("web")).len(), 1);
        assert_eq!(delete_server(d.path(), "web").unwrap(), 1);
        assert!(list(d.path(), &k, Some("web")).is_empty());
        assert!(!d.path().join("web").exists());
    }

    #[test]
    fn ids_cannot_leave_the_folder_and_old_reports_are_pruned() {
        let d = tempfile::tempdir().unwrap();
        let k = key(1);
        for bad in ["../x/y", "web/../../etc", "web", "a/b/c", "/etc/passwd", "web/"] {
            assert!(read(d.path(), &k, bad).is_err() && delete(d.path(), bad).is_err(), "{bad}");
        }
        assert!(save(d.path(), &k, &meta("../evil", 1, 1), &json!({})).is_err());
        for i in 0..(KEEP_PER_SERVER as u64 + 5) {
            save(d.path(), &k, &meta("web", 1000 + i, 80), &json!({})).unwrap();
        }
        let all = list(d.path(), &k, Some("web"));
        assert_eq!(all.len(), KEEP_PER_SERVER);
        assert_eq!(all[0].meta.at, 1000 + KEEP_PER_SERVER as u64 + 4, "the newest stay");
    }
}
