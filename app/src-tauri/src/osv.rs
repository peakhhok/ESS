//! 🛡 취약점: the one place where this app talks to a public web service, api.osv.dev (an open vulnerability
//! database that carries the security notices of Debian, Ubuntu, Rocky Linux, AlmaLinux and Alpine).
//!
//! What leaves this PC: package names, their versions and the distribution (e.g. "Ubuntu:22.04:LTS"), over HTTPS,
//! with a generic User-Agent. Never a server name, address, account, organisation or key. The commands that call
//! this refuse before getting here when closed-network mode is on or the check was not turned on (`lib.rs`).

use ess_core::vuln::{self, Finding, Pkg, Target};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

pub const BASE: &str = "https://api.osv.dev";
/// The sentence shown when the database cannot be reached.
pub const NET_MSG: &str = "취약점 DB에 연결하지 못했습니다. 이 PC 의 인터넷 연결(또는 회사 프록시)을 확인한 뒤 다시 시도하세요. 서버에서 읽은 패키지 목록은 그대로 남아 있습니다.";

const BATCH: usize = 500;
const PARALLEL: usize = 6;
const PAGES_MAX: usize = 8;
const CVE_LOOKUPS_MAX: usize = 150;

fn client(base: &str) -> Result<reqwest::Client, String> {
    // the HTTPS stack needs one crypto provider; this app's updater installs the same one, and an already-installed one is fine
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .user_agent("EasySecureSSH")
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(10))
        .https_only(base.starts_with("https://"))
        .build()
        .map_err(|_| NET_MSG.to_string())
}

async fn post(c: &reqwest::Client, url: &str, body: &Value) -> Result<Value, String> {
    for attempt in 0..2 {
        match c.post(url).json(body).send().await {
            Ok(r) if r.status().is_success() => return r.json::<Value>().await.map_err(|_| NET_MSG.to_string()),
            Ok(r) if (r.status().as_u16() == 429 || r.status().is_server_error()) && attempt == 0 => tokio::time::sleep(Duration::from_millis(1200)).await,
            Ok(_) | Err(_) => return Err(NET_MSG.to_string()),
        }
    }
    Err(NET_MSG.to_string())
}

/// What the check reports while it runs (for the progress line).
/// `(stage, done, total)`; `total` 0 = no count to show.
pub type Progress = Arc<dyn Fn(&str, usize, usize) + Send + Sync>;

/// Ask the database about `pkgs` and return what is known, most serious first.
pub async fn scan(base: &str, target: &Target, pkgs: &[Pkg], progress: Progress) -> Result<Vec<Finding>, String> {
    let c = client(base)?;
    // 1. which packages have anything at all (cheap: ids only)
    let mut hits: Vec<Pkg> = Vec::new();
    for (n, chunk) in pkgs.chunks(BATCH).enumerate() {
        progress("패키지 확인", n * BATCH, pkgs.len());
        let resp = post(&c, &format!("{base}/v1/querybatch"), &vuln::batch_body(&target.ecosystem, chunk)).await?;
        for i in vuln::batch_hits(&resp) {
            if let Some(p) = chunk.get(i) {
                hits.push(p.clone());
            }
        }
    }
    // 2. details of those, a few at a time
    let total = hits.len();
    let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut tasks = Vec::new();
    for p in hits {
        let (c, sem, eco, base) = (c.clone(), sem.clone(), target.ecosystem.clone(), base.to_string());
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.map_err(|_| NET_MSG.to_string())?;
            let mut out: Vec<Finding> = Vec::new();
            let mut token: Option<String> = None;
            for _ in 0..PAGES_MAX {
                let resp = post(&c, &format!("{base}/v1/query"), &vuln::query_body(&eco, &p, token.as_deref())).await?;
                out.extend(vuln::findings_from(&resp, &eco, &p));
                token = vuln::next_page(&resp);
                if token.is_none() {
                    break;
                }
            }
            Ok::<Vec<Finding>, String>(out)
        }));
    }
    let mut all: Vec<Finding> = Vec::new();
    for (n, t) in tasks.into_iter().enumerate() {
        progress("취약점 정보 읽기", n, total);
        all.extend(t.await.map_err(|_| NET_MSG.to_string())??);
    }
    // one notice may show up through several packages of the same source: keep each (package, id) once
    all.sort_by(|a, b| (&a.package, &a.id).cmp(&(&b.package, &b.id)));
    all.dedup_by(|a, b| a.package == b.package && a.id == b.id);
    // 3. notices without a score (AlmaLinux…): borrow it from the CVE they cover (best effort, a few lookups)
    let mut wanted: Vec<String> = all.iter().filter(|f| f.score.is_none()).flat_map(|f| f.cves.iter().take(5).cloned()).collect();
    wanted.sort();
    wanted.dedup();
    wanted.truncate(CVE_LOOKUPS_MAX);
    if !wanted.is_empty() {
        progress("심각도 보충", 0, 0);
        let mut tasks = Vec::new();
        for cve in wanted {
            let (c, sem, base) = (c.clone(), sem.clone(), base.to_string());
            tasks.push(tokio::spawn(async move {
                let _p = sem.acquire().await.ok()?;
                let r = c.get(format!("{base}/v1/vulns/{cve}")).send().await.ok()?;
                if !r.status().is_success() {
                    return None;
                }
                let rec: Value = r.json().await.ok()?;
                Some((cve, vuln::severity_from_cve_record(&rec)?))
            }));
        }
        let mut sev: std::collections::HashMap<String, (Option<f32>, String, Option<String>)> = Default::default();
        for t in tasks {
            if let Ok(Some((cve, s))) = t.await {
                sev.insert(cve, s);
            }
        }
        for f in all.iter_mut().filter(|f| f.score.is_none()) {
            let mut best: Option<(Option<f32>, String, Option<String>)> = None;
            for cve in &f.cves {
                if let Some(s) = sev.get(cve) {
                    if best.as_ref().map_or(true, |b| vuln::worse(b, s)) {
                        best = Some(s.clone());
                    }
                }
            }
            // a score always wins (so score and grade agree); a bare word only fills a blank
            if let Some((score, grade, vector)) = best.filter(|b| b.0.is_some() || f.grade == "unknown") {
                f.score = score;
                f.grade = grade;
                f.vector = vector;
            }
        }
    }
    // only vulnerabilities with a patch are kept: nothing else is shown, counted or compared
    all.retain(|f| f.fixed.is_some());
    vuln::sort_findings(&mut all);
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A tiny local stand-in for the database: answers by path, records every request line and body.
    async fn serve(seen: Arc<std::sync::Mutex<Vec<String>>>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let mut n = 0;
                    loop {
                        let k = s.read(&mut buf[n..]).await.unwrap_or(0);
                        if k == 0 {
                            break;
                        }
                        n += k;
                        let text = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                            if body.len() >= len {
                                break;
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&buf[..n]).to_string();
                    let line = text.lines().next().unwrap_or("").to_string();
                    seen.lock().unwrap().push(text.clone());
                    let reply = if line.contains("/v1/querybatch") {
                        json!({"results": [{"vulns": [{"id": "ALSA-2024:0310"}]}, {}]})
                    } else if line.contains("/v1/query") {
                        json!({"vulns": [{"id": "ALSA-2024:0310", "summary": "Moderate: openssl security update", "upstream": ["CVE-2023-5363"],
                            "affected": [{"package": {"name": "openssl", "ecosystem": "AlmaLinux:9"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-25.el9_3"}]}]}]}]})
                    } else if line.contains("/v1/vulns/CVE-2023-5363") {
                        json!({"id": "CVE-2023-5363", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]})
                    } else {
                        json!({})
                    };
                    let body = reply.to_string();
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_scan_asks_only_name_version_and_distribution_and_fills_in_the_severity() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let base = serve(seen.clone()).await;
        let target = vuln::target("almalinux", "9.3").unwrap();
        let pkgs = vec![Pkg { name: "openssl".into(), version: "1:3.0.7-24.el9".into() }, Pkg { name: "bash".into(), version: "0:5.1.8-6.el9".into() }];
        let msgs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let m2 = msgs.clone();
        let f = scan(&base, &target, &pkgs, Arc::new(move |s, _, _| m2.lock().unwrap().push(s.to_string()))).await.unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].package.as_str(), f[0].grade.as_str(), f[0].score), ("openssl", "critical", Some(9.8)), "the notice had no score; the CVE's was borrowed");
        assert_eq!(f[0].fixed.as_deref(), Some("1:3.0.7-25.el9_3"));
        assert!(!msgs.lock().unwrap().is_empty());
        // nothing but the question went out: no host, user or server wording anywhere in what was sent
        let sent = seen.lock().unwrap().join("\n").to_ascii_lowercase();
        assert!(sent.contains("user-agent: easysecuressh"));
        for word in ["hostname", "server", "ssh-", "password", "10.", "192.168"] {
            assert!(!sent.contains(word), "unexpected {word} in {sent}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_database_gives_the_plain_message() {
        let target = vuln::target("debian", "12").unwrap();
        let r = scan("http://127.0.0.1:9", &target, &[Pkg { name: "openssl".into(), version: "1".into() }], Arc::new(|_, _, _| {})).await;
        assert_eq!(r.unwrap_err(), NET_MSG);
    }

    /// Against the real database, with this machine's own packages (`cargo test -- --ignored live`). Not run in CI.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn live_database_smoke() {
        let out = std::process::Command::new("sh").arg("-c").arg(std::env::var("ESS_VULN_SCRIPT").unwrap()).output().unwrap();
        let inv = ess_ssh::parse_vuln_inventory(&String::from_utf8_lossy(&out.stdout));
        let target = inv.target.clone().unwrap().unwrap();
        eprintln!("{} packages on {}", inv.packages.len(), inv.os);
        let t = std::time::Instant::now();
        let f = scan(BASE, &target, &inv.packages, Arc::new(|s, d, t| eprintln!("  {s} {d}/{t}"))).await.unwrap();
        eprintln!("{} findings in {:?}", f.len(), t.elapsed());
        for x in f.iter().take(8) {
            eprintln!("{:?} {} {} {:?} -> {:?} ({})", x.score, x.grade, x.package, x.cves, x.fixed, x.id);
        }
        let mut by: std::collections::BTreeMap<(String, String), Vec<String>> = Default::default();
        for x in &f {
            for c in &x.cves {
                by.entry((x.package.clone(), c.clone())).or_default().push(x.id.clone());
            }
        }
        let dup: Vec<_> = by.iter().filter(|(_, v)| v.len() > 1).take(5).collect();
        eprintln!("same (package, CVE) in several records: {} e.g. {:?}", by.values().filter(|v| v.len() > 1).count(), dup);
        let g = |s: &str| f.iter().filter(|x| x.grade == s).count();
        eprintln!("critical {} high {} medium {} low {} unknown {}", g("critical"), g("high"), g("medium"), g("low"), g("unknown"));
    }
}
