//! 🔀 스위치 → 리눅스 랩: runs the docker commands of a lab (`ess_core::lab`) on a sandbox server, as root over SSH.
//!
//! Everything a lab creates is named `ess-lab-…` and labelled `ess.lab`; "지우기" removes exactly those and
//! nothing else. Docker itself (the program) is only installed when asked for.

use crate::conn::connect;
use crate::sshd::{admin_text, after, has, run_root, Admin, RootRun};
use crate::Timeouts;
use ess_core::lab::{LabCheck, LabSolve, LabTemplate, PREFIX};
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::time::Duration;

/// Single-quote a word for `sh`.
pub(crate) fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The common start of every payload.
const HEAD: &str = r#"export LC_ALL=C LANGUAGE=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
echo ESS_BEGIN
"#;

/// Make the docker daemon answer: ask the init system, and when there is none (WSL without systemd, Alpine
/// without openrc services) start `dockerd` itself.
const START_DOCKER: &str = r#"start_docker() {
  docker info >/dev/null 2>&1 && return 0
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then systemctl start docker >/dev/null 2>&1
  elif command -v rc-service >/dev/null 2>&1; then rc-service docker start >/dev/null 2>&1
  elif [ -x /etc/init.d/docker ]; then /etc/init.d/docker start >/dev/null 2>&1; fi
  i=0; while [ $i -lt 12 ]; do docker info >/dev/null 2>&1 && return 0; i=$((i+1)); sleep 1; done
  command -v dockerd >/dev/null 2>&1 || return 1
  (nohup dockerd >/var/log/ess-dockerd.log 2>&1 &)
  i=0; while [ $i -lt 40 ]; do docker info >/dev/null 2>&1 && return 0; i=$((i+1)); sleep 1; done
  return 1
}
"#;

/// Remove every container, network and config directory a lab made.
const DESTROY: &str = r#"destroy_lab() {
  c=$(docker ps -aq --filter label=ess.lab 2>/dev/null)
  [ -n "$c" ] && docker rm -f $c >/dev/null 2>&1
  n=$(docker network ls -q --filter label=ess.lab 2>/dev/null)
  [ -n "$n" ] && docker network rm $n >/dev/null 2>&1
  rm -rf /var/lib/ess-lab
  return 0
}
"#;

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct LabNodeState {
    pub name: String,
    pub image: String,
    /// `running`, `exited`…
    pub state: String,
    /// (network short name, ip)
    pub nets: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabStatus {
    pub admin: Admin,
    /// Why nothing was read (no admin rights…).
    pub detail: String,
    pub docker: bool,
    pub daemon: bool,
    pub version: String,
    /// `apt`, `dnf`, `zypper`, `apk`, `pacman` or empty.
    pub pm: String,
    /// The template that is up now.
    pub lab: Option<String>,
    pub nodes: Vec<LabNodeState>,
}

impl LabStatus {
    fn none(admin: Admin) -> LabStatus {
        LabStatus { detail: admin_text(&admin), admin, docker: false, daemon: false, version: String::new(), pm: String::new(), lab: None, nodes: vec![] }
    }
}

pub(crate) fn status_payload() -> String {
    format!(
        r##"{HEAD}{START_DOCKER}
for p in apt-get dnf zypper apk pacman; do command -v $p >/dev/null 2>&1 && {{ echo "ESS_LAB_PM=$p"; break; }}; done
if command -v docker >/dev/null 2>&1; then
  echo ESS_LAB_DOCKER=1
  if docker info >/dev/null 2>&1; then echo ESS_LAB_DAEMON=1; fi
  docker --version 2>/dev/null | sed 's/^/ESS_LAB_VERSION=/'
fi
if docker info >/dev/null 2>&1; then
  ids=$(docker ps -aq --filter label=ess.lab 2>/dev/null)
  [ -n "$ids" ] && docker inspect -f 'ESS_LAB_C={{{{index .Config.Labels "ess.lab"}}}}|{{{{index .Config.Labels "ess.lab.node"}}}}|{{{{.Config.Image}}}}|{{{{.State.Status}}}}|{{{{range $k,$v := .NetworkSettings.Networks}}}}{{{{$k}}}}={{{{$v.IPAddress}}}},{{{{end}}}}' $ids 2>/dev/null
fi
echo ESS_LAB_END=1
"##
    )
}

pub(crate) fn parse_status(out: &str) -> LabStatus {
    let mut s = LabStatus { admin: Admin::Sudo, detail: String::new(), docker: false, daemon: false, version: String::new(), pm: String::new(), lab: None, nodes: vec![] };
    for l in out.lines() {
        let l = l.trim();
        if l == "ESS_LAB_DOCKER=1" {
            s.docker = true;
        } else if l == "ESS_LAB_DAEMON=1" {
            s.daemon = true;
        } else if let Some(v) = l.strip_prefix("ESS_LAB_VERSION=") {
            s.version = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("ESS_LAB_PM=") {
            s.pm = match v.trim() {
                "apt-get" => "apt",
                o => o,
            }
            .to_string();
        } else if let Some(v) = l.strip_prefix("ESS_LAB_C=") {
            let p: Vec<&str> = v.splitn(5, '|').collect();
            if p.len() == 5 {
                s.lab = Some(p[0].to_string());
                let nets = p[4]
                    .split(',')
                    .filter_map(|x| x.split_once('='))
                    .map(|(n, ip)| (n.strip_prefix(PREFIX).unwrap_or(n).to_string(), ip.to_string()))
                    .collect();
                s.nodes.push(LabNodeState { name: p[1].to_string(), image: p[2].to_string(), state: p[3].to_string(), nets });
            }
        }
    }
    s
}

async fn as_root(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, payload: &str, timeouts: Timeouts, limit: Duration) -> Result<RootRun> {
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let run = run_root(&h, payload, sudo_password, limit).await;
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    run
}

/// What the server has: docker, its daemon, and the lab that is up.
pub async fn lab_status(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<LabStatus> {
    Ok(match as_root(server, key, via, sudo_password, &status_payload(), timeouts, Duration::from_secs(90)).await? {
        RootRun::NoAdmin(a) => LabStatus::none(a),
        RootRun::Output(out) => {
            let mut s = parse_status(&out);
            if !out.lines().any(|l| l.trim() == "ESS_LAB_END=1") {
                s.detail = "서버의 응답을 끝까지 읽지 못했습니다. 다시 시도해 보세요.".into();
            }
            s
        }
    })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabChange {
    pub ok: bool,
    pub admin: Admin,
    pub detail: String,
}

fn no_admin(a: Admin) -> LabChange {
    LabChange { ok: false, detail: admin_text(&a), admin: a }
}

/// The shell that installs docker with the server's own package manager (and makes it start).
pub(crate) fn install_payload() -> String {
    format!(
        r##"{HEAD}{START_DOCKER}
if command -v docker >/dev/null 2>&1 && start_docker; then echo ESS_LAB_INSTALLED=already; exit 0; fi
LOG=/tmp/ess-lab-install.log
: > $LOG
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  {{ apt-get update -qq || true; apt-get install -y docker.io iptables; }} >>$LOG 2>&1 || {{ echo ESS_LAB_FAIL=install; }}
elif command -v dnf >/dev/null 2>&1; then
  {{ dnf install -y moby-engine || dnf install -y docker || dnf install -y podman-docker; }} >>$LOG 2>&1 || {{ echo ESS_LAB_FAIL=install; }}
elif command -v zypper >/dev/null 2>&1; then
  zypper -n install docker >>$LOG 2>&1 || {{ echo ESS_LAB_FAIL=install; }}
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache docker iptables >>$LOG 2>&1 || {{ echo ESS_LAB_FAIL=install; }}
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm docker iptables >>$LOG 2>&1 || {{ echo ESS_LAB_FAIL=install; }}
else
  echo ESS_LAB_FAIL=nopm
  exit 0
fi
command -v docker >/dev/null 2>&1 || {{ echo ESS_LAB_FAIL=install; echo "ESS_LAB_DETAIL=$(tail -n 1 $LOG)"; exit 0; }}
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then systemctl enable docker >/dev/null 2>&1; fi
start_docker || {{ echo ESS_LAB_FAIL=nodaemon; echo "ESS_LAB_DETAIL=$(tail -n 3 /var/log/ess-dockerd.log 2>/dev/null | tr '\n' ' ')"; exit 0; }}
echo ESS_LAB_INSTALLED=1
"##
    )
}

fn fail_text(code: &str, detail: &str) -> String {
    let base = match code {
        "nodocker" => "이 서버에는 도커가 없습니다. 먼저 '도커 설치'를 눌러 주세요.".to_string(),
        "nodaemon" => "도커를 설치했지만 도커 서비스가 켜지지 않습니다. 샌드박스를 다시 시작한 뒤(systemd 설정은 재시작해야 적용됩니다) 다시 시도해 보세요.".to_string(),
        "pull" => "이미지를 내려받지 못했습니다. 인터넷이 되는지 확인하고 다시 시도해 보세요. (도커 허브·quay.io 에 접속할 수 있어야 합니다.)".to_string(),
        "net" => "도커 네트워크를 만들지 못했습니다. 다른 도커 네트워크와 주소(10.77.x.x)가 겹치는지 확인해 보세요.".to_string(),
        "run" => "컨테이너를 켜지 못했습니다.".to_string(),
        "nopm" => "이 서버의 패키지 관리자를 알 수 없어 도커를 설치할 수 없습니다. apt·dnf·zypper·apk·pacman 만 지원합니다.".to_string(),
        "install" => "도커를 설치하지 못했습니다.".to_string(),
        _ => "작업을 마치지 못했습니다.".to_string(),
    };
    if detail.is_empty() {
        base
    } else {
        format!("{base} ({detail})")
    }
}

fn result(out: &str, ok_marker: &str, ok_text: &str) -> LabChange {
    if let Some(code) = out.lines().find_map(|l| l.trim().strip_prefix("ESS_LAB_FAIL=")) {
        let detail = out.lines().find_map(|l| l.trim().strip_prefix("ESS_LAB_DETAIL=")).unwrap_or("");
        return LabChange { ok: false, admin: Admin::Sudo, detail: fail_text(code.trim(), detail) };
    }
    if out.lines().any(|l| l.trim().starts_with(ok_marker)) {
        return LabChange { ok: true, admin: Admin::Sudo, detail: ok_text.into() };
    }
    LabChange { ok: false, admin: Admin::Sudo, detail: "서버의 응답을 끝까지 읽지 못했습니다. 상태를 다시 확인해 보세요.".into() }
}

/// Install docker (a few minutes).
pub async fn lab_install_docker(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<LabChange> {
    Ok(match as_root(server, key, via, sudo_password, &install_payload(), timeouts, Duration::from_secs(900)).await? {
        RootRun::NoAdmin(a) => no_admin(a),
        RootRun::Output(out) => result(&out, "ESS_LAB_INSTALLED=", "도커를 준비했습니다."),
    })
}

/// The shell that builds a lab: pull images, networks, containers, routes. Whatever a previous lab left is removed first.
pub(crate) fn apply_payload(t: &LabTemplate) -> String {
    let mut s = format!("{HEAD}{START_DOCKER}{DESTROY}");
    s.push_str("command -v docker >/dev/null 2>&1 || { echo ESS_LAB_FAIL=nodocker; exit 0; }\nstart_docker || { echo ESS_LAB_FAIL=nodaemon; exit 0; }\ndestroy_lab\n");
    for img in t.images() {
        s.push_str(&format!(
            "docker image inspect {i} >/dev/null 2>&1 || {{ if [ \"${{ESS_OFFLINE:-}}\" = 1 ]; then echo '폐쇄망 모드라 이미지를 내려받지 않습니다' >/tmp/ess-lab.err; false; else docker pull -q {i} >/dev/null 2>/tmp/ess-lab.err; fi; }} || {{ echo ESS_LAB_FAIL=pull; echo \"ESS_LAB_DETAIL={i}: $(tail -n 1 /tmp/ess-lab.err | cut -c1-160)\"; exit 0; }}\n",
            i = sq(&img)
        ));
    }
    for n in &t.nets {
        // Docker 28+ drops packets to a container address that do not arrive on its own bridge, which would stop traffic going
        // through a router container; `nat-unprotected` switches that off (older Docker does not know the option: plain create)
        s.push_str(&format!(
            "{unprot}docker network create --subnet {sub} --label ess.lab={id} {p}{n} >/dev/null 2>&1 || docker network create --subnet {sub} --label ess.lab={id} {p}{n} >/dev/null 2>/tmp/ess-lab.err || {{ echo ESS_LAB_FAIL=net; echo \"ESS_LAB_DETAIL=$(tail -n 1 /tmp/ess-lab.err | cut -c1-160)\"; destroy_lab; exit 0; }}\n",
            sub = sq(&n.subnet),
            unprot = if t.has_routers() { "docker network create -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected --subnet {sub} --label ess.lab={id} {p}{n} >/dev/null 2>&1 || ".replace("{sub}", &sq(&n.subnet)).replace("{id}", &t.id).replace("{p}", PREFIX).replace("{n}", &n.name) } else { String::new() },
            id = t.id,
            p = PREFIX,
            n = n.name
        ));
    }
    if t.has_routers() {
        s.push_str("mkdir -p /var/lib/ess-lab\n");
    }
    for n in &t.nodes {
        let first = &n.nets[0];
        let mut run = format!(
            "docker run -d --name {p}{name} --hostname {name} --label ess.lab={id} --label ess.lab.node={name} --label ess.lab.kind={kind} --network {p}{net} --network-alias {name} --ip {ip} --cap-add NET_ADMIN --cap-add NET_RAW --sysctl net.ipv4.ip_forward={fwd}",
            p = PREFIX,
            name = n.name,
            id = t.id,
            kind = n.kind,
            net = first.net,
            ip = first.ip,
            fwd = if n.kind == "router" { 1 } else { 0 },
        );
        if n.kind == "router" {
            // FRR reads /etc/frr; it is kept on the server so that "write memory" survives a restart of the container
            s.push_str(&format!(
                "mkdir -p /var/lib/ess-lab/{name}\ndocker run --rm {img} cat /etc/frr/daemons | sed 's/^bgpd=no/bgpd=yes/; s/^ospfd=no/ospfd=yes/' > /var/lib/ess-lab/{name}/daemons\nprintf 'service integrated-vtysh-config\\n' > /var/lib/ess-lab/{name}/vtysh.conf\nprintf 'hostname {name}\\nlog stdout\\n' > /var/lib/ess-lab/{name}/frr.conf\nchown -R 100:101 /var/lib/ess-lab/{name} 2>/dev/null\nchmod 640 /var/lib/ess-lab/{name}/* 2>/dev/null\n",
                name = n.name,
                img = sq(&n.image)
            ));
            run.push_str(&format!(" --cap-add SYS_ADMIN -v /var/lib/ess-lab/{}:/etc/frr {}", n.name, sq(&n.image)));
        } else {
            run.push_str(&format!(" {} sh -c {}", sq(&n.image), sq(&n.run)));
        }
        s.push_str(&format!("{run} >/dev/null 2>/tmp/ess-lab.err || {{ echo ESS_LAB_FAIL=run; echo \"ESS_LAB_DETAIL={name}: $(tail -n 1 /tmp/ess-lab.err | cut -c1-160)\"; destroy_lab; exit 0; }}\n", name = n.name));
        for a in &n.nets[1..] {
            s.push_str(&format!(
                "docker network connect --ip {ip} --alias {name} {p}{net} {p}{name} >/dev/null 2>/tmp/ess-lab.err || {{ echo ESS_LAB_FAIL=run; echo \"ESS_LAB_DETAIL={name}: $(tail -n 1 /tmp/ess-lab.err | cut -c1-160)\"; destroy_lab; exit 0; }}\n",
                ip = a.ip,
                name = n.name,
                p = PREFIX,
                net = a.net
            ));
        }
        if n.kind == "router" {
            // the route docker gives (via the host) would let the host do the routing: a router has to know its own routes
            s.push_str(&format!("while docker exec {p}{name} ip route del default >/dev/null 2>&1; do :; done\n", p = PREFIX, name = n.name));
        }
        if let Some(gw) = &n.gw {
            s.push_str(&format!("docker exec {p}{name} ip route replace default via {gw} >/dev/null 2>&1\n", p = PREFIX, name = n.name));
        }
    }
    // a container that started and stopped again (a program that is missing, a crash) is not "up"
    s.push_str("sleep 1\nd=$(docker ps -a --filter label=ess.lab --filter status=exited --format '{{.Label \"ess.lab.node\"}}' | head -n 1)\n[ -z \"$d\" ] || { echo ESS_LAB_FAIL=run; echo \"ESS_LAB_DETAIL=$d: $(docker logs --tail 1 ess-lab-$d 2>&1 | cut -c1-160)\"; destroy_lab; exit 0; }\n");
    s.push_str("echo ESS_LAB_UP=1\n");
    s
}

/// Build the lab of `t` (first time: pulls the images, which takes a while).
pub async fn lab_apply(server: &Server, key: &KeyEntry, via: &[Hop], t: &LabTemplate, offline: bool, sudo_password: Option<&str>, timeouts: Timeouts) -> Result<LabChange> {
    let payload = format!("{}{}", if offline { "ESS_OFFLINE=1\n" } else { "" }, apply_payload(t));
    Ok(match as_root(server, key, via, sudo_password, &payload, timeouts, Duration::from_secs(900)).await? {
        RootRun::NoAdmin(a) => no_admin(a),
        RootRun::Output(out) => result(&out, "ESS_LAB_UP=", "랩을 켰습니다."),
    })
}

/// Remove the lab (containers, networks, its config); docker and the images stay.
pub async fn lab_destroy(server: &Server, key: &KeyEntry, via: &[Hop], sudo_password: Option<&str>, timeouts: Timeouts) -> Result<LabChange> {
    let payload = format!("{HEAD}{DESTROY}if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then destroy_lab; fi\necho ESS_LAB_GONE=1\n");
    Ok(match as_root(server, key, via, sudo_password, &payload, timeouts, Duration::from_secs(120)).await? {
        RootRun::NoAdmin(a) => no_admin(a),
        RootRun::Output(out) => result(&out, "ESS_LAB_GONE=", "랩을 지웠습니다."),
    })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabExec {
    pub admin: Admin,
    pub ok: bool,
    pub out: String,
    pub detail: String,
}

/// `docker exec` argument list for one console line: a shell line, or (routers) vtysh commands separated by `;`.
pub(crate) fn exec_command(node: &str, line: &str, vtysh: bool) -> String {
    let target = format!("{PREFIX}{node}");
    if vtysh {
        let mut c = format!("docker exec {target} vtysh");
        for part in line.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            c.push_str(&format!(" -c {}", sq(part)));
        }
        c
    } else {
        format!("docker exec {target} sh -c {}", sq(line))
    }
}

pub(crate) fn exec_payload(node: &str, line: &str, vtysh: bool) -> String {
    format!(
        "{HEAD}docker inspect {p}{node} >/dev/null 2>&1 || {{ echo ESS_LAB_FAIL=nonode; exit 0; }}\nif timeout 1 true >/dev/null 2>&1; then T='timeout 25'; elif timeout -t 1 true >/dev/null 2>&1; then T='timeout -t 25'; else T=; fi\no=$($T {cmd} 2>&1 </dev/null); rc=$?\necho ESS_LAB_OUT_BEGIN\nprintf '%s\\n' \"$o\" | head -c 30000\necho ESS_LAB_OUT_END\necho \"ESS_LAB_RC=$rc\"\n",
        p = PREFIX,
        cmd = exec_command(node, line, vtysh)
    )
}

pub(crate) fn parse_exec(out: &str) -> LabExec {
    if has(out, "ESS_LAB_FAIL=nonode") || out.lines().any(|l| l.trim() == "ESS_LAB_FAIL=nonode") {
        return LabExec { admin: Admin::Sudo, ok: false, out: String::new(), detail: "그 컨테이너가 없습니다. 랩이 켜져 있는지 확인하세요.".into() };
    }
    let mut body = Vec::new();
    let mut inside = false;
    for l in out.lines() {
        if l == "ESS_LAB_OUT_BEGIN" {
            inside = true;
        } else if l == "ESS_LAB_OUT_END" {
            inside = false;
        } else if inside {
            body.push(l);
        }
    }
    let rc = out.lines().find_map(|l| l.trim().strip_prefix("ESS_LAB_RC=")).and_then(|v| v.parse::<i32>().ok());
    LabExec { admin: Admin::Sudo, ok: rc == Some(0), out: body.join("\n").trim_end().to_string(), detail: if rc.is_none() { "서버의 응답을 끝까지 읽지 못했습니다.".into() } else { String::new() } }
}

/// Run one console line on a node of the lab.
#[allow(clippy::too_many_arguments)]
pub async fn lab_exec(server: &Server, key: &KeyEntry, via: &[Hop], node: &str, line: &str, vtysh: bool, sudo_password: Option<&str>, timeouts: Timeouts) -> Result<LabExec> {
    if !ess_core::lab::valid_node(node) {
        return Err(ess_core::Error::Invalid("알 수 없는 컨테이너 이름입니다".into()));
    }
    if line.len() > 2000 {
        return Err(ess_core::Error::Invalid("한 줄이 너무 깁니다".into()));
    }
    Ok(match as_root(server, key, via, sudo_password, &exec_payload(node, line, vtysh), timeouts, Duration::from_secs(60)).await? {
        RootRun::NoAdmin(a) => LabExec { ok: false, out: String::new(), detail: admin_text(&a), admin: a },
        RootRun::Output(out) => parse_exec(&out),
    })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LabCheckResult {
    pub label: String,
    pub pass: bool,
    pub hint: String,
    /// The last lines the command printed.
    pub detail: String,
}

pub(crate) fn check_payload(t: &LabTemplate) -> String {
    let mut s = format!("{HEAD}if timeout 1 true >/dev/null 2>&1; then T='timeout 8'; elif timeout -t 1 true >/dev/null 2>&1; then T='timeout -t 8'; else T=; fi\n");
    for (i, c) in t.checks.iter().enumerate() {
        let run = format!("o=$($T docker exec {p}{node} sh -c {cmd} 2>&1 </dev/null); rc=$?", p = PREFIX, node = c.node, cmd = sq(&c.cmd));
        let want = if c.expect_ok { "[ $rc -eq 0 ]" } else { "[ $rc -ne 0 ]" };
        if c.wait > 0 {
            s.push_str(&format!("w=0; while :; do {run}; {want} && break; w=$((w+2)); [ $w -ge {} ] && break; sleep 2; done\n", c.wait));
        } else {
            s.push_str(&format!("{run}\n"));
        }
        s.push_str(&format!("if {want}; then echo ESS_LAB_CHECK={i}:1; else echo ESS_LAB_CHECK={i}:0; fi\nprintf '%s\\n' \"$o\" | tail -n 3 | cut -c1-200 | sed 's/^/ESS_LAB_CO{i}=/'\n"));
    }
    s
}

pub(crate) fn parse_checks(t: &LabTemplate, out: &str) -> Vec<LabCheckResult> {
    t.checks
        .iter()
        .enumerate()
        .map(|(i, c): (usize, &LabCheck)| {
            let pass = out.lines().any(|l| l.trim() == format!("ESS_LAB_CHECK={i}:1"));
            let seen = out.lines().any(|l| l.trim() == format!("ESS_LAB_CHECK={i}:0"));
            let pre = format!("ESS_LAB_CO{i}=");
            let detail = out.lines().filter_map(|l| l.strip_prefix(&pre)).collect::<Vec<_>>().join("\n");
            LabCheckResult {
                label: c.label.clone(),
                pass,
                hint: if pass {
                    String::new()
                } else if seen {
                    c.hint.clone()
                } else {
                    "점검 결과를 읽지 못했습니다. 랩이 켜져 있는지 확인하세요.".into()
                },
                detail,
            }
        })
        .collect()
}

/// Run the template's checks (the ones with `wait` keep trying for that many seconds).
pub async fn lab_check(server: &Server, key: &KeyEntry, via: &[Hop], t: &LabTemplate, sudo_password: Option<&str>, timeouts: Timeouts) -> Result<(Admin, Vec<LabCheckResult>)> {
    let longest: u64 = t.checks.iter().map(|c| 8 + c.wait as u64).sum::<u64>() + 30;
    Ok(match as_root(server, key, via, sudo_password, &check_payload(t), timeouts, Duration::from_secs(longest.max(60))).await? {
        RootRun::NoAdmin(a) => (a, vec![]),
        RootRun::Output(out) => (Admin::Sudo, parse_checks(t, &out)),
    })
}

pub(crate) fn solve_payload(sol: &[LabSolve]) -> String {
    let mut s = HEAD.to_string();
    for x in sol {
        s.push_str(&format!("{}\n", exec_command(&x.node, &x.lines.join(" ; "), true)));
    }
    s.push_str("echo ESS_LAB_SOLVED=1\n");
    s
}

/// Put the template's answer into the routers (for "정답 적용").
pub async fn lab_solve(server: &Server, key: &KeyEntry, via: &[Hop], t: &LabTemplate, sudo_password: Option<&str>, timeouts: Timeouts) -> Result<LabChange> {
    if t.solution.is_empty() {
        return Ok(LabChange { ok: false, admin: Admin::Sudo, detail: "이 실습에는 라우터 설정이 필요 없습니다.".into() });
    }
    Ok(match as_root(server, key, via, sudo_password, &solve_payload(&t.solution), timeouts, Duration::from_secs(60)).await? {
        RootRun::NoAdmin(a) => no_admin(a),
        RootRun::Output(out) => result(&out, "ESS_LAB_SOLVED=", "정답 설정을 넣었습니다."),
    })
}

#[allow(dead_code)]
fn _keep(out: &str) -> String {
    after(out, "ESS_BEGIN")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ess_core::lab::{template, templates};

    fn sh_ok(script: &str) {
        let d = std::env::temp_dir().join(format!("ess-lab-sh-{}-{}", std::process::id(), script.len()));
        std::fs::write(&d, script).unwrap();
        let o = std::process::Command::new("sh").arg("-n").arg(&d).output().unwrap();
        let _ = std::fs::remove_file(&d);
        assert!(o.status.success(), "{}\n{script}", String::from_utf8_lossy(&o.stderr));
    }

    #[test]
    fn every_script_is_valid_shell() {
        sh_ok(&status_payload());
        sh_ok(&install_payload());
        for t in templates() {
            sh_ok(&apply_payload(&t));
            sh_ok(&check_payload(&t));
            sh_ok(&solve_payload(&t.solution));
            assert!(!apply_payload(&t).contains("ESS_PAYLOAD\n"));
        }
        sh_ok(&exec_payload("r1", "show ip route ; show version", true));
        sh_ok(&exec_payload("a", "echo 'it''s' \"quoted\" $HOME `id`", false));
    }

    /// `ESS_LAB_DUMP=/dir cargo test -p ess-ssh dump_the_scripts` writes the scripts out so they can be run by hand on a docker host.
    #[test]
    fn dump_the_scripts() {
        let Ok(dir) = std::env::var("ESS_LAB_DUMP") else { return };
        let d = std::path::Path::new(&dir);
        std::fs::create_dir_all(d).unwrap();
        for t in templates() {
            std::fs::write(d.join(format!("apply-{}.sh", t.id)), apply_payload(&t)).unwrap();
            std::fs::write(d.join(format!("check-{}.sh", t.id)), check_payload(&t)).unwrap();
            std::fs::write(d.join(format!("solve-{}.sh", t.id)), solve_payload(&t.solution)).unwrap();
        }
        std::fs::write(d.join("status.sh"), status_payload()).unwrap();
        std::fs::write(d.join("audit-facts.sh"), crate::audit::SCRIPT).unwrap();
        std::fs::write(d.join("destroy.sh"), format!("{HEAD}{DESTROY}destroy_lab\necho ESS_LAB_GONE=1\n")).unwrap();
    }

    #[test]
    fn a_console_line_cannot_leave_its_quotes() {
        let c = exec_command("a", "echo 'x'; rm -rf /", false);
        assert_eq!(c, "docker exec ess-lab-a sh -c 'echo '\\''x'\\''; rm -rf /'");
        let v = exec_command("r1", "conf t ; router ospf ;; network 10.0.0.0/24 area 0", true);
        assert_eq!(v, "docker exec ess-lab-r1 vtysh -c 'conf t' -c 'router ospf' -c 'network 10.0.0.0/24 area 0'");
    }

    #[test]
    fn the_apply_script_builds_what_the_template_says() {
        let t = template("ospf").unwrap();
        let s = apply_payload(&t);
        assert!(s.contains("--subnet '10.77.30.0/24'") && s.contains("ess-lab-m") && s.contains("nat-unprotected") && s.contains("ip route del default"));
        assert!(!apply_payload(&template("webdb").unwrap()).contains("nat-unprotected"), "the web/db practice is about the isolation docker gives");
        assert!(s.contains("--ip 10.77.30.3") && s.contains("docker network connect --ip 10.77.30.3 --alias r2 ess-lab-m ess-lab-r2"));
        assert!(s.contains("ip route replace default via 10.77.10.2"));
        assert!(s.find("destroy_lab\n").unwrap() < s.find("docker network create").unwrap(), "the old lab goes first");
        let pair = apply_payload(&template("pair").unwrap());
        assert!(!pair.contains("/var/lib/ess-lab/") || pair.contains("destroy_lab"), "no router dirs for hosts");
        assert!(!pair.contains("SYS_ADMIN"));
    }

    #[test]
    fn the_status_is_read_back() {
        let s = parse_status("ESS_BEGIN\nESS_LAB_PM=apt-get\nESS_LAB_DOCKER=1\nESS_LAB_DAEMON=1\nESS_LAB_VERSION=Docker version 26.1.5, build x\nESS_LAB_C=ospf|r1|quay.io/frrouting/frr:10.0.1|running|ess-lab-a=10.77.10.2,ess-lab-m=10.77.30.2,\nESS_LAB_C=ospf|pc1|alpine:3.20|exited|ess-lab-a=10.77.10.11,\nESS_LAB_END=1\n");
        assert!(s.docker && s.daemon && s.pm == "apt" && s.lab.as_deref() == Some("ospf"));
        assert_eq!(s.nodes.len(), 2);
        assert_eq!(s.nodes[0].nets, vec![("a".to_string(), "10.77.10.2".to_string()), ("m".to_string(), "10.77.30.2".to_string())]);
        assert_eq!(s.nodes[1].state, "exited");
        let n = parse_status("ESS_BEGIN\nESS_LAB_PM=dnf\nESS_LAB_END=1\n");
        assert!(!n.docker && n.lab.is_none() && n.nodes.is_empty());
    }

    #[test]
    fn results_are_told_in_plain_words() {
        assert!(result("ESS_BEGIN\nESS_LAB_UP=1\n", "ESS_LAB_UP=", "x").ok);
        let f = result("ESS_BEGIN\nESS_LAB_FAIL=pull\nESS_LAB_DETAIL=alpine:3.20: no route\n", "ESS_LAB_UP=", "x");
        assert!(!f.ok && f.detail.contains("인터넷") && f.detail.contains("alpine:3.20"));
        assert!(!result("ESS_BEGIN\n", "ESS_LAB_UP=", "x").ok, "an answer that stops half-way is not a success");
        let e = parse_exec("ESS_BEGIN\nESS_LAB_OUT_BEGIN\nline1\nline2\nESS_LAB_OUT_END\nESS_LAB_RC=0\n");
        assert!(e.ok && e.out == "line1\nline2");
        let e = parse_exec("ESS_BEGIN\nESS_LAB_OUT_BEGIN\nnope\nESS_LAB_OUT_END\nESS_LAB_RC=1\n");
        assert!(!e.ok && e.out == "nope");
        assert!(!parse_exec("ESS_BEGIN\nESS_LAB_FAIL=nonode\n").detail.is_empty());
    }

    #[test]
    fn checks_are_read_back_per_item() {
        let t = template("pair").unwrap();
        let r = parse_checks(&t, "ESS_BEGIN\nESS_LAB_CHECK=0:1\nESS_LAB_CO0=64 bytes\nESS_LAB_CHECK=1:0\nESS_LAB_CO1=bad address 'b'\n");
        assert!(r[0].pass && r[0].hint.is_empty());
        assert!(!r[1].pass && r[1].hint.contains("DNS") && r[1].detail.contains("bad address"));
        let none = parse_checks(&t, "ESS_BEGIN\n");
        assert!(none.iter().all(|x| !x.pass && x.hint.contains("읽지 못했습니다")));
    }

    /// Closed-network mode: an image that is not there is reported, never pulled.
    #[cfg(unix)]
    #[test]
    fn offline_a_lab_never_pulls_an_image() {
        let payload = apply_payload(&template("pair").unwrap());
        let line = payload.lines().find(|l| l.starts_with("docker image inspect")).unwrap();
        let run = |offline: &str| {
            let script = format!("docker() {{ [ \"$1\" = pull ] && echo PULLED; return 1; }}\n{offline}{line}\n");
            String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(script.replace(">/dev/null 2>/tmp/ess-lab.err", "")).output().unwrap().stdout).into_owned()
        };
        assert!(run("").contains("PULLED"), "online it pulls");
        let out = run("ESS_OFFLINE=1\n");
        assert!(!out.contains("PULLED") && out.contains("ESS_LAB_FAIL=pull"), "{out}");
    }
}
