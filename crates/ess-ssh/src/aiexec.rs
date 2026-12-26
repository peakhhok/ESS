//! Run one command line on a server for the AI helper, with limits.
//!
//! The line has already been judged by `ess_ai::exec::classify`; this module only runs it:
//! * as the login user, or as administrator (`root == true`) through the same `sudo -S` handling
//!   as every other admin feature (the password goes through stdin, never onto a command line);
//! * with standard input closed, standard error merged into the output, a time limit on the
//!   server (`timeout`, when it exists) and on our side, and the output cut to a fixed size.

use crate::conn::connect;
use crate::executor::run;
use crate::sshd::{admin_text, run_root, sh_c, RootRun};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::Result;
use serde::Serialize;
use std::time::Duration;

/// What is kept of the output: the first part and the last part.
pub const OUTPUT_HEAD: usize = 10_000;
pub const OUTPUT_TAIL: usize = 6_000;
const CAP_BYTES: usize = 400_000;
const CUT_MARK: &str = "ESS_CUT_HERE";
const RC_MARK: &str = "ESS_CMD_RC=";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExecResult {
    /// The command was started on the server. `false`: could not become administrator, etc.
    pub ran: bool,
    pub code: Option<i32>,
    pub output: String,
    /// The middle of a long output was left out.
    pub truncated: bool,
    /// The time limit ended it.
    pub timed_out: bool,
}

/// The script that runs `command` with all the limits. `secs` is the server-side time limit.
fn payload(command: &str, secs: u64) -> String {
    let inner = sh_c(command);
    format!(
        r#"t=$(mktemp) || exit 1
r=$(mktemp) || exit 1
if timeout 1 true >/dev/null 2>&1; then T="timeout {secs}"; elif timeout -t 1 true >/dev/null 2>&1; then T="timeout -t {secs}"; else T=; fi
t0=$(date +%s)
{{ $T {inner} </dev/null 2>&1; rc=$?; [ "$rc" = 143 ] && [ $(($(date +%s) - t0)) -ge {secs} ] && rc=124; echo "$rc" > "$r"; }} 2>&1 | head -c {CAP_BYTES} > "$t"
s=$(wc -c < "$t")
if [ "$s" -gt {limit} ]; then head -c {OUTPUT_HEAD} "$t"; echo; echo {CUT_MARK}; tail -c {OUTPUT_TAIL} "$t"; else cat "$t"; fi
echo
echo "{RC_MARK}$(cat "$r" 2>/dev/null)"
rm -f "$t" "$r"
"#,
        limit = OUTPUT_HEAD + OUTPUT_TAIL
    )
}

fn parse(out: &str) -> ExecResult {
    let code = out.lines().rev().find_map(|l| l.strip_prefix(RC_MARK)).and_then(|v| v.trim().parse::<i32>().ok());
    let mut text = String::new();
    let mut truncated = false;
    for l in out.lines() {
        if l.starts_with(RC_MARK) || l.starts_with("ESS_RC=") {
            continue;
        }
        if l == CUT_MARK {
            truncated = true;
            text.push_str("[… 가운데 생략 …]\n");
            continue;
        }
        text.push_str(l);
        text.push('\n');
    }
    let timed_out = code == Some(124) || code == Some(137);
    ExecResult { ran: true, code, output: text.trim_start_matches('\n').trim_end().to_string(), truncated, timed_out }
}

/// What to run.
pub struct RunRequest<'a> {
    pub command: &'a str,
    /// Run as administrator (`sudo_password` is used for this call only).
    pub root: bool,
    pub sudo_password: Option<&'a str>,
    /// Bounds the whole run.
    pub limit: Duration,
}

/// Run one command line on `server`.
pub async fn run_command(server: &Server, key: &KeyEntry, via: &[Hop], req: RunRequest<'_>, timeouts: Timeouts) -> Result<ExecResult> {
    let RunRequest { command, root, sudo_password, limit } = req;
    let secs = limit.as_secs().saturating_sub(3).max(3);
    let script = payload(command, secs);
    let h = connect(server, key, via, timeouts.connect, false).await?;
    let result = if root {
        match run_root(&h, &script, sudo_password, limit).await {
            Ok(RootRun::Output(o)) => Ok(parse(&o)),
            Ok(RootRun::NoAdmin(a)) => Ok(ExecResult { ran: false, code: None, output: admin_text(&a), truncated: false, timed_out: false }),
            Err(e) => Err(e),
        }
    } else {
        run(&h, &sh_c(&script), &[], limit).await.map(|o| parse(&o.stdout))
    };
    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    match result {
        Err(ess_core::Error::Remote(m)) if m.contains("timed out") => Ok(ExecResult { ran: true, code: None, output: "시간 제한 안에 끝나지 않아 연결을 끊었습니다.".into(), truncated: false, timed_out: true }),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_payload_limits_input_output_and_time() {
        let p = payload("echo 'a b'", 27);
        assert!(p.contains("timeout 27"));
        assert!(p.contains("</dev/null 2>&1"), "no stdin, errors merged");
        assert!(p.contains(&format!("head -c {CAP_BYTES}")), "a huge output cannot fill memory or disk");
        assert!(p.contains("sh -c 'echo '\\''a b'\\'''"), "the command is quoted whole: {p}");
        assert!(!p.contains("ESS_PAYLOAD"));
    }

    #[test]
    fn output_and_exit_code_are_read_back() {
        let r = parse("hello\nworld\nESS_CMD_RC=3\n");
        assert_eq!((r.code, r.output.as_str(), r.truncated, r.timed_out), (Some(3), "hello\nworld", false, false));
        // sudo-rs prints a blank line after taking the password from stdin: it is not part of the command's output
        assert_eq!(parse("\n0\nESS_RC=0\n").output, "0");
        let r = parse(&format!("first\n{CUT_MARK}\nlast\nESS_CMD_RC=0\n"));
        assert!(r.truncated && r.output == "first\n[… 가운데 생략 …]\nlast" && r.code == Some(0));
        assert!(parse("x\nESS_CMD_RC=124\n").timed_out, "timeout(1) exits with 124");
        let r = parse("no marker at all");
        assert_eq!(r.code, None);
    }
}
