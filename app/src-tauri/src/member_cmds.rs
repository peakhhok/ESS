//! Tauri side of the organization member product: the operations of the organization login screen. The member
//! product has no host code at all (no CA, no member list, no listener); this is all `org_call` can do there.

use super::{e, AppState, R};
use crate::member::MemberService;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::State;

fn args<T: DeserializeOwned>(v: &Value) -> R<T> {
    serde_json::from_value(v.clone()).map_err(|x| format!("bad arguments: {x}"))
}

fn ok<T: Serialize>(v: T) -> R<Value> {
    serde_json::to_value(v).map_err(|x| x.to_string())
}

pub async fn call(state: State<'_, AppState>, op: &str, a: Value) -> R<Value> {
    let m: std::sync::Arc<MemberService> = state.org.clone();
    match op {
        // The screens ask whether an organization file lives on this PC: never, here.
        "status" => ok(json!({ "exists": false, "unlocked": false })),
        "m_status" => ok(m.m_status()),
        "m_peek" => {
            #[derive(Deserialize)]
            struct A {
                addr: String,
            }
            let a: A = args(&a)?;
            ok(json!({ "fingerprint": crate::member::peek(&a.addr).await.map_err(e)? }))
        }
        "m_info" => ok(m.m_info().await.map_err(e)?),
        "m_connect" => {
            #[derive(Deserialize)]
            struct A {
                addr: String,
                fingerprint: String,
                #[serde(default)]
                username: String,
            }
            let a: A = args(&a)?;
            m.m_connect(&a.addr, &a.fingerprint, &a.username).map_err(e)?;
            ok(m.m_status())
        }
        "m_login" => {
            #[derive(Deserialize)]
            struct A {
                username: String,
                password: String,
                #[serde(default)]
                code: String,
            }
            let a: A = args(&a)?;
            let st = m.m_login(&a.username, &a.password, &a.code).await.map_err(e)?;
            if st.get("need_code").and_then(Value::as_bool) == Some(true) {
                return ok(st); // not signed in yet: the form asks for the code
            }
            // the organization's idle-lock requirement applies to this PC from now on
            state.svc.set_org_idle_cap(st.get("lock_minutes").and_then(Value::as_u64).map(|x| x * 60));
            ok(st)
        }
        "m_change_password" => {
            #[derive(Deserialize)]
            struct A {
                old: String,
                new: String,
            }
            let a: A = args(&a)?;
            ok(m.m_change_password(&a.old, &a.new).await.map_err(e)?)
        }
        "m_totp_begin" => ok(m.m_totp_begin().await.map_err(e)?),
        "m_totp_confirm" => {
            #[derive(Deserialize)]
            struct A {
                code: String,
            }
            let a: A = args(&a)?;
            ok(m.m_totp_confirm(&a.code).await.map_err(e)?)
        }
        "m_servers" => {
            let list = match m.m_servers().await {
                Ok(l) => l,
                Err(x) => {
                    if !m.m_status()["signed_in"].as_bool().unwrap_or(false) {
                        state.svc.org_conn_clear(); // the host ended this login: nothing it allowed stays listed
                    }
                    return Err(e(x));
                }
            };
            // they also appear in the server list (read-only); connecting there asks the host for a certificate
            let changed = state.svc.org_list_set(m.m_listed(&list)).map_err(e)?;
            ok(json!({ "servers": list, "changed": changed }))
        }
        "m_team" => ok(m.m_team().await.map_err(e)?),
        "m_team_act" => ok(m.m_team_act(a.clone()).await.map_err(e)?),
        "m_connect_server" => {
            #[derive(Deserialize)]
            struct A {
                server_id: String,
            }
            let a: A = args(&a)?;
            let (server, key) = match m.m_issue(&a.server_id).await {
                Ok(x) => x,
                Err(x) => {
                    if !m.m_status()["signed_in"].as_bool().unwrap_or(false) {
                        state.svc.org_conn_clear();
                    }
                    return Err(e(x));
                }
            };
            let id = server.id.clone();
            state.svc.org_conn_put(server, key).map_err(e)?;
            ok(json!({ "id": id }))
        }
        "m_logout" => {
            m.m_logout().await;
            state.svc.org_conn_clear();
            ok(m.m_status())
        }
        "m_forget" => {
            m.m_logout().await;
            m.m_forget().map_err(e)?;
            ok(m.m_status())
        }
        other => Err(format!("unknown organization operation: {other}")),
    }
}
