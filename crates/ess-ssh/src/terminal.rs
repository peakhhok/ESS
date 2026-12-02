//! Interactive shell sessions (PTY) for the built-in terminal. The GUI renders the
//! byte stream (e.g. with xterm.js) and feeds keystrokes back; the private key
//! stays inside this process.

use crate::conn::{connect, remote};
use crate::Timeouts;
use ess_core::model::{KeyEntry, Server};
use ess_core::{Error, Result};
use russh::ChannelMsg;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    /// Output bytes (stdout + stderr merged by the PTY).
    Data(Vec<u8>),
    /// The remote shell exited.
    Exit(Option<u32>),
    /// The session ended (always the last event).
    Closed,
}

enum Cmd {
    Write(Vec<u8>),
    Resize(u16, u16),
    Close,
}

#[derive(Clone)]
pub struct TerminalHandle {
    tx: mpsc::Sender<Cmd>,
}

impl TerminalHandle {
    pub async fn write(&self, bytes: Vec<u8>) -> Result<()> {
        self.tx.send(Cmd::Write(bytes)).await.map_err(|_| Error::Remote("session closed".into()))
    }
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.tx.send(Cmd::Resize(cols, rows)).await.map_err(|_| Error::Remote("session closed".into()))
    }
    pub async fn close(&self) {
        let _ = self.tx.send(Cmd::Close).await;
    }
}

/// Open a login shell with a PTY. Returns a handle for input and a receiver of events.
pub async fn open_terminal(
    server: &Server,
    key: &KeyEntry,
    cols: u16,
    rows: u16,
    timeouts: Timeouts,
) -> Result<(TerminalHandle, mpsc::Receiver<TerminalEvent>)> {
    let session = connect(server, key, timeouts.connect, true).await?;
    let mut ch = session.channel_open_session().await.map_err(remote)?;
    ch.request_pty(false, "xterm-256color", cols as u32, rows as u32, 0, 0, &[]).await.map_err(remote)?;
    ch.request_shell(true).await.map_err(remote)?;

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(256);
    let (ev_tx, ev_rx) = mpsc::channel::<TerminalEvent>(256);

    tokio::spawn(async move {
        let _keep_alive = session; // dropping the handle would tear the connection down
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(Cmd::Write(b)) => { if ch.data(&b[..]).await.is_err() { break; } }
                    Some(Cmd::Resize(c, r)) => { let _ = ch.window_change(c as u32, r as u32, 0, 0).await; }
                    Some(Cmd::Close) | None => break,
                },
                msg = ch.wait() => match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if ev_tx.send(TerminalEvent::Data(data.to_vec())).await.is_err() { break; }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        let _ = ev_tx.send(TerminalEvent::Exit(Some(exit_status))).await;
                    }
                    Some(_) => {}
                    None => break,
                },
            }
        }
        let _ = ch.close().await;
        let _ = _keep_alive.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        let _ = ev_tx.send(TerminalEvent::Closed).await;
    });

    Ok((TerminalHandle { tx: cmd_tx }, ev_rx))
}
