//! Enforcement thread. The hub sends the complete block set whenever it
//! changes; this thread coalesces bursts and makes the sink match it. pf
//! ioctls block briefly, so they never run on the async runtime.

use crate::config::{Backend, EnforceConfig};
use netsec_core::verdict::{NoopSink, SinkError, Target, VerdictSink};
use netsec_enforce_pf::PfSink;
use netsec_proto::v1 as p;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Minimum spacing between two pf updates.
const COALESCE: Duration = Duration::from_millis(200);

enum Msg {
    Sync(Vec<Target>),
    Stop,
}

/// Cheap handle the hub uses to push block sets and read the state.
#[derive(Clone)]
pub struct EnforceHandle {
    tx: Sender<Msg>,
    state: Arc<Mutex<p::Enforcement>>,
}

impl EnforceHandle {
    pub fn sync(&self, targets: Vec<Target>) {
        let _ = self.tx.send(Msg::Sync(targets));
    }

    pub fn state(&self) -> p::Enforcement {
        self.state.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// True when block rules take effect (or will, once there is something to block).
    pub fn enforcing(&self) -> bool {
        matches!(
            self.state().state,
            p::EnforcementState::Active | p::EnforcementState::Idle
        )
    }

    /// A handle with a fixed state and no enforcement thread.
    #[cfg(test)]
    pub fn for_test(state: p::EnforcementState) -> Self {
        let (tx, _rx) = mpsc::channel();
        Self {
            tx,
            state: Arc::new(Mutex::new(p::Enforcement {
                backend: "test".into(),
                state,
                message: None,
                blocked: 0,
            })),
        }
    }

    #[cfg(test)]
    pub fn set_state_for_test(&self, state: p::EnforcementState) {
        if let Ok(mut s) = self.state.lock() {
            s.state = state;
        }
    }
}

pub struct Enforcer {
    pub handle: EnforceHandle,
    thread: Option<JoinHandle<()>>,
}

fn set(state: &Mutex<p::Enforcement>, f: impl FnOnce(&mut p::Enforcement)) -> bool {
    let Ok(mut s) = state.lock() else {
        return false;
    };
    let before = s.clone();
    f(&mut s);
    *s != before
}

impl Enforcer {
    /// `why_disabled` forces the no-op backend (replay mode, `--no-enforce`).
    pub fn start(
        cfg: &EnforceConfig,
        why_disabled: Option<&str>,
        changed: tokio::sync::mpsc::Sender<()>,
    ) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let (mut sink, initial): (Box<dyn VerdictSink>, p::Enforcement) =
            match (cfg.backend, why_disabled) {
                (Backend::Pf, None) => {
                    let mut pf = PfSink::new(cfg.token_file.clone());
                    let st = match pf.recover() {
                        Ok(()) => p::Enforcement {
                            backend: "pf".into(),
                            state: p::EnforcementState::Idle,
                            message: None,
                            blocked: 0,
                        },
                        Err(e) => p::Enforcement {
                            backend: "pf".into(),
                            state: p::EnforcementState::Unavailable,
                            message: Some(e.to_string()),
                            blocked: 0,
                        },
                    };
                    (Box::new(pf), st)
                }
                (backend, why) => (
                    Box::new(NoopSink),
                    p::Enforcement {
                        backend: "none".into(),
                        state: p::EnforcementState::Disabled,
                        message: Some(why.map(str::to_owned).unwrap_or_else(|| match backend {
                            Backend::None => "enforce.backend is \"none\"".into(),
                            Backend::Pf => String::new(),
                        })),
                        blocked: 0,
                    },
                ),
            };
        tracing::info!(backend = %initial.backend, state = ?initial.state, message = ?initial.message, "enforcement ready");
        let disabled = initial.state == p::EnforcementState::Disabled;
        let state = Arc::new(Mutex::new(initial));
        let st = state.clone();
        let thread = std::thread::Builder::new()
            .name("enforce".into())
            .spawn(move || run(&mut *sink, disabled, rx, &st, &changed))?;
        Ok(Self {
            handle: EnforceHandle { tx, state },
            thread: Some(thread),
        })
    }

    /// Removes everything installed and waits for the thread.
    pub fn shutdown(mut self) {
        let _ = self.handle.tx.send(Msg::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn run(
    sink: &mut dyn VerdictSink,
    disabled: bool,
    rx: Receiver<Msg>,
    state: &Mutex<p::Enforcement>,
    changed: &tokio::sync::mpsc::Sender<()>,
) {
    let mut pending: Option<Vec<Target>> = None;
    loop {
        let msg = if pending.is_some() {
            match rx.recv_timeout(COALESCE) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => Some(Msg::Stop),
            }
        } else {
            Some(rx.recv().unwrap_or(Msg::Stop))
        };
        match msg {
            Some(Msg::Sync(t)) => {
                pending = Some(t); // keep only the newest set
                continue;
            }
            Some(Msg::Stop) => break,
            None => {}
        }
        let Some(targets) = pending.take() else {
            continue;
        };
        let n = targets.len() as u64;
        let result = if disabled {
            Ok(())
        } else {
            sink.sync(&targets)
        };
        let changed_now = set(state, |s| match &result {
            _ if disabled => s.blocked = 0,
            Ok(()) => {
                s.state = if n == 0 {
                    p::EnforcementState::Idle
                } else {
                    p::EnforcementState::Active
                };
                s.message = None;
                s.blocked = n;
            }
            Err(SinkError::Unavailable(m)) => {
                s.state = p::EnforcementState::Unavailable;
                s.message = Some(m.clone());
                s.blocked = 0;
            }
            Err(SinkError::Backend(m)) => {
                s.state = p::EnforcementState::Error;
                s.message = Some(m.clone());
            }
        });
        match &result {
            Ok(()) if !disabled => tracing::info!(targets = n, "block set applied"),
            Err(e) => tracing::warn!(error = %e, "block set not applied"),
            _ => {}
        }
        if changed_now {
            let _ = changed.try_send(());
        }
    }
    if let Err(e) = sink.clear() {
        tracing::error!(error = %e, "failed to clear enforcement rules");
    } else if !disabled {
        tracing::info!("enforcement rules removed");
    }
}
