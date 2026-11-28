//! Single use of each round of a continuation. AEAD stops forgery but not replay: without this, a client could send
//! the same `requestState` twice with different answers and fork the run.
//!
//! Each `(run_id, round)` is claimed with a digest of its answer before the run resumes:
//! - first claim: proceed;
//! - same answer again after it finished: return the stored response (a harmless network retry);
//! - same answer while it is still running, or a crash left it unfinished: refuse (indeterminate, restart the tool);
//! - different answer: refuse.
//!
//! Multi-replica deployments need a shared store with an atomic claim (Redis `SET NX PX`, a SQL unique key); the
//! in-memory one here covers a single process.

use std::collections::HashMap;
use std::sync::Mutex;

use rmcp::model::CallToolResponse;

use crate::state::now_ms;

pub enum Claim {
    Fresh,
    Finished(Box<CallToolResponse>),
    InProgress,
    Conflict,
}

pub trait ReplayGuard: Send + Sync {
    fn claim(&self, run_id: &str, round: u32, answer_digest: &str, expires_at_ms: u64) -> Claim;
    fn finish(&self, run_id: &str, round: u32, response: &CallToolResponse);
}

enum Entry {
    Running {
        answer: String,
        expires_at_ms: u64,
    },
    Done {
        answer: String,
        expires_at_ms: u64,
        response: Box<CallToolResponse>,
    },
}

#[derive(Default)]
pub struct InMemoryGuard {
    rounds: Mutex<HashMap<(String, u32), Entry>>,
}

impl ReplayGuard for InMemoryGuard {
    fn claim(&self, run_id: &str, round: u32, answer_digest: &str, expires_at_ms: u64) -> Claim {
        let mut rounds = self.rounds.lock().unwrap();
        let now = now_ms();
        rounds.retain(|_, e| match e {
            Entry::Running { expires_at_ms, .. } | Entry::Done { expires_at_ms, .. } => *expires_at_ms > now,
        });
        match rounds.get(&(run_id.to_string(), round)) {
            None => {
                rounds.insert(
                    (run_id.to_string(), round),
                    Entry::Running {
                        answer: answer_digest.to_string(),
                        expires_at_ms,
                    },
                );
                Claim::Fresh
            }
            Some(Entry::Running { answer, .. } | Entry::Done { answer, .. }) if answer != answer_digest => {
                Claim::Conflict
            }
            Some(Entry::Running { .. }) => Claim::InProgress,
            Some(Entry::Done { response, .. }) => Claim::Finished(response.clone()),
        }
    }

    fn finish(&self, run_id: &str, round: u32, response: &CallToolResponse) {
        let mut rounds = self.rounds.lock().unwrap();
        if let Some(e) = rounds.get_mut(&(run_id.to_string(), round))
            && let Entry::Running { answer, expires_at_ms } = e
        {
            *e = Entry::Done {
                answer: std::mem::take(answer),
                expires_at_ms: *expires_at_ms,
                response: Box::new(response.clone()),
            };
        }
    }
}
