//! Single use of each round of a continuation. AEAD stops forgery but not replay: without this, a client could send
//! the same `requestState` twice with different answers and fork the run.
//!
//! Each `(run_id, round)` is claimed with a digest of its answer before the run resumes:
//! - first claim: proceed;
//! - same answer again after it finished: return the stored response (a harmless network retry);
//! - same answer while it is still running, or a crash left it unfinished: refuse (indeterminate, restart the tool);
//! - different answer: refuse;
//! - a round already past its expiry: refuse, since its entry would be purged at once and a replay would look fresh.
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
    Expired,
}

/// Names the variant only: a finished response carries the next `requestState` (S5).
impl std::fmt::Debug for Claim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Fresh => "Fresh",
            Self::Finished(_) => "Finished",
            Self::InProgress => "InProgress",
            Self::Conflict => "Conflict",
            Self::Expired => "Expired",
        })
    }
}

pub trait ReplayGuard: Send + Sync + std::fmt::Debug {
    /// Must return `Expired`, without recording anything, when `expires_at_ms` is not after now: an expired entry
    /// may be purged at any moment, after which a replay of the round would look fresh.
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
        let mut rounds = crate::lock(&self.rounds);
        let now = now_ms();
        rounds.retain(|_, e| match e {
            Entry::Running { expires_at_ms, .. } | Entry::Done { expires_at_ms, .. } => *expires_at_ms > now,
        });
        if expires_at_ms <= now {
            return Claim::Expired;
        }
        match rounds.get(&(run_id.to_owned(), round)) {
            None => {
                rounds.insert(
                    (run_id.to_owned(), round),
                    Entry::Running {
                        answer: answer_digest.to_owned(),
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
        let mut rounds = crate::lock(&self.rounds);
        if let Some(e) = rounds.get_mut(&(run_id.to_owned(), round))
            && let Entry::Running { answer, expires_at_ms } = e
        {
            // Built in full before the single assignment, so a panic part-way leaves the entry as it was (A2).
            let done = Entry::Done {
                answer: answer.clone(),
                expires_at_ms: *expires_at_ms,
                response: Box::new(response.clone()),
            };
            *e = done;
        }
    }
}

/// Shows nothing: entries hold responses that carry `requestState` (S5).
impl std::fmt::Debug for InMemoryGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No lock here: formatting while claim/finish holds it would deadlock.
        f.debug_struct("InMemoryGuard").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_an_expired_round() {
        let guard = InMemoryGuard::default();
        assert!(matches!(guard.claim("r", 1, "a", now_ms() - 1), Claim::Expired));
        assert!(matches!(guard.claim("r", 1, "a", now_ms() + 60_000), Claim::Fresh));
    }
}
