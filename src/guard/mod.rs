//! Atomically claims each continuation round before resuming it. Running claims are never taken over, even
//! after a crash. Only a completed response for the same answer can be replayed.

mod pg;
pub(crate) use pg::PgGuard;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use rmcp::model::CallToolResponse;
use uuid::Uuid;

use crate::state::{decode_response, encode_response, now_ms};

const CLEANUP_GRACE_MS: u64 = 300_000;
const MAX_MEMORY_ROUNDS: usize = 256;

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoundKey {
    pub audience: String,
    pub run_id: String,
    pub round: u32,
}

/// Authority to finish exactly one successful claim (C5).
pub struct Ticket {
    key: RoundKey,
    claim_id: Uuid,
    answer_digest: String,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket").finish_non_exhaustive()
    }
}

pub enum Claim {
    /// The sole owner may run and finish the round.
    Fresh(Ticket),
    /// The same answer already produced a cacheable response.
    Finished(Box<CallToolResponse>),
    /// A live claim has not finished.
    InProgress,
    /// The round can no longer run or return a saved result.
    Unrecoverable,
    /// The round was claimed with a different answer.
    Conflict,
}

/// Names the variant only: a finished response carries the next requestState (S5).
impl std::fmt::Debug for Claim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Fresh(_) => "Fresh",
            Self::Finished(_) => "Finished",
            Self::InProgress => "InProgress",
            Self::Unrecoverable => "Unrecoverable",
            Self::Conflict => "Conflict",
        })
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum GuardError {
    #[error("replay store unavailable")]
    Unavailable,
    #[error("replay store busy")]
    Busy,
    #[error("replay claim no longer matches")]
    StaleTicket,
    #[error("invalid replay response")]
    Response,
}

pub trait ReplayGuard: Send + Sync + std::fmt::Debug {
    fn claim<'a>(
        &'a self,
        key: RoundKey,
        answer_digest: &'a str,
        expires_at_ms: u64,
    ) -> BoxFuture<'a, Result<Claim, GuardError>>;

    fn finish<'a>(&'a self, ticket: Ticket, response: &'a CallToolResponse) -> BoxFuture<'a, Result<(), GuardError>>;
}

struct Entry {
    claim_id: Uuid,
    answer_digest: String,
    expires_at_ms: u64,
    status: Status,
}

enum Status {
    Running,
    Done(Option<Vec<u8>>),
}

#[derive(Default)]
pub struct InMemoryGuard {
    rounds: Mutex<HashMap<RoundKey, Entry>>,
}

impl ReplayGuard for InMemoryGuard {
    fn claim<'a>(
        &'a self,
        key: RoundKey,
        answer_digest: &'a str,
        expires_at_ms: u64,
    ) -> BoxFuture<'a, Result<Claim, GuardError>> {
        Box::pin(async move {
            let mut rounds = crate::lock(&self.rounds);
            let now = now_ms();
            rounds.retain(|_, e| e.expires_at_ms.saturating_add(CLEANUP_GRACE_MS) > now);
            if expires_at_ms <= now {
                return Ok(Claim::Unrecoverable);
            }
            if let Some(entry) = rounds.get(&key) {
                return match &entry.status {
                    _ if entry.expires_at_ms <= now => Ok(Claim::Unrecoverable),
                    _ if entry.answer_digest != answer_digest => Ok(Claim::Conflict),
                    Status::Done(Some(response)) => Ok(Claim::Finished(Box::new(decode_response(response)?))),
                    Status::Done(None) => Ok(Claim::Unrecoverable),
                    Status::Running => Ok(Claim::InProgress),
                };
            }
            if rounds.len() >= MAX_MEMORY_ROUNDS {
                return Err(GuardError::Busy);
            }
            let claim_id = Uuid::new_v4();
            rounds.insert(
                key.clone(),
                Entry {
                    claim_id,
                    answer_digest: answer_digest.to_owned(),
                    expires_at_ms,
                    status: Status::Running,
                },
            );
            Ok(Claim::Fresh(Ticket {
                key,
                claim_id,
                answer_digest: answer_digest.to_owned(),
            }))
        })
    }

    fn finish<'a>(&'a self, ticket: Ticket, response: &'a CallToolResponse) -> BoxFuture<'a, Result<(), GuardError>> {
        Box::pin(async move {
            let response = encode_response(response)?;
            let mut rounds = crate::lock(&self.rounds);
            let entry = rounds.get_mut(&ticket.key).ok_or(GuardError::StaleTicket)?;
            if entry.claim_id != ticket.claim_id || !matches!(entry.status, Status::Running) {
                return Err(GuardError::StaleTicket);
            }
            entry.status = Status::Done(response);
            Ok(())
        })
    }
}

/// Entries hold responses that carry requestState (S5).
impl std::fmt::Debug for InMemoryGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No lock here: formatting while claim/finish holds it would deadlock.
        f.debug_struct("InMemoryGuard").finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests;
