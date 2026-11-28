use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use deadpool_postgres::{Manager, Pool, Runtime};
use postgres_native_tls::MakeTlsConnector;
use rmcp::model::CallToolResponse;
use tokio_postgres::config::SslMode;
use tokio_postgres::types::{IsNull, ToSql, Type, to_sql_checked};
use tokio_postgres::{Config, Row};
use uuid::Uuid;

use super::{BoxFuture, CLEANUP_GRACE_MS, Claim, GuardError, ReplayGuard, RoundKey, Ticket};
use crate::state::Codec;

const DB_TIMEOUT: Duration = Duration::from_secs(5);

// The transaction lock serializes startup DDL, including simultaneous first starts on an empty database.
const SCHEMA: &str = "
    SELECT pg_advisory_xact_lock(1279611225, 1);
    CREATE TABLE IF NOT EXISTS leary_replay_guard (
        audience TEXT NOT NULL,
        run_id TEXT NOT NULL,
        round BIGINT NOT NULL,
        answer_digest TEXT NOT NULL,
        claim_id UUID NOT NULL,
        done BOOLEAN NOT NULL DEFAULT FALSE,
        sealed_response BYTEA,
        expires_at BIGINT NOT NULL,
        PRIMARY KEY (audience, run_id, round)
    );
    CREATE INDEX IF NOT EXISTS leary_replay_guard_expiry ON leary_replay_guard (expires_at);
";

// Expiry is Unix milliseconds. Compare with the same authoritative clock before and after acquiring the row.
const INSERT: &str = "
    INSERT INTO leary_replay_guard (audience, run_id, round, answer_digest, claim_id, expires_at)
    SELECT $1, $2, $3, $4, $5, $6
    WHERE $6::bigint > extract(epoch FROM clock_timestamp()) * 1000
    ON CONFLICT (audience, run_id, round) DO NOTHING
    RETURNING claim_id, expires_at > extract(epoch FROM clock_timestamp()) * 1000 AS live
";

const LOOKUP: &str = "
    SELECT answer_digest, done,
           CASE WHEN octet_length(sealed_response) <= $5 THEN sealed_response END AS sealed_response
    FROM leary_replay_guard
    WHERE audience = $1 AND run_id = $2 AND round = $3
      AND LEAST(expires_at, $4::bigint) > extract(epoch FROM clock_timestamp()) * 1000
";

const FINISH: &str = "
    UPDATE leary_replay_guard SET done = TRUE, sealed_response = $5
    WHERE audience = $1 AND run_id = $2 AND round = $3 AND claim_id = $4 AND NOT done
";

const CLEANUP: &str = "
    DELETE FROM leary_replay_guard
    WHERE (audience, run_id, round) IN (
        SELECT audience, run_id, round FROM leary_replay_guard
        WHERE expires_at < floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint - $1
        ORDER BY expires_at LIMIT 128 FOR UPDATE SKIP LOCKED
    )
";

pub(crate) struct PgGuard {
    pool: Pool,
    codec: Arc<Codec>,
}

// Pool configuration holds credentials.
impl fmt::Debug for PgGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgGuard").finish_non_exhaustive()
    }
}

impl PgGuard {
    #[cfg(test)]
    pub(crate) fn close_pool(&self) {
        self.pool.close();
    }

    pub(crate) async fn connect(database_url: &str, codec: Arc<Codec>) -> Result<Self, GuardError> {
        let config = database_url.parse().map_err(|_| GuardError::Unavailable)?;
        Self::from_config(config, codec).await
    }

    pub(super) async fn from_config(mut config: Config, codec: Arc<Codec>) -> Result<Self, GuardError> {
        // Require verified TLS for TCP unless the operator explicitly selects a protected local connection.
        if config.get_ssl_mode() == SslMode::Prefer
            && (!config.get_hostaddrs().is_empty()
                || config
                    .get_hosts()
                    .iter()
                    .any(|host| matches!(host, tokio_postgres::config::Host::Tcp(_))))
        {
            config.ssl_mode(SslMode::Require);
        }
        let options = config.get_options().unwrap_or_default();
        config.options(format!(
            "{options} -c statement_timeout={} -c synchronous_commit=on",
            DB_TIMEOUT.as_millis()
        ));
        let tls = tokio::task::spawn_blocking(native_tls::TlsConnector::new)
            .await
            .map_err(|_| GuardError::Unavailable)?
            .map_err(|_| GuardError::Unavailable)?;
        let pool = Pool::builder(Manager::new(config, MakeTlsConnector::new(tls)))
            .max_size(4)
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|_| GuardError::Unavailable)?;

        tokio::time::timeout(DB_TIMEOUT, async {
            let mut conn = pool.get().await.map_err(|_| GuardError::Unavailable)?;
            let tx = conn.transaction().await.map_err(|_| GuardError::Unavailable)?;
            tx.batch_execute(SCHEMA).await.map_err(|_| GuardError::Unavailable)?;
            tx.commit().await.map_err(|_| GuardError::Unavailable)
        })
        .await
        .map_err(|_| GuardError::Unavailable)??;

        Ok(Self { pool, codec })
    }

    async fn claim_round(&self, key: RoundKey, answer_digest: &str, expires_at_ms: u64) -> Result<Claim, GuardError> {
        let expires_at = i64::try_from(expires_at_ms).map_err(|_| GuardError::Unavailable)?;
        let grace = i64::try_from(CLEANUP_GRACE_MS).map_err(|_| GuardError::Unavailable)?;
        let claim_id = Uuid::new_v4();
        let round = i64::from(key.round);
        let conn = self.pool.get().await.map_err(|_| GuardError::Unavailable)?;
        conn.execute(CLEANUP, &[&grace])
            .await
            .map_err(|_| GuardError::Unavailable)?;
        let inserted = conn
            .query_opt(
                INSERT,
                &[
                    &key.audience,
                    &key.run_id,
                    &round,
                    &Redacted(answer_digest),
                    &claim_id,
                    &expires_at,
                ],
            )
            .await
            .map_err(|_| GuardError::Unavailable)?;
        if let Some(row) = inserted {
            return Ok(
                if read::<bool>(&row, "live")? && read::<Uuid>(&row, "claim_id")? == claim_id {
                    Claim::Fresh(Ticket {
                        key,
                        claim_id,
                        answer_digest: answer_digest.to_owned(),
                    })
                } else {
                    Claim::InProgress
                },
            );
        }

        // At READ COMMITTED, ON CONFLICT can see a conflicting row which its statement snapshot cannot read.
        let max_response = i32::try_from(crate::state::MAX_SEALED_RESPONSE).map_err(|_| GuardError::Unavailable)?;
        let row = conn
            .query_opt(
                LOOKUP,
                &[&key.audience, &key.run_id, &round, &expires_at, &max_response],
            )
            .await
            .map_err(|_| GuardError::Unavailable)?;
        let Some(row) = row else {
            return Ok(Claim::InProgress);
        };
        if read::<&str>(&row, "answer_digest")? != answer_digest {
            return Ok(Claim::Conflict);
        }
        if read::<bool>(&row, "done")?
            && let Some(sealed) = read::<Option<&[u8]>>(&row, "sealed_response")?
        {
            let response = self.codec.open_response(&key, answer_digest, sealed)?;
            return Ok(Claim::Finished(Box::new(response)));
        }
        Ok(Claim::InProgress)
    }

    async fn finish_round(&self, ticket: Ticket, response: &CallToolResponse) -> Result<(), GuardError> {
        let sealed = self.codec.seal_response(&ticket.key, &ticket.answer_digest, response)?;
        let key = ticket.key;
        let conn = self.pool.get().await.map_err(|_| GuardError::Unavailable)?;
        let updated = conn
            .execute(
                FINISH,
                &[
                    &key.audience,
                    &key.run_id,
                    &i64::from(key.round),
                    &ticket.claim_id,
                    &Redacted(sealed),
                ],
            )
            .await
            .map_err(|_| GuardError::Unavailable)?;
        if updated != 1 {
            return Err(GuardError::StaleTicket);
        }
        Ok(())
    }
}

// tokio-postgres formats bound parameters at debug level. Keep replay digests and ciphertext out of logs (S5).
struct Redacted<T>(T);

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T: ToSql> ToSql for Redacted<T> {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        self.0.to_sql(ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        T::accepts(ty)
    }

    to_sql_checked!();
}

fn read<'a, T: tokio_postgres::types::FromSql<'a>>(row: &'a Row, field: &str) -> Result<T, GuardError> {
    row.try_get(field).map_err(|_| GuardError::Unavailable)
}

impl ReplayGuard for PgGuard {
    fn claim<'a>(
        &'a self,
        key: RoundKey,
        answer_digest: &'a str,
        expires_at_ms: u64,
    ) -> BoxFuture<'a, Result<Claim, GuardError>> {
        Box::pin(async move {
            tokio::time::timeout(DB_TIMEOUT, self.claim_round(key, answer_digest, expires_at_ms))
                .await
                .map_err(|_| GuardError::Unavailable)?
        })
    }

    fn finish<'a>(&'a self, ticket: Ticket, response: &'a CallToolResponse) -> BoxFuture<'a, Result<(), GuardError>> {
        Box::pin(async move {
            tokio::time::timeout(DB_TIMEOUT, self.finish_round(ticket, response))
                .await
                .map_err(|_| GuardError::Unavailable)?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_parameter_debug_redacts_answer_and_ciphertext() {
        let digest = "low-entropy-answer-digest";
        let sealed = vec![255, 19, 42];
        let params: &[&(dyn ToSql + Sync)] = &[&Redacted(digest), &Redacted(Some(sealed.clone()))];
        let rendered = format!("{params:?}");
        assert!(!rendered.contains(digest));
        assert!(!rendered.contains(&format!("{sealed:?}")));
    }
}
