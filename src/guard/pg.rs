use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use deadpool_postgres::{Manager, Object, Pool, PoolError, Runtime};
use postgres_native_tls::MakeTlsConnector;
use rmcp::model::CallToolResponse;
use tokio::sync::Semaphore;
use tokio_postgres::config::SslMode;
use tokio_postgres::types::{IsNull, ToSql, Type, to_sql_checked};
use tokio_postgres::{Config, Row};
use uuid::Uuid;

use super::{BoxFuture, CLEANUP_GRACE_MS, Claim, GuardError, ReplayGuard, RoundKey, Ticket};
use crate::state::{Codec, now_ms};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CLOCK_SKEW_MS: i64 = 30_000;
const FINISH_ATTEMPTS: usize = 3;

// Schema version 1. The transaction lock serializes DDL across simultaneous first starts.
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

// A unique-index wait can cross expiry, so check the database clock both before and after an insert.
const INSERT: &str = "
    WITH db_clock AS MATERIALIZED (
        SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
    ), checked_clock AS (
        SELECT now_ms, $7::bigint BETWEEN now_ms - $8::bigint AND now_ms + $8::bigint AS clock_ok
        FROM db_clock
    ), inserted AS (
        INSERT INTO leary_replay_guard (audience, run_id, round, answer_digest, claim_id, expires_at)
        SELECT $1, $2, $3, $4, $5, $6 FROM checked_clock
        WHERE clock_ok AND $6::bigint > now_ms
        ON CONFLICT (audience, run_id, round) DO NOTHING
        RETURNING expires_at > extract(epoch FROM clock_timestamp()) * 1000 AS live
    )
    SELECT clock_ok, (SELECT live FROM inserted) AS live FROM checked_clock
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
    cleanup_pool: Pool,
    cleanup_slot: Arc<Semaphore>,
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
        let config: Config = database_url.parse().map_err(GuardError::from)?;
        Self::from_config(config, codec, "public").await
    }

    // The schema is fixed in production. Tests pass their isolated, generated schema.
    pub(super) async fn from_config(mut config: Config, codec: Arc<Codec>, schema: &str) -> Result<Self, GuardError> {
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
            "{options} -c statement_timeout={} -c synchronous_commit=on -c search_path={schema},pg_temp",
            STATEMENT_TIMEOUT.as_millis()
        ));
        let tls = tokio::task::spawn_blocking(native_tls::TlsConnector::new)
            .await
            .map_err(|_| GuardError::Unavailable)?
            .map_err(|_| GuardError::Unavailable)?;
        let build_pool = |size| {
            Pool::builder(Manager::new(config.clone(), MakeTlsConnector::new(tls.clone())))
                .max_size(size)
                .runtime(Runtime::Tokio1)
                .build()
                .map_err(|_| GuardError::Unavailable)
        };
        let pool = build_pool(4)?;
        // A slow cleanup must never take a connection from a waiting claim.
        let cleanup_pool = build_pool(1)?;

        let conn = connection(&pool).await?;
        with_query_timeout(conn, CLIENT_TIMEOUT, async |conn| {
            let tx = conn.transaction().await?;
            tx.batch_execute(SCHEMA).await?;
            tx.commit().await.map_err(GuardError::from)
        })
        .await?;

        Ok(Self {
            pool,
            cleanup_pool,
            cleanup_slot: Arc::new(Semaphore::new(1)),
            codec,
        })
    }

    async fn claim_round(
        &self,
        conn: &Object,
        key: RoundKey,
        answer_digest: &str,
        expires_at_ms: u64,
        host_now_ms: u64,
    ) -> Result<Claim, GuardError> {
        let expires_at = i64::try_from(expires_at_ms).map_err(|_| GuardError::Unavailable)?;
        let host_now = i64::try_from(host_now_ms).map_err(|_| GuardError::Unavailable)?;
        let claim_id = Uuid::new_v4();
        let round = i64::from(key.round);
        let inserted = conn
            .query_one(
                INSERT,
                &[
                    &key.audience,
                    &key.run_id,
                    &round,
                    &Redacted(answer_digest),
                    &claim_id,
                    &expires_at,
                    &host_now,
                    &MAX_CLOCK_SKEW_MS,
                ],
            )
            .await?;
        if !read::<bool>(&inserted, "clock_ok")? {
            tracing::warn!("replay claim refused because host and database clocks differ");
            return Err(GuardError::Unavailable);
        }
        if let Some(live) = read::<Option<bool>>(&inserted, "live")? {
            return Ok(if live {
                Claim::Fresh(Ticket {
                    key,
                    claim_id,
                    answer_digest: answer_digest.to_owned(),
                })
            } else {
                Claim::Unrecoverable
            });
        }

        // At READ COMMITTED, ON CONFLICT can see a conflicting row which its statement snapshot cannot read.
        let max_response = i32::try_from(crate::state::MAX_SEALED_RESPONSE).map_err(|_| GuardError::Unavailable)?;
        let row = conn
            .query_opt(
                LOOKUP,
                &[&key.audience, &key.run_id, &round, &expires_at, &max_response],
            )
            .await?;
        let Some(row) = row else {
            return Ok(Claim::Unrecoverable);
        };
        if read::<&str>(&row, "answer_digest")? != answer_digest {
            return Ok(Claim::Conflict);
        }
        if !read::<bool>(&row, "done")? {
            return Ok(Claim::InProgress);
        }
        let Some(sealed) = read::<Option<&[u8]>>(&row, "sealed_response")? else {
            return Ok(Claim::Unrecoverable);
        };
        let response = self.codec.open_response(&key, answer_digest, sealed)?;
        Ok(Claim::Finished(Box::new(response)))
    }

    async fn finish_round(&self, ticket: Ticket, response: &CallToolResponse) -> Result<(), GuardError> {
        let sealed = self.codec.seal_response(&ticket.key, &ticket.answer_digest, response)?;
        for _ in 1..FINISH_ATTEMPTS {
            let result = self.finish_attempt(&ticket, sealed.as_deref()).await;
            if result != Err(GuardError::Unavailable) {
                return result;
            }
        }
        self.finish_attempt(&ticket, sealed.as_deref()).await
    }

    async fn finish_attempt(&self, ticket: &Ticket, sealed: Option<&[u8]>) -> Result<(), GuardError> {
        let key = &ticket.key;
        let conn = connection(&self.pool).await?;
        let updated = with_query_timeout(conn, CLIENT_TIMEOUT, async |conn| {
            Ok(conn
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
                .await?)
        })
        .await?;
        if updated != 1 {
            return Err(GuardError::StaleTicket);
        }
        Ok(())
    }

    fn schedule_cleanup(&self) {
        let Ok(slot) = Arc::clone(&self.cleanup_slot).try_acquire_owned() else {
            return;
        };
        let pool = self.cleanup_pool.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let result = async {
                let grace = i64::try_from(CLEANUP_GRACE_MS).map_err(|_| GuardError::Unavailable)?;
                let conn = connection(&pool).await?;
                with_query_timeout(conn, CLIENT_TIMEOUT, async |conn| {
                    Ok(conn.execute(CLEANUP, &[&grace]).await?)
                })
                .await
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(%error, "replay cleanup failed");
            }
        });
    }

    #[cfg(test)]
    pub(super) async fn wait_for_cleanup(&self) {
        drop(self.cleanup_slot.acquire().await.unwrap());
    }
}

// Keep large binary values and noisy digests out of tokio-postgres debug logs.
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
    row.try_get(field).map_err(GuardError::from)
}

impl From<tokio_postgres::Error> for GuardError {
    fn from(error: tokio_postgres::Error) -> Self {
        let sqlstate = error.code().map(tokio_postgres::error::SqlState::code);
        // The driver's Display formats the kind only. Debug and the source can expose database details.
        tracing::warn!(?sqlstate, kind = %error, "replay database error");
        Self::Unavailable
    }
}

async fn connection(pool: &Pool) -> Result<Object, GuardError> {
    tokio::time::timeout(CLIENT_TIMEOUT, pool.get())
        .await
        .map_err(|_| GuardError::Unavailable)?
        .map_err(|error| match error {
            PoolError::Backend(error) => error.into(),
            PoolError::Timeout(_)
            | PoolError::Closed
            | PoolError::NoRuntimeSpecified
            | PoolError::PostCreateHook(_) => GuardError::Unavailable,
        })
}

async fn with_query_timeout<T>(
    mut conn: Object,
    budget: Duration,
    query: impl AsyncFnOnce(&mut Object) -> Result<T, GuardError>,
) -> Result<T, GuardError> {
    if let Ok(result) = tokio::time::timeout(budget, query(&mut conn)).await {
        return result;
    }
    // The driver may still be waiting for the outstanding query. Abort it instead of recycling the socket.
    drop(Object::take(conn));
    tracing::warn!("replay database query timed out");
    Err(GuardError::Unavailable)
}

impl ReplayGuard for PgGuard {
    fn claim<'a>(
        &'a self,
        key: RoundKey,
        answer_digest: &'a str,
        expires_at_ms: u64,
    ) -> BoxFuture<'a, Result<Claim, GuardError>> {
        Box::pin(async move {
            let conn = connection(&self.pool).await?;
            let result = with_query_timeout(conn, CLIENT_TIMEOUT, async |conn| {
                self.claim_round(conn, key, answer_digest, expires_at_ms, now_ms())
                    .await
            })
            .await;
            self.schedule_cleanup();
            result
        })
    }

    fn finish<'a>(&'a self, ticket: Ticket, response: &'a CallToolResponse) -> BoxFuture<'a, Result<(), GuardError>> {
        Box::pin(self.finish_round(ticket, response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::TestDatabase;

    #[tokio::test]
    async fn client_query_timeout_discards_connection() {
        let Some(db) = TestDatabase::new().await else { return };
        let guard = db.guard(Arc::new(Codec::for_tests())).await;
        guard.pool.resize(1);
        let conn = connection(&guard.pool).await.unwrap();
        let id = Object::id(&conn);
        let result = with_query_timeout(conn, Duration::ZERO, async |_| {
            std::future::pending::<Result<(), GuardError>>().await
        })
        .await;
        assert_eq!(result, Err(GuardError::Unavailable));
        let next = connection(&guard.pool).await.unwrap();
        assert_ne!(Object::id(&next), id);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn postgres_rejects_clock_skew_before_inserting() {
        let Some(db) = TestDatabase::new().await else { return };
        let guard = db.guard(Arc::new(Codec::for_tests())).await;
        let conn = connection(&guard.pool).await.unwrap();
        let db_now: i64 = conn
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        let db_now = u64::try_from(db_now).unwrap();
        let key = RoundKey {
            audience: "test".into(),
            run_id: Uuid::new_v4().to_string(),
            round: 1,
        };
        let live = db_now + 120_000;
        for host_now in [db_now - 60_000, db_now + 60_000] {
            assert!(matches!(
                guard.claim_round(&conn, key.clone(), "answer", live, host_now).await,
                Err(GuardError::Unavailable)
            ));
        }
        assert!(matches!(
            guard.claim_round(&conn, key, "answer", live, db_now).await.unwrap(),
            Claim::Fresh(_)
        ));
        db.cleanup().await;
    }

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
