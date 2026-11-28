use std::io::{Write, stderr};
use std::sync::Arc;

use postgres_native_tls::MakeTlsConnector;
use rmcp::model::{CallToolResult, ContentBlock, InputRequiredResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config};

use super::*;
use crate::state::Codec;

pub(crate) struct TestDatabase {
    client: Client,
    config: Config,
    schema: String,
}

impl TestDatabase {
    pub(crate) async fn new() -> Option<Self> {
        #[expect(clippy::disallowed_methods, reason = "external test configuration (T7)")]
        let url = std::env::var("LEARY_TEST_DATABASE_URL");
        #[expect(clippy::disallowed_methods, reason = "external test configuration (T7)")]
        let ci = std::env::var_os("CI").is_some();
        let url = match url {
            Ok(url) => url,
            Err(std::env::VarError::NotPresent) if !ci => {
                stderr()
                    .write_all(b"*** SKIPPING REAL POSTGRES TEST: LEARY_TEST_DATABASE_URL is unset ***\n")
                    .unwrap();
                return None;
            }
            Err(std::env::VarError::NotPresent) => panic!("Postgres tests require LEARY_TEST_DATABASE_URL in CI"),
            Err(std::env::VarError::NotUnicode(_)) => panic!("LEARY_TEST_DATABASE_URL must be valid UTF-8"),
        };
        let mut config: Config = url.parse().expect("valid test database URL");
        let connector = native_tls::TlsConnector::new().unwrap();
        let (client, connection) = config.connect(MakeTlsConnector::new(connector)).await.unwrap();
        tokio::spawn(async move { drop(connection.await) });
        let schema = format!("leary_test_{}", Uuid::new_v4().simple());
        client.batch_execute(&format!("CREATE SCHEMA {schema}")).await.unwrap();
        config.options(format!(
            "{} -csearch_path=pg_catalog",
            config.get_options().unwrap_or_default()
        ));
        Some(Self { client, config, schema })
    }

    pub(crate) async fn guard(&self, codec: Arc<Codec>) -> PgGuard {
        PgGuard::from_config(self.config.clone(), codec, &self.schema)
            .await
            .unwrap()
    }

    pub(crate) async fn cleanup(self) {
        self.client
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .unwrap();
    }
}

fn key() -> RoundKey {
    RoundKey {
        audience: "a".into(),
        run_id: Uuid::new_v4().to_string(),
        round: 1,
    }
}

fn fresh(claim: Claim) -> Ticket {
    let Claim::Fresh(ticket) = claim else {
        panic!("expected Fresh, got {claim:?}")
    };
    ticket
}

fn copy_for_test(ticket: &Ticket) -> Ticket {
    Ticket {
        key: ticket.key.clone(),
        claim_id: ticket.claim_id,
        answer_digest: ticket.answer_digest.clone(),
    }
}

async fn contract<G: ReplayGuard + 'static>(first: Arc<G>, second: Arc<G>) {
    let key = key();
    let live = now_ms() + 60_000;
    assert!(matches!(
        first.claim(key.clone(), "answer", 0).await.unwrap(),
        Claim::Unrecoverable
    ));

    let barrier = Arc::new(Barrier::new(32));
    let mut claims = tokio::task::JoinSet::new();
    for replica in [&first, &second].into_iter().cycle().take(32) {
        let replica = Arc::clone(replica);
        let barrier = Arc::clone(&barrier);
        let key = key.clone();
        claims.spawn(async move {
            barrier.wait().await;
            replica.claim(key, "answer", live).await.unwrap()
        });
    }
    let mut winner = None;
    while let Some(result) = claims.join_next().await {
        match result.unwrap() {
            Claim::Fresh(ticket) => assert!(winner.replace(ticket).is_none()),
            Claim::InProgress => {}
            other @ (Claim::Conflict | Claim::Finished(_) | Claim::Unrecoverable) => {
                panic!("unexpected claim: {other:?}")
            }
        }
    }
    let ticket = winner.expect("one claim wins");
    let duplicate_ticket = copy_for_test(&ticket);
    let wrong_ticket = Ticket {
        claim_id: Uuid::new_v4(),
        ..copy_for_test(&ticket)
    };
    let response: CallToolResponse = InputRequiredResult::new(None, Some("next state".into())).into();
    let other_response: CallToolResponse = CallToolResult::success(vec![]).into();

    assert!(matches!(
        second.claim(key.clone(), "other", live).await.unwrap(),
        Claim::Conflict
    ));
    assert_eq!(
        second.finish(wrong_ticket, &other_response).await,
        Err(GuardError::StaleTicket)
    );
    assert!(matches!(
        second.claim(key.clone(), "answer", live).await.unwrap(),
        Claim::InProgress
    ));
    first.finish(ticket, &response).await.unwrap();
    assert_eq!(
        second.finish(duplicate_ticket, &other_response).await,
        Err(GuardError::StaleTicket)
    );

    let Claim::Finished(cached) = second.claim(key.clone(), "answer", live).await.unwrap() else {
        panic!("expected cached response");
    };
    assert_eq!(encode_response(&cached).unwrap(), encode_response(&response).unwrap());
    assert!(matches!(
        second.claim(key.clone(), "other", live).await.unwrap(),
        Claim::Conflict
    ));
    assert!(matches!(
        second.claim(key.clone(), "answer", 0).await.unwrap(),
        Claim::Unrecoverable
    ));

    let other_audience = RoundKey {
        audience: "b".into(),
        ..key.clone()
    };
    assert!(matches!(
        second.claim(other_audience, "answer", live).await.unwrap(),
        Claim::Fresh(_)
    ));
    let next = RoundKey { round: 2, ..key };
    let ticket = fresh(second.claim(next.clone(), "answer", live).await.unwrap());
    let duplicate_ticket = copy_for_test(&ticket);
    let oversized: CallToolResponse = CallToolResult::success(vec![ContentBlock::text("x".repeat(600_000))]).into();
    second.finish(ticket, &oversized).await.unwrap();
    assert!(matches!(
        first.claim(next.clone(), "answer", live).await.unwrap(),
        Claim::Unrecoverable
    ));
    // Oversized results finish the round. Only the cached payload is absent.
    assert_eq!(
        first.finish(duplicate_ticket, &other_response).await,
        Err(GuardError::StaleTicket)
    );
    assert!(matches!(
        first.claim(next, "other", live).await.unwrap(),
        Claim::Conflict
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_contract() {
    let guard = Arc::new(InMemoryGuard::default());
    contract(Arc::clone(&guard), Arc::clone(&guard)).await;

    let live = now_ms() + 60_000;
    let existing = key();
    let ticket = fresh(guard.claim(existing.clone(), "answer", live).await.unwrap());
    let used = crate::lock(&guard.rounds).len();
    for _ in used..MAX_MEMORY_ROUNDS {
        assert!(matches!(
            guard.claim(key(), "answer", live).await.unwrap(),
            Claim::Fresh(_)
        ));
    }
    let excess = key();
    assert!(matches!(
        guard.claim(excess.clone(), "answer", live).await,
        Err(GuardError::Busy)
    ));
    assert!(matches!(
        guard.claim(existing.clone(), "answer", live).await.unwrap(),
        Claim::InProgress
    ));
    guard
        .finish(ticket, &CallToolResult::success(vec![]).into())
        .await
        .unwrap();
    assert!(matches!(
        guard.claim(existing.clone(), "answer", live).await.unwrap(),
        Claim::Finished(_)
    ));
    crate::lock(&guard.rounds).get_mut(&existing).unwrap().expires_at_ms = now_ms() - 1;
    assert!(matches!(
        guard.claim(existing.clone(), "answer", live).await.unwrap(),
        Claim::Unrecoverable
    ));
    assert!(matches!(
        guard.claim(excess.clone(), "answer", live).await,
        Err(GuardError::Busy)
    ));
    crate::lock(&guard.rounds).get_mut(&existing).unwrap().expires_at_ms = 0;
    assert!(matches!(
        guard.claim(excess, "answer", live).await.unwrap(),
        Claim::Fresh(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_contract() {
    let Some(db) = TestDatabase::new().await else { return };
    let codec = Arc::new(Codec::for_tests());
    let (first, second) = tokio::join!(db.guard(Arc::clone(&codec)), db.guard(codec));
    let schema = &db.schema;
    // nextval survives rollback, so the first matching finish fails once without relying on timing.
    db.client
        .batch_execute(&format!(
            "CREATE SEQUENCE {schema}.finish_attempt;
             CREATE FUNCTION {schema}.retry_finish() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF nextval('{schema}.finish_attempt') = 1 THEN
                     RAISE EXCEPTION 'retry test' USING ERRCODE = '40001';
                 END IF;
                 RETURN NEW;
             END $$;
             CREATE TRIGGER retry_finish BEFORE UPDATE ON {schema}.leary_replay_guard
             FOR EACH ROW EXECUTE FUNCTION {schema}.retry_finish();"
        ))
        .await
        .unwrap();
    contract(Arc::new(first), Arc::new(second)).await;
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_requires_tls_for_tcp_by_default() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let mut config = Config::new();
    config
        .host("127.0.0.1")
        .port(listener.local_addr().unwrap().port())
        .user("test")
        .ssl_mode(SslMode::Prefer);
    let plaintext = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 8];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]); // PostgreSQL SSLRequest
        stream.write_all(b"N").await.unwrap();
        assert_eq!(
            stream.read(&mut request).await.unwrap(),
            0,
            "client fell back to plaintext"
        );
    });
    let result = PgGuard::from_config(config, Arc::new(Codec::for_tests()), "public").await;
    assert!(matches!(result, Err(GuardError::Unavailable)));
    tokio::time::timeout(std::time::Duration::from_secs(5), plaintext)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn postgres_rejects_tampering_and_preserves_expired_claims_during_grace() {
    let Some(db) = TestDatabase::new().await else { return };
    let guard = db.guard(Arc::new(Codec::for_tests())).await;
    let key = key();
    let live = now_ms() + 60_000;
    let ticket = fresh(guard.claim(key.clone(), "answer", live).await.unwrap());
    guard
        .finish(ticket, &CallToolResult::success(vec![]).into())
        .await
        .unwrap();

    let table = format!("{}.leary_replay_guard", db.schema);
    db.client
        .execute(
            &format!(
                "UPDATE {table} SET sealed_response = set_byte(sealed_response, 25, get_byte(sealed_response, 25) # 1)"
            ),
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        guard.claim(key.clone(), "answer", live).await,
        Err(GuardError::Response)
    ));
    guard.wait_for_cleanup().await;

    db.client
        .execute(
            &format!(
                "UPDATE {table} SET expires_at = floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint - 285000"
            ),
            &[],
        )
        .await
        .unwrap();
    db.client
        .execute(
            &format!(
                "INSERT INTO {table} (audience, run_id, round, answer_digest, claim_id, expires_at)
                  SELECT 'cleanup', $1, n, 'answer', $2, 0 FROM generate_series(1,129) n"
            ),
            &[&key.run_id, &Uuid::new_v4()],
        )
        .await
        .unwrap();

    // Even a later supplied expiry can't expose the expired response. One cleanup leaves the grace row and one
    // older row from the bounded batch.
    assert!(matches!(
        guard.claim(key.clone(), "answer", live).await.unwrap(),
        Claim::Unrecoverable
    ));
    guard.wait_for_cleanup().await;
    let count: i64 = db
        .client
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 2);
    let kept: bool = db
        .client
        .query_one(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE audience = $1)"),
            &[&key.audience],
        )
        .await
        .unwrap()
        .get(0);
    assert!(kept);

    db.client
        .execute(&format!("UPDATE {table} SET expires_at = 0"), &[])
        .await
        .unwrap();
    assert!(matches!(
        guard.claim(key.clone(), "answer", 0).await.unwrap(),
        Claim::Unrecoverable
    ));
    guard.wait_for_cleanup().await;
    let count: i64 = db
        .client
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);

    db.client
        .batch_execute(&format!(
            "CREATE FUNCTION {schema}.fail_cleanup() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'cleanup test'; END $$;
             CREATE TRIGGER fail_cleanup BEFORE DELETE ON {table}
             FOR EACH STATEMENT EXECUTE FUNCTION {schema}.fail_cleanup();",
            schema = db.schema
        ))
        .await
        .unwrap();
    assert!(matches!(
        guard.claim(key, "answer", live).await.unwrap(),
        Claim::Fresh(_)
    ));
    guard.wait_for_cleanup().await;
    db.cleanup().await;
}
