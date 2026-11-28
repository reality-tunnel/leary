//! The MCP server: `tools/list` from the registry, `tools/call` through the sandbox with SEP-2322 round trips.

use std::sync::Arc;

use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ElicitRequest, ElicitRequestParams,
    ElicitResult, ElicitationAction, ErrorData, InputRequest, InputRequests, InputRequiredResult, InputResponses,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::caps::Caps;
use crate::guard::{Claim, GuardError, ReplayGuard, RoundKey};
use crate::sandbox::{self, Step};
use crate::state::{Binding, CONTINUATION_TTL, Codec, Header, OpenError, Sealed, now_ms};
use crate::tools::{Registry, ToolEntry};

const MAX_PENDING_RESUMES: usize = 16;
const RETRY_BUSY: &str = "Tool step is busy. Retry this call shortly.";

#[derive(Clone, Debug)]
pub struct Server {
    pub registry: Arc<Registry>,
    pub codec: Arc<Codec>,
    pub guard: Arc<dyn ReplayGuard>,
    pub caps: Arc<Caps>,
    /// This deployment's identity, bound into every continuation.
    pub audience: Arc<str>,
    resume_slots: Arc<Semaphore>,
}

/// Where the next continuation token comes from: a fresh run, or the round after the one just resumed.
struct Continuation {
    run_id: String,
    round: u32,
    args_digest: String,
    expires_at_ms: u64,
}

fn text_error(message: impl Into<String>) -> CallToolResponse {
    CallToolResult::error(vec![ContentBlock::text(message.into())]).into()
}

fn restart(reason: &str) -> CallToolResponse {
    text_error(format!(
        "This tool call can't be continued: {reason}. Anything the tool did before its last question may already \
         have happened. Call the tool again to start over."
    ))
}

/// JSON with object keys sorted at every level, so equal values hash equally.
fn canonical(v: &Json) -> Json {
    match v {
        Json::Object(m) => {
            let sorted: std::collections::BTreeMap<_, _> = m.iter().map(|(k, v)| (k.clone(), canonical(v))).collect();
            Json::Object(sorted.into_iter().collect())
        }
        Json::Array(a) => Json::Array(a.iter().map(canonical).collect()),
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) => v.clone(),
    }
}

fn digest(v: &Json) -> String {
    hex::encode(Sha256::digest(canonical(v).to_string().as_bytes()))
}

/// The authenticated caller. stdio has no authentication, so everything is "local"; behind streamable HTTP, take
/// the verified tenant and subject from the request's auth extension here.
fn principal(_context: &RequestContext<RoleServer>) -> String {
    "local".to_owned()
}

impl Server {
    #[must_use]
    pub fn new(
        registry: Arc<Registry>,
        codec: Arc<Codec>,
        guard: Arc<dyn ReplayGuard>,
        caps: Arc<Caps>,
        audience: Arc<str>,
    ) -> Self {
        Self {
            registry,
            codec,
            guard,
            caps,
            audience,
            resume_slots: Arc::new(Semaphore::new(MAX_PENDING_RESUMES)),
        }
    }

    fn binding<'a>(&'a self, principal: &'a str, tool: &'a ToolEntry) -> Binding<'a> {
        Binding {
            audience: &self.audience,
            principal,
            tool: &tool.name,
        }
    }

    /// Turns a run's step into the MCP response: a result, or `input_required` with a sealed continuation.
    fn respond(&self, tool: &ToolEntry, principal: &str, step: Step, next: Continuation) -> CallToolResponse {
        match step {
            Step::Done(Ok(value)) => {
                let text = serde_json::to_string_pretty(&value).unwrap_or_default();
                let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
                if value.is_object() {
                    result.structured_content = Some(value);
                }
                result.into()
            }
            Step::Done(Err(e)) => {
                let mut result = CallToolResult::error(vec![ContentBlock::text(format!("{}: {}", e.tag, e.message))]);
                result.structured_content = Some(json!({ "error": e }));
                result.into()
            }
            Step::NeedsInput { key, request, snapshot } => {
                let params: ElicitRequestParams = match serde_json::from_value(json!({
                    "mode": "form",
                    "message": request.get("message"),
                    "requestedSchema": request.get("requestedSchema"),
                })) {
                    Ok(p) => p,
                    Err(e) => return text_error(format!("The tool asked an invalid question: {e}")),
                };
                let header = Header {
                    run_id: next.run_id,
                    round: next.round,
                    pending_key: key.clone(),
                    pending_request: request,
                    args_digest: next.args_digest,
                    expires_at_ms: next.expires_at_ms,
                    policy_epoch: self.codec.policy_epoch,
                };
                let token = match self
                    .codec
                    .seal(&tool.exec_digest, &self.binding(principal, tool), &header, &snapshot)
                {
                    Ok(t) => t,
                    Err(e) => return text_error(format!("The tool can't pause here: {e}")),
                };
                let mut requests = InputRequests::new();
                requests.insert(key, InputRequest::Elicitation(ElicitRequest::new(params)));
                InputRequiredResult::new(Some(requests), Some(token)).into()
            }
        }
    }

    /// The answer the tool's `elicit` returns: `{ action, content? }`, with accepted content checked against the
    /// schema the tool asked with.
    fn answer(header: &Header, responses: Option<&InputResponses>) -> Result<Json, ErrorData> {
        let raw = responses.and_then(|r| r.get(&header.pending_key)).ok_or_else(|| {
            ErrorData::invalid_params(format!("missing inputResponses[{:?}]", header.pending_key), None)
        })?;
        let result: ElicitResult = serde_json::from_value(raw.clone())
            .map_err(|e| ErrorData::invalid_params(format!("invalid elicitation result: {e}"), None))?;
        let action = serde_json::to_value(&result.action).unwrap_or(Json::Null);
        if result.action != ElicitationAction::Accept {
            return Ok(json!({ "action": action }));
        }
        let content = result.content.unwrap_or(Json::Null);
        let schema = header
            .pending_request
            .get("requestedSchema")
            .ok_or_else(|| ErrorData::internal_error("stored elicitation has no schema", None))?;
        let valid = jsonschema::validator_for(schema)
            .map_err(|_| ErrorData::internal_error("stored elicitation schema is invalid", None))?
            .is_valid(&content);
        if !valid {
            return Err(ErrorData::invalid_params(
                "elicitation answer doesn't match the requested schema",
                None,
            ));
        }
        Ok(json!({ "action": action, "content": content }))
    }

    async fn start(&self, tool: &ToolEntry, principal: &str, args: Json) -> CallToolResponse {
        let errors: Vec<String> = tool
            .validator
            .iter_errors(&args)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        if !errors.is_empty() {
            return text_error(format!("Invalid arguments:\n{}", errors.join("\n")));
        }
        let run_id = uuid::Uuid::new_v4().to_string();
        let next = Continuation {
            run_id: run_id.clone(),
            round: 1,
            args_digest: digest(&args),
            expires_at_ms: now_ms().saturating_add(u64::try_from(CONTINUATION_TTL.as_millis()).unwrap_or(u64::MAX)),
        };
        match sandbox::start(Arc::clone(&tool.bundle), args, run_id, Arc::clone(&self.caps)).await {
            Ok(step) => self.respond(tool, principal, step, next),
            Err(e) => text_error(format!("The tool failed: {e:#}")),
        }
    }

    async fn resume(
        &self,
        tool: &ToolEntry,
        principal: &str,
        args: Json,
        token: &str,
        responses: Option<&InputResponses>,
    ) -> Result<CallToolResponse, ErrorData> {
        let sealed = match self
            .codec
            .open(token, &tool.exec_digest, &self.binding(principal, tool))
        {
            Ok(s) => s,
            Err(OpenError::OtherBuild) => return Ok(restart("the server was updated since the tool paused")),
            Err(OpenError::Expired) => return Ok(restart("too much time passed since the tool paused")),
            Err(OpenError::Revoked) => return Ok(restart("paused tool calls were revoked")),
            Err(OpenError::UnknownKey) => return Ok(restart("the server's keys were rotated")),
            Err(e @ (OpenError::Malformed | OpenError::Integrity)) => {
                tracing::warn!(tool = %tool.name, "rejected requestState: {e}");
                return Err(ErrorData::invalid_params("invalid requestState", None));
            }
        };
        let h = &sealed.header;
        if h.args_digest != digest(&args) {
            return Err(ErrorData::invalid_params(
                "a retry must send the same arguments as the original call",
                None,
            ));
        }
        let answer = Self::answer(h, responses)?;

        let slot = Arc::clone(&self.resume_slots)
            .try_acquire_owned()
            .map_err(|_| ErrorData::internal_error(RETRY_BUSY, None))?;
        // An admitted round owns the slot even if its caller disconnects (A3).
        let server = self.clone();
        let name = tool.name.clone();
        let principal = principal.to_owned();
        tokio::spawn(async move {
            let _slot = slot;
            let tool = server
                .registry
                .tools
                .get(&name)
                .ok_or_else(|| ErrorData::internal_error("Tool unavailable", None))?;
            server.resume_round(tool, &principal, sealed, answer).await
        })
        .await
        .map_err(|_| ErrorData::internal_error("Tool step interrupted", None))?
    }

    async fn resume_round(
        &self,
        tool: &ToolEntry,
        principal: &str,
        sealed: Sealed,
        answer: Json,
    ) -> Result<CallToolResponse, ErrorData> {
        let h = &sealed.header;
        let key = RoundKey {
            audience: self.audience.as_ref().to_owned(),
            run_id: h.run_id.clone(),
            round: h.round,
        };
        let answer_digest = sealed.answer_digest(&key, canonical(&answer).to_string().as_bytes());
        let claim = match self.guard.claim(key, &answer_digest, h.expires_at_ms).await {
            Ok(claim) => claim,
            Err(GuardError::Response) => {
                tracing::warn!("replay response failed verification");
                return Ok(restart("this step has no readable saved result"));
            }
            Err(GuardError::Busy) => return Err(ErrorData::internal_error(RETRY_BUSY, None)),
            Err(e) => {
                tracing::warn!("replay claim failed: {e}");
                return Err(ErrorData::internal_error(
                    "Tool step temporarily unavailable. Retry this call.",
                    None,
                ));
            }
        };
        let ticket = match claim {
            Claim::Fresh(ticket) => ticket,
            Claim::Finished(response) => return Ok(*response),
            Claim::InProgress => {
                return Err(ErrorData::internal_error(
                    "Tool step is still running. Retry this call shortly.",
                    None,
                ));
            }
            Claim::Unrecoverable => {
                return Ok(restart("this step expired or has no saved result"));
            }
            Claim::Conflict => {
                return Err(ErrorData::invalid_params(
                    "this step was already answered differently",
                    None,
                ));
            }
        };

        let Sealed {
            header: h, snapshot, ..
        } = sealed;
        let next = Continuation {
            run_id: h.run_id,
            round: h.round + 1,
            args_digest: h.args_digest,
            expires_at_ms: h.expires_at_ms,
        };
        let response = match sandbox::resume(snapshot, h.pending_key, answer, Arc::clone(&self.caps)).await {
            Ok(step) => self.respond(tool, principal, step, next),
            Err(e) => text_error(format!("The tool failed: {e:#}")),
        };
        if let Err(e) = self.guard.finish(ticket, &response).await {
            tracing::warn!("replay finish failed: {e}");
        }
        Ok(response)
    }
}

impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        let tools = self
            .registry
            .tools
            .values()
            .map(|t| Tool::new(t.name.clone(), t.description.clone(), Arc::new(t.input_schema.clone())))
            .collect();
        std::future::ready(Ok(ListToolsResult::with_all_items(tools)))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(tool) = self.registry.tools.get(request.name.as_ref()) else {
            return Err(ErrorData::invalid_params(
                format!("unknown tool {:?}", request.name),
                None,
            ));
        };
        let principal = principal(&context);
        let args = Json::Object(request.arguments.unwrap_or_default());
        match request.request_state.as_deref() {
            None => Ok(self.start(tool, &principal, args).await),
            Some(token) => {
                self.resume(tool, &principal, args, token, request.input_responses.as_ref())
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tokio::sync::Notify;

    use super::*;
    use crate::guard::tests::TestDatabase;
    use crate::guard::{BoxFuture, InMemoryGuard, Ticket};

    fn server() -> Server {
        let dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/dist/tools"));
        Server::new(
            Arc::new(Registry::load(dir, [0; 32]).unwrap()),
            Arc::new(Codec::for_tests()),
            Arc::new(InMemoryGuard::default()),
            Arc::new(Caps::demo()),
            "leary-test".into(),
        )
    }

    async fn paused_before_delete(server: &Server, tool: &ToolEntry, args: &Json) -> (String, InputResponses) {
        let (key, token) = pending(server.start(tool, "local", args.clone()).await);
        let answers = [(key, json!({ "action": "accept", "content": { "project": "gemini" } }))].into();
        let step = server
            .resume(tool, "local", args.clone(), &token, Some(&answers))
            .await
            .unwrap();
        let (key, token) = pending(step);
        (
            token,
            [(key, json!({ "action": "accept", "content": { "confirm": true } }))].into(),
        )
    }

    fn pending(response: CallToolResponse) -> (String, String) {
        let CallToolResponse::InputRequired(step) = response else {
            panic!("expected input request")
        };
        (
            step.input_requests.unwrap().into_keys().next().unwrap(),
            step.request_state.unwrap(),
        )
    }

    #[tokio::test]
    async fn unavailable_postgres_blocks_the_capability() {
        let Some(db) = TestDatabase::new().await else { return };
        let mut server = server();
        let args = json!({ "owner": "ada" });
        let (token, answers) = paused_before_delete(&server, &server.registry.tools["delete_project"], &args).await;
        let guard = db.guard(Arc::clone(&server.codec)).await;
        guard.close_pool();
        server.guard = Arc::new(guard);

        let error = server
            .resume(
                &server.registry.tools["delete_project"],
                "local",
                args,
                &token,
                Some(&answers),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert_eq!(server.caps.projects_of("ada"), ["apollo", "gemini", "mercury"]);
        db.cleanup().await;
    }

    #[derive(Debug, Default)]
    struct GatedGuard {
        inner: InMemoryGuard,
        entered: Notify,
        proceed: Notify,
        finished: Notify,
    }

    impl ReplayGuard for GatedGuard {
        fn claim<'a>(
            &'a self,
            key: RoundKey,
            answer_digest: &'a str,
            expires_at_ms: u64,
        ) -> BoxFuture<'a, Result<Claim, GuardError>> {
            Box::pin(async move {
                let claim = self.inner.claim(key, answer_digest, expires_at_ms).await?;
                if matches!(claim, Claim::Fresh(_)) {
                    self.entered.notify_one();
                    self.proceed.notified().await;
                }
                Ok(claim)
            })
        }

        fn finish<'a>(
            &'a self,
            ticket: Ticket,
            response: &'a CallToolResponse,
        ) -> BoxFuture<'a, Result<(), GuardError>> {
            Box::pin(async move {
                self.inner.finish(ticket, response).await?;
                self.finished.notify_one();
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn cancelled_resume_finishes_its_claim() {
        let mut server = server();
        let args = json!({ "owner": "ada" });
        let tool = &server.registry.tools["delete_project"];
        let (token, answers) = paused_before_delete(&server, tool, &args).await;
        let (excess_token, excess_answers) = paused_before_delete(&server, tool, &args).await;
        let guard = Arc::new(GatedGuard::default());
        server.guard = Arc::<GatedGuard>::clone(&guard);
        server.resume_slots = Arc::new(Semaphore::new(2));
        let reserved = Arc::clone(&server.resume_slots).try_acquire_owned().unwrap();
        let caller = server.clone();
        let caller_args = args.clone();
        let caller_token = token.clone();
        let caller_answers = answers.clone();
        let request = tokio::spawn(async move {
            caller
                .resume(
                    &caller.registry.tools["delete_project"],
                    "local",
                    caller_args,
                    &caller_token,
                    Some(&caller_answers),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), guard.entered.notified())
            .await
            .unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        let busy = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.resume(tool, "local", args.clone(), &excess_token, Some(&excess_answers)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(busy.message, RETRY_BUSY);

        drop(reserved);
        let running = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.resume(tool, "local", args.clone(), &token, Some(&answers)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(running.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert_eq!(running.message, "Tool step is still running. Retry this call shortly.");

        guard.proceed.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), guard.finished.notified())
            .await
            .unwrap();
        assert_eq!(server.caps.projects_of("ada"), ["apollo", "mercury"]);
        let replay = server
            .resume(tool, "local", args, &token, Some(&answers))
            .await
            .unwrap();
        assert!(matches!(replay, CallToolResponse::Complete(result) if result.is_error != Some(true)));

        let header = server
            .codec
            .open(&excess_token, &tool.exec_digest, &server.binding("local", tool))
            .unwrap()
            .header;
        let key = RoundKey {
            audience: server.audience.to_string(),
            run_id: header.run_id,
            round: header.round,
        };
        assert!(matches!(
            guard.inner.claim(key, "test", header.expires_at_ms).await.unwrap(),
            Claim::Fresh(_)
        ));
    }
}
