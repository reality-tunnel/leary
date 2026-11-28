//! The MCP server: `tools/list` from the registry, `tools/call` through the sandbox with SEP-2322 round trips.

use std::borrow::Cow;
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

use crate::auth::Principal;
use crate::caps::Caps;
use crate::guard::{Claim, ReplayGuard};
use crate::http::Admission;
use crate::sandbox::{self, Step};
use crate::state::{Binding, CONTINUATION_TTL, Codec, Header, OpenError, now_ms};
use crate::tools::{Registry, ToolEntry};

#[derive(Clone, Debug)]
pub struct Server {
    pub registry: Arc<Registry>,
    pub codec: Arc<Codec>,
    pub guard: Arc<dyn ReplayGuard>,
    pub caps: Arc<Caps>,
    /// This deployment's identity, bound into every continuation.
    pub audience: Arc<str>,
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

fn principal(context: &RequestContext<RoleServer>) -> Result<&Principal, ErrorData> {
    context
        .extensions
        .get::<http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<Principal>())
        .ok_or_else(|| ErrorData::internal_error("missing caller identity", None))
}

impl Server {
    fn binding<'a>(&'a self, principal: &'a Principal, tool: &'a ToolEntry) -> Binding<'a> {
        Binding {
            audience: &self.audience,
            principal,
            tool: &tool.name,
        }
    }

    /// Turns a run's step into the MCP response: a result, or `input_required` with a sealed continuation.
    fn respond(&self, tool: &ToolEntry, principal: &Principal, step: Step, next: Continuation) -> CallToolResponse {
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

    async fn start(&self, tool: &ToolEntry, principal: &Principal, args: Json) -> CallToolResponse {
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
        match sandbox::start(
            Arc::clone(&tool.bundle),
            args,
            run_id,
            Arc::clone(&self.caps),
            principal.clone(),
        )
        .await
        {
            Ok(step) => self.respond(tool, principal, step, next),
            Err(e) => text_error(format!("The tool failed: {e:#}")),
        }
    }

    async fn resume(
        &self,
        tool: &ToolEntry,
        principal: &Principal,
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

        match self.guard.claim(&h.run_id, h.round, &digest(&answer), h.expires_at_ms) {
            Claim::Fresh => {}
            Claim::Finished(response) => return Ok(*response),
            Claim::InProgress => {
                return Ok(restart("this step is already running, or was interrupted part-way"));
            }
            Claim::Conflict => {
                return Err(ErrorData::invalid_params(
                    "this step was already answered differently",
                    None,
                ));
            }
        }

        let next = Continuation {
            run_id: h.run_id.clone(),
            round: h.round + 1,
            args_digest: h.args_digest.clone(),
            expires_at_ms: h.expires_at_ms,
        };
        let response = match sandbox::resume(
            sealed.snapshot,
            h.pending_key.clone(),
            answer,
            Arc::clone(&self.caps),
            principal.clone(),
        )
        .await
        {
            Ok(step) => self.respond(tool, principal, step, next),
            Err(e) => text_error(format!("The tool failed: {e:#}")),
        };
        self.guard.finish(&sealed.header.run_id, sealed.header.round, &response);
        Ok(response)
    }
}

// Dropping rmcp's request future must not release admission for an already-started round.
fn admitted_round<T: Send + 'static>(
    admission: Admission,
    round: impl Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::spawn(async move {
        let _admission = admission;
        round.await
    })
}

impl ServerHandler for Server {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }

    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        let tools = self
            .registry
            .tools
            .values()
            .map(|t| Tool::new(t.name.clone(), t.description.clone(), Arc::new(t.input_schema.clone())))
            .collect();
        std::future::ready(principal(&context).map(|_| ListToolsResult::with_all_items(tools)))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let principal = principal(&context)?;
        let admission = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<Admission>());
        if let Some(admission) = admission {
            let server = self.clone();
            let principal = principal.clone();
            return admitted_round(Arc::clone(admission), async move {
                server.run_tool(request, &principal).await
            })
            .await
            .map_err(|_| ErrorData::internal_error("tool round failed", None))?;
        }
        self.run_tool(request, principal).await
    }
}

impl Server {
    async fn run_tool(
        &self,
        request: CallToolRequestParams,
        principal: &Principal,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(tool) = self.registry.tools.get(request.name.as_ref()) else {
            return Err(ErrorData::invalid_params(
                format!("unknown tool {:?}", request.name),
                None,
            ));
        };
        let args = Json::Object(request.arguments.unwrap_or_default());
        match request.request_state.as_deref() {
            None => Ok(self.start(tool, principal, args).await),
            Some(token) => {
                self.resume(tool, principal, args, token, request.input_responses.as_ref())
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::NumberOrString;
    use rmcp::service::serve_directly;
    use tokio::sync::{Semaphore, oneshot};

    #[tokio::test]
    async fn local_round_with_admission_is_also_spawned() {
        let server =
            crate::build_server(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/dist/tools"))).unwrap();
        let (transport, _client) = tokio::io::duplex(1024);
        let service = serve_directly(server.clone(), transport, None);
        let mut context = RequestContext::new(NumberOrString::Number(1), service.peer().clone());
        let (mut parts, ()) = http::Request::new(()).into_parts();
        parts.extensions.insert(crate::auth::TEST_LOCAL);
        let requests = Arc::new(Semaphore::new(1));
        parts
            .extensions
            .insert(Arc::new(Arc::clone(&requests).try_acquire_owned().unwrap()));
        context.extensions.insert(parts);
        let mut round = std::pin::pin!(server.call_tool(CallToolRequestParams::new("unknown"), context));
        std::future::poll_fn(|cx| {
            assert!(round.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(round.await.unwrap_err().message, "unknown tool \"unknown\"");
    }

    #[tokio::test]
    async fn dropping_the_caller_keeps_admission_until_round_completion() {
        let requests = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&requests).try_acquire_owned().unwrap();
        let (started, running) = oneshot::channel();
        let (release, finish) = oneshot::channel();
        let caller = admitted_round(Arc::new(permit), async move {
            started.send(()).unwrap();
            finish.await.unwrap();
        });
        running.await.unwrap();
        drop(caller);

        assert!(matches!(
            Arc::clone(&requests).try_acquire_owned(),
            Err(tokio::sync::TryAcquireError::NoPermits)
        ));
        release.send(()).unwrap();
        assert!(requests.acquire().await.is_ok());
    }
}
