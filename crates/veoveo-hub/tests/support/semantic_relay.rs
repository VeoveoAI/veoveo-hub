//! Test-only caller of the linked semantic fixture, using genuine SDK delegation.
use std::sync::LazyLock;

use rmcp::model::{ErrorCode, ErrorData, ResourceContents, ServerConfig};
use veoveo_hub_sdk::{
    calls::ProviderContract,
    client::CallError,
    docs::ServerDocs,
    hosting::{ClientContext, DomainServer, RoutePolicy, Routes, ToolError},
    hub::HubToolName,
    rhai::{RhaiContext, ScriptValidation},
    server_contract::{McpServerContract, McpServerSetup},
};
use veoveo_types::{PermissionName, ResourceScheme, ResourceUri, ServerSlug};

pub struct Provider;
impl ProviderContract for Provider {
    fn slug() -> ServerSlug {
        ServerSlug::parse("relay").unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
#[vocabulary(scope)]
pub enum Scope {}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = RhaiContext, name = "read_context")]
struct ReadContext {
    uri: ResourceUri,
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = ScriptValidation, name = "validate_context")]
struct ValidateContext {
    validator: HubToolName,
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider=Provider,output=SourceList,name="list_sources")]
struct ListSources {}

#[derive(
    serde::Serialize, serde::Deserialize, schemars::JsonSchema, veoveo_hub_sdk::SingleOutput,
)]
struct SourceList {
    repositories: Vec<String>,
}

/// Only genuine downstream protocol refusals can satisfy the outer test's
/// policy assertion. Other SDK failures are ordinary fixture tool errors.
fn relay_error(error: CallError) -> ToolError {
    match error {
        CallError::Rejected { code, message } if code == ErrorCode::INVALID_REQUEST.0 => {
            ErrorData::invalid_request(message, None).into()
        }
        other => other.into(),
    }
}

#[derive(Clone)]
pub struct Relay;

pub struct Contract;
impl McpServerContract for Contract {
    type Server = Relay;
    type Provider = Provider;
    type Scope = Scope;

    fn scheme() -> ResourceScheme {
        ResourceScheme::parse("relay").unwrap()
    }

    fn scopes() -> &'static [Scope] {
        &[]
    }

    fn documents() -> &'static ServerDocs {
        static DOCS: LazyLock<ServerDocs> = LazyLock::new(|| {
            ServerDocs::new(Provider::slug())
                .with_doc("agents", "Agents", "# Agents")
                .with_doc("design", "Design", "# Design")
        });
        &DOCS
    }

    fn server_config() -> ServerConfig {
        let mut config = ServerConfig::default();
        config.server_info = rmcp::model::Implementation::new("relay", "1");
        config
    }
}

impl DomainServer for Relay {
    type Contract = Contract;

    fn setup() -> &'static McpServerSetup<Contract> {
        static SETUP: LazyLock<McpServerSetup<Contract>> =
            LazyLock::new(|| McpServerSetup::new().unwrap());
        &SETUP
    }

    fn routes() -> &'static Routes<Self> {
        static ROUTES: LazyLock<Routes<Relay>> = LazyLock::new(|| {
            Routes::<Relay>::builder(RoutePolicy::Authenticated)
                .tool::<ReadContext, _, _>(
                    "Read the selected fixture context for this caller",
                    RoutePolicy::Authenticated,
                    |_, request, ctx| async move {
                        let result = ctx
                            .client()?
                            .read_resource_from(&ServerSlug::parse("ledger").unwrap(), &request.uri)
                            .await
                            .map_err(relay_error)?;
                        let [ResourceContents::TextResourceContents { uri, text, .. }] =
                            result.contents.as_slice()
                        else {
                            return Err(ToolError::Rejected(
                                "unexpected fixture context shape".into(),
                            ));
                        };
                        if uri != request.uri.as_str() {
                            return Err(ToolError::Rejected("context identity changed".into()));
                        }
                        serde_json::from_str(text).map_err(|_| {
                            ToolError::Rejected("fixture context could not be decoded".into())
                        })
                    },
                )
                .tool::<ValidateContext, _, _>(
                    "Call the selected fixture validator for this caller",
                    RoutePolicy::Authenticated,
                    |_, request, ctx| async move {
                        let result = ctx
                            .client()?
                            .call_tool(
                                request.validator,
                                serde_json::Map::from_iter([(
                                    "script".into(),
                                    serde_json::json!("fixture"),
                                )]),
                            )
                            .await
                            .map_err(relay_error)?;
                        if result.is_error == Some(true) {
                            return Err(ToolError::Rejected(
                                "fixture validator reported an error".into(),
                            ));
                        }
                        serde_json::from_value(result.structured_content.unwrap_or_default())
                            .map_err(|_| {
                                ToolError::Rejected(
                                    "fixture validation could not be decoded".into(),
                                )
                            })
                    },
                )
                .calls_hub()
                .tool::<ListSources, _, _>(
                    "List the selected definition providers for this caller",
                    RoutePolicy::Authenticated,
                    |_, _, ctx| async move {
                        use veoveo_hub_sdk::publication::source;
                        let listing = ctx.client()?.delegated_resources().await?;
                        let mut repositories = listing
                            .items
                            .iter()
                            .filter_map(|item| source::<crate::metadata::Glossary>(item).unwrap())
                            .map(|(source, _)| source.repository.to_string())
                            .collect::<Vec<_>>();
                        repositories.sort();
                        repositories.dedup();
                        Ok(SourceList { repositories })
                    },
                )
                .uses(PermissionName::parse("ledger.context.read").unwrap())
                .build()
        });
        &ROUTES
    }
}
