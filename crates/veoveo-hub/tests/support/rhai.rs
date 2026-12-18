//! The same typed Rhai provider for linked-runner and projection tests.
use std::{num::NonZeroU32, sync::LazyLock};

use veoveo_hub_sdk::{
    calls::ProviderContract,
    docs::ServerDocs,
    hosting::{DomainServer, ReadCache, ResourceBuilder, RoutePolicy, Routes},
    registration::{Access, AuthorizationDeclaration, PermissionDefinition, Risk},
    rhai::{EntryPoint, ModuleImports, RhaiContext, RhaiConvention, ScriptValidation},
    server_contract::{McpServerContract, McpServerSetup},
};
use veoveo_types::{
    ResourceProfile, ResourceProfileSpec, ResourceRouteError, ResourceScheme, ServerSlug,
};

pub const CONTEXT_KEY: &str = veoveo_hub_sdk::rhai::EXTENSION_ID;
pub const GUIDE_KEY: &str = "org.school.lab/context-guide";
pub const LINKED_CONTEXT: &str = "ledger://team-a/context/restricted";
pub const LINKED_GUIDE: &str = "ledger://team-a/context/guide";
pub const LINKED_OPEN_CONTEXT: &str = "ledger://team-a/context/open";
pub const LINKED_VALIDATOR: &str = "ledger__team-a__validate_context";
pub const LINKED_RESTRICTED_VALIDATOR: &str = "ledger__team-a__restricted_validate";

pub struct Provider;
impl ProviderContract for Provider {
    fn slug() -> ServerSlug {
        ServerSlug::parse("ledger").unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary)]
#[vocabulary(scope)]
pub enum Scope {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, veoveo_types::Vocabulary)]
enum Permission {
    #[vocabulary(rename = "ledger.context.read")]
    ContextRead,
}
impl PermissionDefinition for Permission {
    fn resource(self) -> &'static str {
        "ledger.context"
    }

    fn access(self) -> Access {
        Access::Read
    }

    fn risks(self) -> &'static [Risk] {
        &[Risk::Sensitive]
    }
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = Page, name = "context_probe")]
struct ContextProbe {}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = Page, name = "validator_probe")]
struct ValidatorProbe {}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Provider, output = ScriptValidation, name = "validate_context")]
struct ValidateContext {
    script: String,
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[veoveo_hub_sdk::tool(provider = Provider, output = ScriptValidation, name = "restricted_validate")]
struct RestrictedValidate {
    script: String,
}

#[derive(
    serde::Serialize, serde::Deserialize, schemars::JsonSchema, veoveo_hub_sdk::SingleOutput,
)]
struct Page {
    page: String,
}

#[veoveo_types::resource_address(routes(ContextAddresses), schema = derived, wire, parse = borrowed, display)]
enum ContextAddress {
    #[resource(template = "ledger://context/restricted")]
    Restricted,
    #[resource(template = "ledger://context/guide")]
    Guide,
    #[resource(template = "ledger://context/open")]
    Open,
}

struct ContextAddresses;
impl ResourceProfile for ContextAddresses {
    type Error = ResourceRouteError;
    const PROFILE: ResourceProfileSpec<Self::Error> = ResourceProfileSpec {
        route_error: |_, error| error,
    };
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = RhaiContext,
    address = ContextAddress::Restricted)]
struct ReadRestricted;

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = RhaiContext,
    address = ContextAddress::Open)]
struct ReadOpen;

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = Page,
    address = ContextAddress::Guide)]
struct ReadGuide;

pub(super) fn context() -> RhaiContext {
    RhaiContext {
        convention: RhaiConvention::Rhai,
        context: "fixture.context".to_owned(),
        entry_points: vec![EntryPoint {
            name: "main".to_owned(),
            parameters: vec![],
            result: "()".to_owned(),
            optional: false,
        }],
        module_imports: ModuleImports::Disabled,
        max_source_bytes: NonZeroU32::new(1024).unwrap(),
        effects: vec![],
        bindings: serde_json::json!({}),
    }
}

#[derive(Clone)]
pub struct Domain;

pub struct Contract;
impl McpServerContract for Contract {
    type Server = Domain;
    type Provider = Provider;
    type Scope = Scope;

    fn scheme() -> ResourceScheme {
        ResourceScheme::parse("ledger").unwrap()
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

    fn server_config() -> rmcp::model::ServerConfig {
        let mut config = rmcp::model::ServerConfig::default();
        config.server_info = rmcp::model::Implementation::new("ledger", "1");
        config
    }
}

impl DomainServer for Domain {
    type Contract = Contract;

    fn setup() -> &'static McpServerSetup<Contract> {
        static SETUP: LazyLock<McpServerSetup<Contract>> =
            LazyLock::new(|| McpServerSetup::new().unwrap());
        &SETUP
    }

    fn routes() -> &'static Routes<Self> {
        static ROUTES: LazyLock<Routes<Domain>> =
            LazyLock::new(|| routes(RoutePolicy::Authenticated));
        &ROUTES
    }
}

// The provider advertises the links to both callers. Model a registration that
// requires a stricter read grant at the Hub, so SDK filtering alone cannot pass the test.
pub fn authorization() -> AuthorizationDeclaration {
    routes(RoutePolicy::permission(Permission::ContextRead).unwrap()).authorization()
}

fn routes(context_policy: RoutePolicy) -> Routes<Domain> {
    Routes::<Domain>::builder(RoutePolicy::Authenticated)
        .tool::<ContextProbe, _, _>(
            "Show the context entry point",
            RoutePolicy::Authenticated,
            |_, _, _| async {
                Ok(Page {
                    page: "entry".into(),
                })
            },
        )
        .tool::<ValidatorProbe, _, _>(
            "Show the second context",
            RoutePolicy::Authenticated,
            |_, _, _| async {
                Ok(Page {
                    page: "entry".into(),
                })
            },
        )
        .tool::<ValidateContext, _, _>(
            "Validate the context",
            RoutePolicy::Authenticated,
            |_, _, _| async {
                Ok(ScriptValidation {
                    valid: true,
                    diagnostics: vec![],
                })
            },
        )
        .tool::<RestrictedValidate, _, _>(
            "Validate restricted input",
            context_policy.clone(),
            |_, _, _| async {
                Ok(ScriptValidation {
                    valid: true,
                    diagnostics: vec![],
                })
            },
        )
        .singleton(
            ReadRestricted,
            ResourceBuilder::new("Restricted context")
                .reader(|_, _, _| async { Ok(context()) })
                .policy(context_policy)
                .cache(ReadCache::Private),
        )
        .singleton(
            ReadOpen,
            ResourceBuilder::new("Open context")
                .reader(|_, _, _| async { Ok(context()) })
                .policy(RoutePolicy::Authenticated)
                .cache(ReadCache::Private),
        )
        .singleton(
            ReadGuide,
            ResourceBuilder::new("Context guide")
                .reader(|_, _, _| async {
                    Ok(Page {
                        page: "guide".into(),
                    })
                })
                .policy(RoutePolicy::Authenticated)
                .cache(ReadCache::Private),
        )
        .rhai::<ContextProbe, _, ValidateContext>(ReadRestricted)
        .rhai::<ValidatorProbe, _, RestrictedValidate>(ReadOpen)
        .tool_resource_meta::<ContextProbe, _>(GUIDE_KEY, ReadGuide)
        .build()
}
