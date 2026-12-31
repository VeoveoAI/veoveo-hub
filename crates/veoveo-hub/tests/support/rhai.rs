//! The same typed extension provider for linked-runner and projection tests.
use std::{
    borrow::Cow,
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroU64},
    sync::LazyLock,
};

use veoveo_hub_sdk::{
    calls::ProviderContract,
    docs::ServerDocs,
    hosting::{DomainServer, ReadCache, ResourceBuilder, RoutePolicy, Routes},
    ontology::{
        ActionBinding, ActionChoice, ActionResults, ActionSelection, NodeReference,
        OntologyDescription, RelatedNode, ShapePath, ShapeProperty, VocabularyIri, ontology_shape,
    },
    registration::{Access, AuthorizationDeclaration, PermissionDefinition, Risk},
    rhai::{
        DynamicDispatch, EntryDescription, EntryPoint, Function, ImportMode, Limits, Phase,
        PhaseDescription, Profile, RhaiContext, ScriptSource, ScriptValidation, rhai_context,
        script_validation,
    },
    server_contract::{McpServerContract, McpServerSetup},
};
use veoveo_hub_sdk_fixture::calls::{EntryName, LedgerAddressError};
use veoveo_types::{
    ResourceAddress, ResourceEncodedPattern, ResourceFieldCodec, ResourcePatternContext,
    ResourceProfile, ResourceProfileSpec, ResourceRouteError, ResourceScheme, ResourceUri,
    ServerSlug,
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
#[serde(transparent)]
#[veoveo_hub_sdk::tool(provider = Provider, output = ScriptValidation, name = "validate_context")]
struct ValidateContext(ScriptSource);

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
#[veoveo_hub_sdk::tool(provider = Provider, output = ScriptValidation, name = "restricted_validate")]
struct RestrictedValidate(ScriptSource);

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = Page, name = "compute_measure")]
struct ComputeMeasure {}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = Page, name = "resolve_definition")]
struct ResolveDefinition {}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[veoveo_hub_sdk::tool(provider = Provider, output = Page, name = "read_evidence")]
struct ReadEvidence {}

pub const METRIC_RUNTIME: &str = "fixture-metric-v1";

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
    #[resource(template = "ledger://entries/{entry}")]
    Entry(
        #[resource(variable = "entry", codec = EntryCodec, error = |_| ResourceRouteError::Field)]
        EntryName,
    ),
    #[resource(template = "ledger://entries/{entry}/description")]
    EntryDescription(
        #[resource(variable = "entry", codec = EntryCodec, error = |_| ResourceRouteError::Field)]
        EntryName,
    ),
}

struct EntryCodec;
impl ResourceFieldCodec<EntryName> for EntryCodec {
    type Error = LedgerAddressError;

    fn parse(value: &str) -> Result<EntryName, Self::Error> {
        EntryName::new(value)
    }

    fn text(value: &EntryName) -> Cow<'_, str> {
        value.as_str().into()
    }

    fn encoded_pattern(_: ResourcePatternContext) -> Option<ResourceEncodedPattern> {
        Some(ResourceEncodedPattern {
            pattern: "[a-z0-9-]{1,64}".into(),
            allows_empty: false,
        })
    }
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

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = Page,
    template = "ledger://entries/{entry}", address = ContextAddress::Entry(self.entry.clone()),
    parse = |address| match address { ContextAddress::Entry(entry) => Some(Self { entry: entry.clone() }), _ => None })]
struct ReadEntry {
    entry: EntryName,
}

#[derive(Clone)]
#[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = OntologyDescription,
    template = "ledger://entries/{entry}/description", address = ContextAddress::EntryDescription(self.entry.clone()),
    parse = |address| match address { ContextAddress::EntryDescription(entry) => Some(Self { entry: entry.clone() }), _ => None })]
struct ReadEntryDescription {
    entry: EntryName,
}

fn entry_description(entry: EntryName) -> OntologyDescription {
    let iri = |value| VocabularyIri::new(value).unwrap();
    let native = |value| {
        ContextAddress::Entry(EntryName::new(value).unwrap())
            .to_uri()
            .unwrap()
    };
    let node_type = || vec![iri("https://schema.org/Thing")];
    OntologyDescription {
        id: ContextAddress::Entry(entry).to_uri().unwrap(),
        types: node_type(),
        direct: BTreeMap::from([(
            iri("https://schema.org/hasPart"),
            vec![RelatedNode {
                id: ResourceUri::new("archive://records/part").unwrap(),
                types: node_type(),
                referenced_by: vec![],
            }],
        )]),
        reverse: BTreeMap::from([(
            iri("https://schema.org/hasPart"),
            vec![RelatedNode {
                id: native("related"),
                types: node_type(),
                referenced_by: vec![NodeReference {
                    id: native("evidence"),
                }],
            }],
        )]),
    }
}

pub(super) fn context() -> RhaiContext {
    let nz = |value| NonZeroU32::new(value).unwrap();
    let entry = EntryPoint::Function {
        function: Function::new("main", 0),
        optional: false,
    };
    let profile = Profile {
        name: "fixture.context".to_owned(),
        imports: ImportMode::Disabled,
        phases: BTreeMap::from([(
            "main".to_owned(),
            Phase {
                limits: Limits {
                    source_bytes: nz(1024),
                    operations: NonZeroU64::new(1000).unwrap(),
                    call_levels: nz(32),
                    expression_depth: nz(32),
                    function_expression_depth: nz(16),
                    array_items: nz(64),
                    map_entries: nz(32),
                    string_bytes: nz(1024),
                    variables: nz(32),
                    functions: nz(32),
                    ast_nodes: nz(1024),
                },
                dispatch: DynamicDispatch::Static,
                strict_map_properties: true,
                entries: vec![entry.clone()],
            },
        )]),
        mutually_exclusive: vec![],
        effects: vec![],
    };
    rhai_context(
        profile,
        None,
        BTreeMap::from([(
            "main".to_owned(),
            PhaseDescription {
                entries: vec![EntryDescription::new(&entry, vec![], "()")],
                bindings: serde_json::json!({}),
            },
        )]),
    )
    .unwrap()
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
#[veoveo_hub_sdk::tool(provider=Provider,output=ActionResults,name="eligible_actions")]
struct EligibleActions(ActionSelection);

fn action_binding<T: veoveo_hub_sdk::calls::ToolCall>(name: &str) -> ActionBinding {
    ActionBinding::for_tool::<T>(
        VocabularyIri::new(format!("https://example.test/action/{name}")).unwrap(),
        vec![],
    )
    .unwrap()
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

// External publisher fixtures. Neither extension is known to Hub or SDK.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Glossary(pub String);
impl veoveo_hub_sdk::publication::Publication for Glossary {
    const EXTENSION: &'static str = "example.test/glossary";
    const AUTHORITY: &'static str = "glossary";
    fn path(&self) -> &str {
        &self.0
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Benchmarks(pub String);
impl veoveo_hub_sdk::publication::Publication for Benchmarks {
    const EXTENSION: &'static str = "example.test/benchmarks";
    const AUTHORITY: &'static str = "benchmarks";
    fn path(&self) -> &str {
        &self.0
    }
}

fn routes(context_policy: RoutePolicy) -> Routes<Domain> {
    Routes::<Domain>::builder(RoutePolicy::Authenticated)
        .publication(Glossary("records/concepts".into()))
        .publication(Glossary("logistics/glossary".into()))
        .publication(Benchmarks("lab/benchmarks".into()))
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
            |_, _, _| async { Ok(script_validation(vec![]).unwrap()) },
        )
        .tool::<RestrictedValidate, _, _>(
            "Validate restricted input",
            context_policy.clone(),
            |_, _, _| async { Ok(script_validation(vec![]).unwrap()) },
        )
        .tool::<ComputeMeasure, _, _>(
            "Compute the synthetic fixture measure",
            RoutePolicy::Authenticated,
            |_, _, _| async {
                Ok(Page {
                    page: "measure".into(),
                })
            },
        )
        .tool::<ResolveDefinition, _, _>(
            "Resolve the synthetic definition",
            RoutePolicy::Authenticated,
            |_, _, _| async {
                Ok(Page {
                    page: "definition".into(),
                })
            },
        )
        .tool::<ReadEvidence, _, _>(
            "Read restricted synthetic evidence",
            context_policy.clone(),
            |_, _, _| async {
                Ok(Page {
                    page: "evidence".into(),
                })
            },
        )
        .ontology_metric::<ComputeMeasure, ResolveDefinition, ReadEvidence>(METRIC_RUNTIME)
        .tool::<EligibleActions, _, _>(
            "Read eligible actions",
            RoutePolicy::Authenticated,
            |_, request, _| async move {
                Ok(ActionResults {
                    choices: vec![
                        action_binding::<ResolveDefinition>("resolve"),
                        action_binding::<ReadEvidence>("evidence"),
                    ]
                    .into_iter()
                    .map(|binding| ActionChoice {
                        binding,
                        selection: request.0.clone(),
                    })
                    .collect(),
                })
            },
        )
        .ontology_actions::<EligibleActions>()
        .ontology_action::<EligibleActions, ResolveDefinition>(action_binding::<ResolveDefinition>(
            "resolve",
        ))
        .ontology_action::<EligibleActions, ReadEvidence>(action_binding::<ReadEvidence>(
            "evidence",
        ))
        .template::<ReadEntry, _, _>(
            ResourceBuilder::new("Restricted entry")
                .reader(|_, read: ReadEntry, _| async move {
                    Ok(Page {
                        page: read.entry.as_str().to_owned(),
                    })
                })
                .policy(context_policy.clone())
                .cache(ReadCache::NoStore),
        )
        .ontology_shaped::<ReadEntry, ReadEntryDescription, _, _>(
            ontology_shape(
                VocabularyIri::new("https://schema.org/Thing").unwrap(),
                vec![
                    ShapeProperty::new(
                        ShapePath::direct(
                            VocabularyIri::new("https://schema.org/hasPart").unwrap(),
                        ),
                        VocabularyIri::new("https://schema.org/Thing").unwrap(),
                    ),
                    ShapeProperty::new(
                        ShapePath::inverse(
                            VocabularyIri::new("https://schema.org/hasPart").unwrap(),
                        ),
                        VocabularyIri::new("https://schema.org/Thing").unwrap(),
                    ),
                ],
            )
            .unwrap(),
            ResourceBuilder::new("Restricted entry description")
                .reader(|_, read: ReadEntryDescription, _| async move {
                    Ok(entry_description(read.entry))
                })
                .policy(context_policy.clone())
                .cache(ReadCache::NoStore),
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
        .tool_resource_meta::<ComputeMeasure, _>(GUIDE_KEY, ReadGuide)
        .build()
}
