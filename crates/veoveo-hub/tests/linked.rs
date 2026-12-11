//! A linked server against the real Hub binary and SDK fixture. The base branch `dev` of
//! Ledger's synthetic repository is linked: two runners register with their instance
//! tokens, one for the link `team-a` and one for `team-b`, each of a synthetic linked
//! repository. The installation's Lore section grants the local `member` caller `write`
//! on team-a's repository alone, and the `admin` caller a read grant on both. No sandbox,
//! Lore server or application inference is involved; the runners are what the Hub
//! records when it creates them.
#[path = "support/hub.rs"]
mod hub;
#[path = "support/servers.rs"]
mod servers;

use std::time::Duration;

use hub::Hub;
use rmcp::{
    RoleClient,
    model::{
        CallToolRequestParams, CallToolResponse, ClientConfig, ClientRequest, GetTaskParams,
        ListResourceTemplatesRequest, ListResourcesRequest, ListToolsRequest,
        ReadResourceRequestParams, ResourceContents, ServerResult, TaskPayload,
    },
    service::RunningService,
};
use serde_json::{Value, json};
use servers::{Served, decoded_claims, hosted, mcp_client, serve_instance};
use veoveo_fixtures::store::TestDb;
use veoveo_hub::{
    data_environment::DatabaseName,
    execution::BranchName,
    factory::{Link, TrackedBranch},
    registration::create_runner,
};
use veoveo_hub_sdk::hub::LinkName;
use veoveo_hub_sdk_fixture::ledger::{self, LedgerDomain, LedgerTasks};

/// The parent repository, whose base branch is linked.
const REPOSITORY: &str = "0123456789abcdef0123456789abcdef";
const TEAM_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEAM_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// How long one of these tests may take, Hub start included.
const BOUND: Duration = Duration::from_secs(120);
const BASE: &str = "dev";
const REPOSITORY_DETAIL: &str = "https://veoveo.ai/oauth/repository";

type Client = RunningService<RoleClient, ClientConfig>;

/// The Hub with its base branch linked, served by one runner of Ledger per link.
struct Fixture {
    hub: Hub,
    http: reqwest::Client,
    team_a: Served,
    team_b: Served,
    db: TestDb,
    _directory: tempfile::TempDir,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with_provider(false).await
    }

    async fn start_with_provider(with_context: bool) -> Self {
        let _ = veoveo_hub_sdk::tls::install();
        let directory = tempfile::tempdir().unwrap();
        let db = TestDb::new().await;
        let hub = Hub::start_with(
            directory.path(),
            &db,
            Duration::from_secs(60),
            &[],
            |config| {
                let issuer = config["authorizationServers"][0]["issuer"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let member = format!("{issuer}#acceptance-member");
                let admin = format!("{issuer}#acceptance-admin");
                config["execution"]["baseBranch"] = json!(BASE);
                config["lore"] = json!({
                    "deployments": [{
                        "id": "source", "resourceName": "native-source",
                        "audience": "https://lore.internal/native",
                        "endpoint": "grpcs://lore.internal:41337",
                        "authorizationServer": "local", "policyVersion": "local",
                        "loginScopes": ["native:login", "offline_access"],
                        "scopeTemplate": "source-{id}", "resourceIdTemplate": "{id}",
                        "tokenLifetimeSeconds": 120,
                    }],
                    "repositories": [
                        {"deployment": "source", "id": REPOSITORY, "tenant": "local", "title": "Ledger"},
                        {"deployment": "source", "id": TEAM_A, "tenant": "local", "title": "Team A"},
                        {"deployment": "source", "id": TEAM_B, "tenant": "local", "title": "Team B"},
                    ],
                    "assignments": [
                        {"deployment": "source", "repository": TEAM_A, "tenant": "local", "principal": member, "actions": ["write"]},
                        {"deployment": "source", "repository": TEAM_A, "tenant": "local", "principal": admin, "actions": []},
                        {"deployment": "source", "repository": TEAM_B, "tenant": "local", "principal": admin, "actions": []},
                    ],
                });
            },
        )
        .await;
        let http = reqwest::Client::new();
        let mut runners = Vec::new();
        for (link, linked) in [("team-a", TEAM_A), ("team-b", TEAM_B)] {
            let instance = create_runner(
                &db.a,
                REPOSITORY,
                &DatabaseName::installation(&db.a).unwrap(),
                &BranchName::parse(BASE).unwrap(),
                &Link {
                    name: LinkName::parse(link).unwrap(),
                    repository: linked.into(),
                    tracked: TrackedBranch {
                        id: "1".repeat(32),
                        name: BASE.into(),
                    },
                },
            )
            .await
            .unwrap();
            if with_context {
                runners.push(
                    serve_instance(
                        &hub,
                        &http,
                        "ledger",
                        metadata::authorization(),
                        &instance,
                        async |registration, _, _| {
                            hosted::<metadata::Domain>(registration, &http)
                                .handler(|| veoveo_hub_sdk::hosting::Hosted::new(metadata::Domain))
                                .build()
                        },
                    )
                    .await,
                );
                continue;
            }
            // One runner's state outlives each request's session.
            let tasks = LedgerTasks::new(Duration::from_secs(1));
            runners.push(
                serve_instance(
                    &hub,
                    &http,
                    "ledger",
                    ledger::authorization().unwrap(),
                    &instance,
                    async |registration, _, _| {
                        hosted::<LedgerDomain>(registration, &http)
                            .handler(move || ledger::hosted(tasks.clone()))
                            .build()
                    },
                )
                .await,
            );
        }
        let team_b = runners.pop().unwrap();
        let team_a = runners.pop().unwrap();
        Self {
            hub,
            http,
            team_a,
            team_b,
            db,
            _directory: directory,
        }
    }

    async fn client(&self, user: &str) -> Client {
        let token = self
            .hub
            .access_token(&self.http, self.hub.caller(user))
            .await;
        mcp_client(&self.hub, token).await
    }
}

/// The names of the tools the Hub lists to `client` now.
async fn tools(client: &Client) -> Vec<String> {
    let mut names = tool_descriptors(client)
        .await
        .into_iter()
        .map(|tool| tool.name.into_owned())
        .collect::<Vec<_>>();
    names.sort();
    names
}

async fn tool_descriptors(client: &Client) -> Vec<rmcp::model::Tool> {
    let ServerResult::ListToolsResult(listed) = client
        .send_request(ClientRequest::ListToolsRequest(ListToolsRequest {
            method: Default::default(),
            params: None,
            extensions: Default::default(),
        }))
        .await
        .unwrap()
    else {
        panic!("tools/list returned another result");
    };
    listed.tools
}

/// The resource templates the Hub lists to `client` now.
async fn templates(client: &Client) -> Vec<String> {
    let ServerResult::ListResourceTemplatesResult(listed) = client
        .send_request(ClientRequest::ListResourceTemplatesRequest(
            ListResourceTemplatesRequest {
                method: Default::default(),
                params: None,
                extensions: Default::default(),
            },
        ))
        .await
        .unwrap()
    else {
        panic!("resources/templates/list returned another result");
    };
    listed
        .resource_templates
        .into_iter()
        .map(|template| template.uri_template)
        .filter(|template| template.starts_with("ledger://"))
        .collect()
}

/// The linked server's resources the Hub lists to `client` now, which the Apps host's
/// bridge lists to a view of that server.
async fn resources(client: &Client) -> Vec<String> {
    let ServerResult::ListResourcesResult(listed) = client
        .send_request(ClientRequest::ListResourcesRequest(ListResourcesRequest {
            method: Default::default(),
            params: None,
            extensions: Default::default(),
        }))
        .await
        .unwrap()
    else {
        panic!("resources/list returned another result");
    };
    let mut uris: Vec<String> = listed
        .resources
        .into_iter()
        .map(|resource| resource.uri.clone())
        .filter(|uri| uri.starts_with("ledger://"))
        .collect();
    uris.sort();
    uris
}

fn call(name: &str, arguments: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name.to_owned())
        .with_arguments(arguments.as_object().unwrap().clone())
}

/// The repository entries of `authorization_details` in the last token `served` received.
fn repository_details(served: &Served) -> Vec<Value> {
    decoded_claims(&served.bearers.last())["authorization_details"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|detail| detail["type"] == REPOSITORY_DETAIL)
        .cloned()
        .collect()
}

#[tokio::test]
async fn hub_filters_linked_tool_resource_metadata_under_read_policy() {
    tokio::time::timeout(BOUND, async {
        let fixture = Fixture::start_with_provider(true).await;
        let member = fixture.client("member").await;
        let admin = fixture.client("admin").await;

        // Both callers can see and call the same tool on team-a. Only one has the
        // sensitive read permission, and both keep the other extension.
        for (client, may_read_restricted) in [(&admin, true), (&member, false), (&admin, true)] {
            let tool = tool_descriptors(client)
                .await
                .into_iter()
                .find(|tool| tool.name == "ledger__team-a__context_probe")
                .expect("team-a's context tool is visible");
            let meta = tool.meta.expect("tool retains its metadata");
            assert_eq!(
                meta.get(metadata::GUIDE_KEY),
                Some(&json!({"resourceUri": metadata::LINKED_GUIDE}))
            );
            assert_eq!(
                meta.get(metadata::CONTEXT_KEY).cloned(),
                may_read_restricted.then(|| json!({"resourceUri": metadata::LINKED_CONTEXT}))
            );
            assert!(
                meta.get(veoveo_hub_sdk::tool_resource_links::TOOL_RESOURCE_LINKS_META)
                    .is_none()
            );
            let result = client
                .call_tool(call(tool.name.as_ref(), json!({})))
                .await
                .unwrap();
            assert_ne!(result.is_error, Some(true), "{result:?}");
        }

        for (client, address, page) in [
            (&admin, metadata::LINKED_CONTEXT, "restricted"),
            (&member, metadata::LINKED_GUIDE, "guide"),
        ] {
            let result = client
                .read_resource(ReadResourceRequestParams::new(address))
                .await
                .unwrap();
            let [ResourceContents::TextResourceContents { uri, text, .. }] =
                result.contents.as_slice()
            else {
                panic!("unexpected resource contents: {:?}", result.contents);
            };
            assert_eq!(uri, address);
            assert_eq!(
                serde_json::from_str::<Value>(text).unwrap(),
                json!({ "page": page })
            );
        }
        let error = member
            .read_resource(ReadResourceRequestParams::new(metadata::LINKED_CONTEXT))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("read `ledger://team-a/context/restricted`")
                && error.contains("Your roles don't grant the permission this requires"),
            "{error}"
        );

        member.cancel().await.unwrap();
        admin.cancel().await.unwrap();
    })
    .await
    .expect("linked tool resource metadata test timed out");
}

mod metadata {
    use std::sync::LazyLock;

    use veoveo_hub_sdk::{
        calls::ProviderContract,
        docs::ServerDocs,
        hosting::{DomainServer, ReadCache, ResourceBuilder, RoutePolicy, Routes},
        registration::{Access, AuthorizationDeclaration, PermissionDefinition, Risk},
        server_contract::{McpServerContract, McpServerSetup},
    };
    use veoveo_types::{
        ResourceProfile, ResourceProfileSpec, ResourceRouteError, ResourceScheme, ServerSlug,
    };

    pub const CONTEXT_KEY: &str = "ai.veoveo/rhai";
    pub const GUIDE_KEY: &str = "org.school.lab/context-guide";
    pub const LINKED_CONTEXT: &str = "ledger://team-a/context/restricted";
    pub const LINKED_GUIDE: &str = "ledger://team-a/context/guide";

    pub struct Provider;
    impl ProviderContract for Provider {
        fn slug() -> ServerSlug {
            ServerSlug::parse("ledger").unwrap()
        }
    }

    #[derive(
        Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary,
    )]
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
    }

    struct ContextAddresses;
    impl ResourceProfile for ContextAddresses {
        type Error = ResourceRouteError;
        const PROFILE: ResourceProfileSpec<Self::Error> = ResourceProfileSpec {
            route_error: |_, error| error,
        };
    }

    #[derive(Clone)]
    #[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = Page,
        address = ContextAddress::Restricted)]
    struct ReadRestricted;

    #[derive(Clone)]
    #[veoveo_hub_sdk::resource_read(provider = Provider, address_type = ContextAddress, content = Page,
        address = ContextAddress::Guide)]
    struct ReadGuide;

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
            .singleton(
                ReadRestricted,
                ResourceBuilder::new("Restricted context")
                    .reader(|_, _, _| async {
                        Ok(Page {
                            page: "restricted".into(),
                        })
                    })
                    .policy(context_policy)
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
            .tool_resource_meta::<ContextProbe, _>(CONTEXT_KEY, ReadRestricted)
            .tool_resource_meta::<ContextProbe, _>(GUIDE_KEY, ReadGuide)
            .build()
    }
}

#[tokio::test]
async fn each_link_serves_its_own_names_to_the_people_its_repository_grants() {
    tokio::time::timeout(BOUND, async {
        let fixture = Fixture::start().await;
        let (member, admin) = (
            fixture.client("member").await,
            fixture.client("admin").await,
        );

        // The member holds a grant on team-a's repository alone: they see team-a's
        // tools under its link, and no name without a link.
        let listed = tools(&member).await;
        assert!(
            listed.contains(&"ledger__team-a__inspect".to_owned()),
            "{listed:?}"
        );
        assert!(
            listed
                .iter()
                .all(|name| !name.starts_with("ledger__") || name.starts_with("ledger__team-a__")),
            "{listed:?}"
        );
        let both = tools(&admin).await;
        assert!(
            both.contains(&"ledger__team-a__inspect".to_owned())
                && both.contains(&"ledger__team-b__inspect".to_owned()),
            "{both:?}"
        );
        assert_eq!(
            templates(&member).await,
            [
                "ledger://team-a/docs/{doc_id}",
                "ledger://team-a/entries/{entry}"
            ]
        );
        // The resources a view of the server lists are each runner's under its link, for
        // exactly the links the caller holds a grant on.
        let listed = resources(&member).await;
        assert!(!listed.is_empty());
        assert!(
            listed.iter().all(|uri| uri.starts_with("ledger://team-a/")),
            "{listed:?}"
        );
        let both = resources(&admin).await;
        let team = |link: &str| -> Vec<String> {
            both.iter()
                .filter_map(|uri| uri.strip_prefix(&format!("ledger://{link}/")))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(team("team-a"), team("team-b"), "{both:?}");
        assert_eq!(
            listed,
            team("team-a")
                .iter()
                .map(|rest| format!("ledger://team-a/{rest}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(both.len(), 2 * listed.len(), "{both:?}");

        // A call reaches its link's runner, which reads the caller's grant on its
        // repository from the forwarded token.
        let inspected = member
            .call_tool(call("ledger__team-a__inspect", json!({})))
            .await
            .unwrap();
        assert_ne!(inspected.is_error, Some(true), "{inspected:?}");
        assert_eq!(
            repository_details(&fixture.team_a),
            [json!({"type": REPOSITORY_DETAIL, "identifier": TEAM_A, "actions": ["write"]})]
        );
        admin
            .call_tool(call("ledger__team-b__inspect", json!({})))
            .await
            .unwrap();
        assert_eq!(
            repository_details(&fixture.team_b),
            [json!({"type": REPOSITORY_DETAIL, "identifier": TEAM_B, "actions": []})]
        );

        // A link the caller holds no grant on, and a name without a link, are tools the
        // server did not declare.
        for refused in [
            "ledger__team-b__inspect",
            "ledger__team-c__inspect",
            "ledger__inspect",
        ] {
            let error = member
                .call_tool(call(refused, json!({})))
                .await
                .unwrap_err()
                .to_string();
            // The refusal names the tool as the caller wrote it.
            assert!(
                error.contains(&format!("You don't have permission to call `{refused}`."))
                    && error.contains("isn't available in this profile"),
                "{refused}: {error}"
            );
        }

        // A runner's resources carry its link after the scheme, and reach it without.
        member
            .call_tool(call(
                "ledger__team-a__open_entry",
                json!({"entry": "first", "close_after_ms": 60_000}),
            ))
            .await
            .unwrap();
        let read = member
            .read_resource(ReadResourceRequestParams::new(
                "ledger://team-a/entries/first",
            ))
            .await
            .unwrap();
        let [ResourceContents::TextResourceContents { uri, .. }] = read.contents.as_slice() else {
            panic!("unexpected contents: {:?}", read.contents);
        };
        assert_eq!(uri, "ledger://team-a/entries/first");
        let refused = member
            .read_resource(ReadResourceRequestParams::new(
                "ledger://team-b/entries/first",
            ))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("read `ledger://team-b/entries/first`")
                && refused.contains("isn't available in this profile"),
            "{refused}"
        );

        // A Task keeps the runner that created it.
        let CallToolResponse::Task(created) = member
            .call_tool_once(call("ledger__team-a__tally", json!({"entries": 3})))
            .await
            .unwrap()
        else {
            panic!("team-a's runner did not create a Task");
        };
        let calls_to_b = fixture.team_b.bearers.snapshot().len();
        let result = loop {
            match member
                .get_task(GetTaskParams::new(&created.task.task_id))
                .await
                .unwrap()
                .task
                .payload
            {
                TaskPayload::Completed { result } => break result,
                TaskPayload::Failed { error } => panic!("the Task failed: {error:?}"),
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        };
        assert_eq!(result["structuredContent"]["entries"], 3);
        assert_eq!(fixture.team_b.bearers.snapshot().len(), calls_to_b);

        // The audit records name each target as its caller wrote it: a runner's tools
        // with their link and its resources under it, never the runner's own names.
        let targets: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT draft ->> 'target' FROM audit.record \
             WHERE draft ->> 'target' LIKE 'veoveo://servers/ledger/%' \
             OR draft ->> 'target' LIKE 'ledger://%'",
        )
        .fetch_all(fixture.db.a.pool())
        .await
        .unwrap();
        for written in [
            "veoveo://servers/ledger/links/team-a/tools/inspect",
            "veoveo://servers/ledger/links/team-b/tools/inspect",
            "veoveo://servers/ledger/links/team-c/tools/inspect",
            "veoveo://servers/ledger/links/team-a/tools/tally",
            "ledger://team-a/entries/first",
            "ledger://team-b/entries/first",
        ] {
            assert!(
                targets.iter().any(|target| target == written),
                "{written}: {targets:?}"
            );
        }
        assert!(
            !targets
                .iter()
                .any(|target| target.starts_with("ledger://entries/")),
            "{targets:?}"
        );
        member.cancel().await.unwrap();
        admin.cancel().await.unwrap();
    })
    .await
    .expect("the test exceeded its bound");
}
