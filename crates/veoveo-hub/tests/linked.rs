//! A linked server against the real Hub binary and SDK fixture. The base branch `dev` of
//! Ledger's synthetic repository is linked: two runners register with their instance
//! tokens, one for the link `team-a` and one for `team-b`, each of a synthetic linked
//! repository. The installation's Lore section grants the local `member` caller `write`
//! on team-a's repository alone, and the `admin` caller a read grant on both. No sandbox,
//! Lore server or application inference is involved; the runners are what the Hub
//! records when it creates them.
#[path = "support/hub.rs"]
mod hub;
#[path = "support/rhai.rs"]
mod metadata;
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

        for client in [&admin, &member] {
            let info = client.peer_info().expect("discovered Hub information");
            assert_eq!(
                info.capabilities.extensions.as_ref().unwrap()[metadata::CONTEXT_KEY],
                rmcp::model::JsonObject::new()
            );
        }

        // Both callers can see and call the same tool on team-a. Only one has the
        // sensitive read permission, and both keep the other extension.
        for (client, may_read_restricted) in [(&admin, true), (&member, false), (&admin, true)] {
            let tools = tool_descriptors(client).await;
            let tool = tools
                .iter()
                .find(|tool| tool.name == "ledger__team-a__context_probe")
                .expect("team-a's context tool is visible");
            let meta = tool.meta.as_ref().expect("tool retains its metadata");
            assert_eq!(
                meta.get(metadata::GUIDE_KEY),
                Some(&json!({"resourceUri": metadata::LINKED_GUIDE}))
            );
            assert_eq!(
                meta.get(metadata::CONTEXT_KEY).cloned(),
                may_read_restricted.then(|| json!({
                    "resourceUri": metadata::LINKED_CONTEXT,
                    "validationTool": metadata::LINKED_VALIDATOR,
                }))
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

            // A different script's context is readable to both callers. Only
            // the admin has its validator's registration permission. The
            // provider advertised both links, so the Hub must filter them.
            let probe = tools
                .iter()
                .find(|tool| tool.name == "ledger__team-a__validator_probe")
                .expect("team-a's validator probe is visible");
            let link = probe
                .meta
                .as_ref()
                .and_then(|meta| meta.get(metadata::CONTEXT_KEY));
            assert_eq!(
                link.cloned(),
                may_read_restricted.then(|| json!({
                    "resourceUri": metadata::LINKED_OPEN_CONTEXT,
                    "validationTool": metadata::LINKED_RESTRICTED_VALIDATOR,
                }))
            );
            assert!(
                tools
                    .iter()
                    .any(|tool| tool.name == metadata::LINKED_VALIDATOR)
            );
            assert_eq!(
                tools
                    .iter()
                    .any(|tool| tool.name == metadata::LINKED_RESTRICTED_VALIDATOR),
                may_read_restricted
            );
            for link in [meta.get(metadata::CONTEXT_KEY), link]
                .into_iter()
                .flatten()
            {
                let validator = link["validationTool"].as_str().unwrap();
                assert!(tools.iter().any(|tool| tool.name == validator));
                let result = client
                    .call_tool(call(validator, json!({"script":"fixture"})))
                    .await
                    .unwrap();
                let result: veoveo_hub_sdk::rhai::ScriptValidation =
                    serde_json::from_value(result.structured_content.unwrap()).unwrap();
                assert!(result.valid);
            }
            let open = client
                .read_resource(ReadResourceRequestParams::new(
                    metadata::LINKED_OPEN_CONTEXT,
                ))
                .await
                .unwrap();
            assert_eq!(open.contents.len(), 1);
        }

        // A metric marker is independently projected through each actual
        // caller-admitted runner, and disappears when evidence is refused.
        for (client, visible) in [(&admin, true), (&member, false), (&admin, true)] {
            let tools = tool_descriptors(client).await;
            for team in ["team-a", "team-b"] {
                let prefix = format!("ledger__{team}__");
                let Some(tool) = tools
                    .iter()
                    .find(|tool| tool.name == format!("{prefix}compute_measure"))
                else {
                    assert!(!visible, "admin reaches both runners");
                    continue;
                };
                let meta = tool.meta.as_ref().unwrap();
                assert_eq!(
                    meta.get(metadata::GUIDE_KEY),
                    Some(&json!({"resourceUri":format!("ledger://{team}/context/guide")}))
                );
                let marker = meta.get(veoveo_hub_sdk::ontology::EXTENSION_ID).cloned();
                assert_eq!(
                    marker,
                    visible.then(|| json!({
                        "revision":1,"role":"metric","runtime":metadata::METRIC_RUNTIME,
                        "definitionTool":format!("{prefix}resolve_definition"),
                        "evidenceTool":format!("{prefix}read_evidence")
                    }))
                );
                if let Some(marker) = marker {
                    for key in ["definitionTool", "evidenceTool"] {
                        assert!(
                            tools
                                .iter()
                                .any(|tool| tool.name == marker[key].as_str().unwrap())
                        );
                        let result = client
                            .call_tool(call(marker[key].as_str().unwrap(), json!({})))
                            .await
                            .unwrap();
                        assert_ne!(result.is_error, Some(true));
                    }
                }
            }
        }

        // Every runner projects its own context and validator names.
        let both = tool_descriptors(&admin).await;
        for team in ["team-a", "team-b"] {
            let tool = both
                .iter()
                .find(|tool| tool.name == format!("ledger__{team}__context_probe"))
                .unwrap();
            assert_eq!(
                tool.meta.as_ref().unwrap().get(metadata::CONTEXT_KEY),
                Some(&json!({
                    "resourceUri": format!("ledger://{team}/context/restricted"),
                    "validationTool": format!("ledger__{team}__validate_context"),
                }))
            );
        }
        for (client, address, expected) in [
            (
                &admin,
                metadata::LINKED_CONTEXT,
                serde_json::to_value(metadata::context()).unwrap(),
            ),
            (&member, metadata::LINKED_GUIDE, json!({"page":"guide"})),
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
            assert_eq!(serde_json::from_str::<Value>(text).unwrap(), expected);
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
        assert!(
            member
                .call_tool(call(
                    metadata::LINKED_RESTRICTED_VALIDATOR,
                    json!({"script":"fixture"}),
                ))
                .await
                .is_err()
        );

        member.cancel().await.unwrap();
        admin.cancel().await.unwrap();
    })
    .await
    .expect("linked tool resource metadata test timed out");
}

#[tokio::test]
async fn ontology_pairs_follow_each_authorized_link_with_fresh_reads() {
    use rmcp::model::CacheScope;
    use std::collections::BTreeMap;
    use veoveo_hub_sdk::ontology::{
        EXTENSION_ID, MIME_TYPE, OntologyCapability, OntologyDescription, OntologyMarker,
        OntologyReadMarker,
    };
    use veoveo_types::{ResourceTemplateUri, ResourceUri};

    tokio::time::timeout(BOUND, async {
        let fixture = Fixture::start_with_provider(true).await;
        let admin = fixture.client("admin").await;
        let member = fixture.client("member").await;
        for client in [&admin, &member] {
            let discovery = client.discover(Default::default()).await.unwrap();
            let extension = &discovery.capabilities.extensions.as_ref().unwrap()[EXTENSION_ID];
            let capability: OntologyCapability =
                serde_json::from_value(Value::Object(extension.clone())).unwrap();
            assert_eq!(
                capability,
                OntologyCapability::new(vec![
                    veoveo_hub_sdk::ontology::OntologyRole::Description,
                    veoveo_hub_sdk::ontology::OntologyRole::Metric,
                    veoveo_hub_sdk::ontology::OntologyRole::Concept,
                    veoveo_hub_sdk::ontology::OntologyRole::Relationships,
                    veoveo_hub_sdk::ontology::OntologyRole::Actions,
                ])
                .unwrap()
            );
        }

        let templates = admin.list_all_resource_templates().await.unwrap();
        let mut pairs = Vec::new();
        for team in ["team-a", "team-b"] {
            let source = templates
                .iter()
                .find(|template| {
                    template.uri_template == format!("ledger://{team}/entries/{{entry}}")
                })
                .expect("authorized record template");
            let marker: OntologyMarker = serde_json::from_value(
                source
                    .meta
                    .as_ref()
                    .unwrap()
                    .get(EXTENSION_ID)
                    .unwrap()
                    .clone(),
            )
            .unwrap();
            let source = ResourceTemplateUri::new(&source.uri_template).unwrap();
            marker.validate(&source).unwrap();
            let shape=marker.shape.as_ref().expect("projected SHACL shape");
            assert_eq!(shape.target_class().as_str(),"https://schema.org/Thing");
            assert_eq!(shape.properties().len(),2);
            let target = templates
                .iter()
                .find(|template| template.uri_template == marker.description_template.as_str())
                .expect("advertised description template");
            assert_eq!(
                target.uri_template,
                format!("ledger://{team}/entries/{{entry}}/description")
            );
            assert_eq!(target.mime_type.as_deref(), Some(MIME_TYPE));
            assert!(
                target
                    .meta
                    .as_ref()
                    .and_then(|meta| meta.get(EXTENSION_ID))
                    .is_none()
            );
            let record = source
                .expand_scalars(&BTreeMap::from([("entry".into(), "first".into())]))
                .unwrap();
            let description = marker.description_uri(&source, &record).unwrap();
            assert_eq!(marker.record_uri(&source, &description).unwrap(), record);
            pairs.push((team, record, description));
        }

        async fn read_description(
            client: &Client,
            team: &str,
            record: &ResourceUri,
            address: &ResourceUri,
        ) {
            let result = client
                .read_resource(ReadResourceRequestParams::new(address.as_str()))
                .await
                .unwrap();
            assert_eq!(result.ttl_ms, Some(0));
            assert_eq!(result.cache_scope, Some(CacheScope::Private));
            let marker: OntologyReadMarker = serde_json::from_value(
                result
                    .meta
                    .as_ref()
                    .unwrap()
                    .get(EXTENSION_ID)
                    .unwrap()
                    .clone(),
            )
            .unwrap();
            assert_eq!(marker, OntologyReadMarker::new());
            let [
                ResourceContents::TextResourceContents {
                    uri,
                    mime_type,
                    text,
                    ..
                },
            ] = result.contents.as_slice()
            else {
                panic!("expected one description");
            };
            assert_eq!(uri, address.as_str());
            assert_eq!(mime_type.as_deref(), Some(MIME_TYPE));
            let node: OntologyDescription = serde_json::from_str(text).unwrap();
            node.check_subject(record).unwrap();
            assert_eq!(
                serde_json::to_value(node).unwrap(),
                json!({
                    "@id":record.as_str(),
                    "@type":["https://schema.org/Thing"],
                    "https://schema.org/hasPart":[{
                        "@id":"archive://records/part",
                        "@type":["https://schema.org/Thing"]
                    }],
                    "@reverse":{"https://schema.org/hasPart":[{
                        "@id":format!("ledger://{team}/entries/related"),
                        "@type":["https://schema.org/Thing"],
                        "http://purl.org/dc/terms/isReferencedBy":[{
                            "@id":format!("ledger://{team}/entries/evidence")
                        }]
                    }]}
                })
            );
        }

        for (team, record, description) in &pairs {
            let ordinary = admin
                .read_resource(ReadResourceRequestParams::new(record.as_str()))
                .await
                .unwrap();
            assert!(
                ordinary
                    .meta
                    .as_ref()
                    .and_then(|meta| meta.get(EXTENSION_ID))
                    .is_none()
            );
            let [ResourceContents::TextResourceContents { uri, text, .. }] =
                ordinary.contents.as_slice()
            else {
                panic!("expected one ordinary record");
            };
            assert_eq!(uri, record.as_str());
            assert_eq!(
                serde_json::from_str::<Value>(text).unwrap(),
                json!({"page":"first"})
            );
            read_description(&admin, team, record, description).await;
        }

        // Both readers return the synthetic selection through the actual SDK
        // routes. The Hub must use the caller's selected runner even if a
        // caller supplies conflicting projection metadata, and remove denied
        // action targets from the discovery marker and the result.
        for (client,team,restricted) in [(&admin,"team-a",true),(&admin,"team-b",true),(&member,"team-a",false)]{
            use veoveo_hub_sdk::ontology::{ActionResults,OntologyActionsLink};
            let name=format!("ledger__{team}__eligible_actions");
            let tools=tool_descriptors(client).await;
            let tool=tools.iter().find(|tool|tool.name==name).unwrap();
            let marker:OntologyActionsLink=serde_json::from_value(tool.meta.as_ref().unwrap().get(EXTENSION_ID).unwrap().clone()).unwrap();
            assert_eq!(marker.bindings.len(),if restricted{2}else{1});
            for binding in &marker.bindings{assert!(tools.iter().any(|tool|tool.name==binding.target_tool.as_str()));}
            let selection=json!({"subject":format!("ledger://{team}/context/open"),"revision":"fixture-revision","point":"fixture-point"});
            let mut request=call(&name,selection.clone());
            let mut meta=rmcp::model::RequestMetaObject::new();meta.insert(veoveo_hub_sdk::hub::HUB_META_KEY.to_owned(),json!({"link":"forged"}));request.meta=Some(meta);
            let reply=client.call_tool(request).await.unwrap();
            assert_ne!(reply.is_error,Some(true));
            let structured=reply.structured_content.as_ref().unwrap();
            let actions:ActionResults=serde_json::from_value(structured.clone()).unwrap();
            assert_eq!(actions.choices.len(),marker.bindings.len());
            for choice in actions.choices{
                assert!(marker.bindings.contains(&choice.binding));
                assert_eq!(json!(choice.selection),selection);
            }
            let rmcp::model::ContentBlock::Text(mirror)=&reply.content[0]else{panic!("expected JSON text mirror")};
            assert_eq!(serde_json::from_str::<Value>(&mirror.text).unwrap(),*structured);
        }
        let wrong_runner=admin.call_tool(call("ledger__team-a__eligible_actions",json!({"subject":"ledger://team-b/context/open"}))).await;
        assert!(wrong_runner.is_err()||wrong_runner.unwrap().is_error==Some(true));

        // A member reaches team-a's ordinary documents, but the sensitive entry
        // policy denies both paired templates and direct reads of cached addresses.
        let listed = member.list_all_resource_templates().await.unwrap();
        assert!(
            listed
                .iter()
                .any(|template| template.uri_template == "ledger://team-a/docs/{doc_id}")
        );
        assert!(
            listed
                .iter()
                .filter(|template| template.uri_template.starts_with("ledger://"))
                .all(|template| {
                    !template.uri_template.contains("/entries/")
                        && template
                            .meta
                            .as_ref()
                            .and_then(|meta| meta.get(EXTENSION_ID))
                            .is_none()
                })
        );
        for (_, record, description) in &pairs {
            for address in [record, description] {
                assert!(
                    member
                        .read_resource(ReadResourceRequestParams::new(address.as_str()))
                        .await
                        .is_err()
                );
            }
        }

        for (team, record, description) in &pairs {
            let served = if *team == "team-a" {
                &fixture.team_a
            } else {
                &fixture.team_b
            };
            let calls_before = served.bearers.snapshot().len();
            read_description(&admin, team, record, description).await;
            assert!(
                served.bearers.snapshot().len() > calls_before,
                "fresh read did not reach its runner"
            );
        }
        member.cancel().await.unwrap();
        admin.cancel().await.unwrap();
    })
    .await
    .expect("linked ontology description test timed out");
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
