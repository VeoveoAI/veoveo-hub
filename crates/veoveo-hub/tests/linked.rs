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
#[path = "support/semantic_relay.rs"]
mod semantic_relay;
#[path = "support/servers.rs"]
mod servers;

use std::time::Duration;

use hub::Hub;
use rmcp::{
    RoleClient,
    model::{
        CallToolRequestParams, CallToolResponse, ClientConfig, ClientRequest, GetTaskParams,
        ListResourceTemplatesRequest, ListResourcesRequest, ListToolsRequest,
        PaginatedRequestParams, ReadResourceRequestParams, ResourceContents, ServerResult,
        TaskPayload,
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
                // Synthetic Factory input. The runner serves a different revision
                // from its parent and the two links carry independent revisions.
                sqlx::query_file!(
                    "src/factory/record/applied.sql",
                    instance.deployment.as_uuid(),
                    "c".repeat(64),
                    linked.repeat(2),
                    None::<&str>,
                    None::<uuid::Uuid>
                )
                .execute(db.a.pool())
                .await
                .unwrap();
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

async fn serve_relay(fixture: &Fixture) -> Served {
    use veoveo_hub_sdk::hosting::{DomainServer, Hosted, ServerCalls};
    servers::serve(
        &fixture.hub,
        &fixture.http,
        "relay",
        semantic_relay::Relay::routes().authorization(),
        async |registration, metadata, key| {
            let calls = ServerCalls::discover(registration, metadata, key, fixture.http.clone())
                .await
                .unwrap();
            hosted::<semantic_relay::Relay>(registration, &fixture.http)
                .calls(calls)
                .handler(|| Hosted::new(semantic_relay::Relay))
                .build()
        },
    )
    .await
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

/// Fresh template pages on the existing client. Its convenience list method
/// may legitimately reuse a private catalogue response until TTL or notification.
async fn template_descriptors(client: &Client) -> Vec<rmcp::model::ResourceTemplate> {
    let mut params = None;
    let mut templates = Vec::new();
    let mut cursors = std::collections::BTreeSet::new();
    for _ in 0..32 {
        let ServerResult::ListResourceTemplatesResult(listed) = client
            .send_request(ClientRequest::ListResourceTemplatesRequest(
                ListResourceTemplatesRequest {
                    method: Default::default(),
                    params,
                    extensions: Default::default(),
                },
            ))
            .await
            .unwrap()
        else {
            panic!("resources/templates/list returned another result");
        };
        assert_eq!(listed.ttl_ms, Some(veoveo_hub_sdk::PRIVATE_CATALOG_TTL_MS));
        assert_eq!(listed.cache_scope, Some(rmcp::model::CacheScope::Private));
        templates.extend(listed.resource_templates);
        let Some(cursor) = listed.next_cursor else {
            return templates;
        };
        assert!(cursors.insert(cursor.clone()), "repeated template cursor");
        params = Some(PaginatedRequestParams::default().with_cursor(Some(cursor)));
    }
    panic!("fixture exceeded template page bound");
}

/// The resource templates the Hub lists to `client` now.
async fn templates(client: &Client) -> Vec<String> {
    template_descriptors(client)
        .await
        .into_iter()
        .map(|template| template.uri_template)
        .filter(|template| template.starts_with("ledger://"))
        .collect()
}

fn expected_entry_description(team: &str, record: &str) -> Value {
    json!({
        "@id":record,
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
                    veoveo_hub_sdk::ontology::OntologyRole::Definitions,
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
                expected_entry_description(team, record.as_str())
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

fn assert_refusal(
    error: rmcp::service::ServiceError,
    operation: &str,
    target: &str,
    reachable: bool,
) {
    let rmcp::service::ServiceError::McpError(error) = error else {
        panic!("expected a Hub refusal for {operation} {target}, got {error:?}");
    };
    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_REQUEST);
    assert!(
        error.data.is_none(),
        "refusal must not expose resource data"
    );
    let detail = if reachable {
        "Your roles don't grant the permission this requires."
    } else {
        "It isn't available in this profile."
    };
    assert_eq!(
        error.message,
        format!("You don't have permission to {operation} `{target}`. {detail}")
    );
}

fn reduced_grants(original: &Value) -> (Value, Value) {
    let mut reduced = original.clone();
    let risks = reduced["authorization"]["roles"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|role| role["name"] == "admin")
        .unwrap()["risks"]
        .as_array_mut()
        .unwrap();
    let count = risks.len();
    risks.retain(|risk| risk != "sensitive");
    assert_eq!(risks.len() + 1, count);

    let mut unlinked = original.clone();
    let assignments = unlinked["lore"]["assignments"].as_array_mut().unwrap();
    let count = assignments.len();
    assignments.retain(|assignment| {
        assignment["repository"] != TEAM_A || assignment["actions"] != json!([])
    });
    assert_eq!(assignments.len() + 1, count);

    (reduced, unlinked)
}

/// Keep the original discovery references through publication. Every use is a
/// normal MCP request authenticated by the same client, including the retries.
#[tokio::test]
async fn cached_semantic_roles_follow_live_policy_and_link_assignments() {
    use std::collections::BTreeMap;

    use rmcp::model::{CacheScope, ResourceTemplate, Tool};
    use veoveo_hub_sdk::{
        ontology::{
            ActionResults, ActionSelection, EXTENSION_ID, MIME_TYPE, OntologyActionsLink,
            OntologyDescription, OntologyMarker, OntologyMetricLink, OntologyReadMarker,
        },
        rhai::{RhaiToolLink, ScriptValidation},
    };
    use veoveo_types::{ResourceTemplateUri, ResourceUri};

    struct Cached {
        team: &'static str,
        context: RhaiToolLink,
        validator: RhaiToolLink,
        guide: ResourceUri,
        metric: OntologyMetricLink,
        actions: OntologyActionsLink,
        reader: String,
        selection: ActionSelection,
        source: ResourceTemplateUri,
        pair: OntologyMarker,
        record: ResourceUri,
        description: ResourceUri,
    }

    fn listed_tool<'a>(tools: &'a [Tool], team: &str, route: &str) -> Option<&'a Tool> {
        let name = format!("ledger__{team}__{route}");
        tools.iter().find(|tool| tool.name == name)
    }

    fn marker<'a>(tool: &'a Tool, key: &str) -> Option<&'a Value> {
        tool.meta.as_ref()?.get(key)
    }

    fn cache(team: &'static str, tools: &[Tool], templates: &[ResourceTemplate]) -> Cached {
        let tool = |route| listed_tool(tools, team, route).unwrap();
        let context: RhaiToolLink = serde_json::from_value(
            marker(tool("context_probe"), metadata::CONTEXT_KEY)
                .unwrap()
                .clone(),
        )
        .unwrap();
        let validator: RhaiToolLink = serde_json::from_value(
            marker(tool("validator_probe"), metadata::CONTEXT_KEY)
                .unwrap()
                .clone(),
        )
        .unwrap();
        let guide = serde_json::from_value(
            marker(tool("context_probe"), metadata::GUIDE_KEY).unwrap()["resourceUri"].clone(),
        )
        .unwrap();
        let metric = serde_json::from_value(
            marker(tool("compute_measure"), EXTENSION_ID)
                .unwrap()
                .clone(),
        )
        .unwrap();
        let actions = serde_json::from_value(
            marker(tool("eligible_actions"), EXTENSION_ID)
                .unwrap()
                .clone(),
        )
        .unwrap();
        let source = templates
            .iter()
            .find(|template| template.uri_template == format!("ledger://{team}/entries/{{entry}}"))
            .unwrap();
        let pair: OntologyMarker = serde_json::from_value(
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
        let record = source
            .expand_scalars(&BTreeMap::from([("entry".into(), "first".into())]))
            .unwrap();
        let description = pair.description_uri(&source, &record).unwrap();
        let selection = serde_json::from_value(json!({
            "subject": validator.resource_uri,
            "revision": "fixture-revision",
            "point": "fixture-point",
        }))
        .unwrap();
        Cached {
            team,
            context,
            validator,
            guide,
            metric,
            actions,
            reader: tool("eligible_actions").name.to_string(),
            selection,
            source,
            pair,
            record,
            description,
        }
    }

    impl Cached {
        fn current_actions(&self, sensitive: bool) -> OntologyActionsLink {
            OntologyActionsLink::new(
                self.actions
                    .bindings
                    .iter()
                    .filter(|binding| sensitive || binding.target_tool != self.metric.evidence_tool)
                    .cloned()
                    .collect(),
            )
        }

        async fn check_reads(&self, client: &Client, reachable: bool, sensitive: bool) {
            for (address, allowed) in [
                (&self.context.resource_uri, sensitive),
                (&self.validator.resource_uri, reachable),
                (&self.guide, reachable),
                (&self.record, sensitive),
                (&self.description, sensitive),
            ] {
                let reply = client
                    .read_resource(ReadResourceRequestParams::new(address.as_str()))
                    .await;
                if !allowed {
                    assert_refusal(reply.unwrap_err(), "read", address.as_str(), reachable);
                    continue;
                }
                let result = reply.unwrap();
                let [
                    ResourceContents::TextResourceContents {
                        uri,
                        mime_type,
                        text,
                        ..
                    },
                ] = result.contents.as_slice()
                else {
                    panic!("expected one typed resource");
                };
                assert_eq!(uri, address.as_str());
                if address == &self.description {
                    assert_eq!(result.ttl_ms, Some(0));
                    assert_eq!(result.cache_scope, Some(CacheScope::Private));
                    assert_eq!(mime_type.as_deref(), Some(MIME_TYPE));
                    let read: OntologyReadMarker = serde_json::from_value(
                        result.meta.unwrap().get(EXTENSION_ID).unwrap().clone(),
                    )
                    .unwrap();
                    assert_eq!(read, OntologyReadMarker::new());
                    let node: OntologyDescription = serde_json::from_str(text).unwrap();
                    assert_eq!(
                        self.pair.record_uri(&self.source, address).unwrap(),
                        self.record
                    );
                    node.check_subject(&self.record).unwrap();
                    assert_eq!(
                        serde_json::to_value(node).unwrap(),
                        expected_entry_description(self.team, self.record.as_str())
                    );
                } else if address == &self.record {
                    assert_eq!(result.ttl_ms, Some(0));
                    assert_eq!(result.cache_scope, Some(CacheScope::Private));
                    assert_eq!(mime_type.as_deref(), Some("application/json"));
                    assert!(
                        result
                            .meta
                            .as_ref()
                            .and_then(|meta| meta.get(EXTENSION_ID))
                            .is_none()
                    );
                    assert_eq!(
                        serde_json::from_str::<Value>(text).unwrap(),
                        json!({"page":"first"})
                    );
                } else {
                    let expected = if address == &self.guide {
                        json!({"page":"guide"})
                    } else {
                        serde_json::to_value(metadata::context()).unwrap()
                    };
                    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), expected);
                }
            }

            // Both Rhai declarations have a differently restricted companion.
            for (name, allowed) in [
                (&self.context.validation_tool, reachable),
                (&self.validator.validation_tool, sensitive),
            ] {
                let result = client
                    .call_tool(call(name.as_str(), json!({"script":"fixture"})))
                    .await;
                if allowed {
                    let validation: ScriptValidation =
                        serde_json::from_value(result.unwrap().structured_content.unwrap())
                            .unwrap();
                    assert!(validation.valid);
                } else {
                    assert_refusal(result.unwrap_err(), "call", name.as_str(), reachable);
                }
            }

            for (name, allowed, page) in [
                (&self.metric.definition_tool, reachable, "definition"),
                (&self.metric.evidence_tool, sensitive, "evidence"),
            ] {
                let result = client.call_tool(call(name.as_str(), json!({}))).await;
                if allowed {
                    assert_eq!(
                        result.unwrap().structured_content.unwrap(),
                        json!({"page":page})
                    );
                } else {
                    assert_refusal(result.unwrap_err(), "call", name.as_str(), reachable);
                }
            }

            // The cached action reader may return fewer choices after a grant
            // change. Its returned binding and selection must be the exact
            // originally advertised choices still available under this runner.
            let reply = client
                .call_tool(call(&self.reader, json!(self.selection)))
                .await;
            if !reachable {
                assert_refusal(reply.unwrap_err(), "call", &self.reader, false);
                return;
            }
            let actions: ActionResults =
                serde_json::from_value(reply.unwrap().structured_content.unwrap()).unwrap();
            let expected = self.current_actions(sensitive);
            assert_eq!(actions.choices.len(), expected.bindings.len());
            for choice in &actions.choices {
                assert_eq!(choice.selection, self.selection);
            }
            for binding in &expected.bindings {
                assert_eq!(
                    actions
                        .choices
                        .iter()
                        .filter(|choice| &choice.binding == binding)
                        .count(),
                    1
                );
            }
        }

        fn check_listing(
            &self,
            tools: &[Tool],
            templates: &[ResourceTemplate],
            reachable: bool,
            sensitive: bool,
        ) {
            if !reachable {
                let prefix = format!("ledger__{}__", self.team);
                assert!(tools.iter().all(|tool| !tool.name.starts_with(&prefix)));
                let prefix = format!("ledger://{}/", self.team);
                assert!(
                    templates
                        .iter()
                        .all(|template| !template.uri_template.starts_with(&prefix))
                );
                return;
            }
            let tool = |route| listed_tool(tools, self.team, route).unwrap();
            for (name, key, expected) in [
                ("context_probe", metadata::CONTEXT_KEY, json!(self.context)),
                (
                    "validator_probe",
                    metadata::CONTEXT_KEY,
                    json!(self.validator),
                ),
                ("compute_measure", EXTENSION_ID, json!(self.metric)),
            ] {
                assert_eq!(
                    marker(tool(name), key),
                    sensitive.then_some(&expected),
                    "{name} role marker"
                );
            }
            assert_eq!(
                marker(tool("context_probe"), metadata::GUIDE_KEY),
                Some(&json!({"resourceUri":self.guide}))
            );
            assert_eq!(
                marker(tool("eligible_actions"), EXTENSION_ID),
                Some(&json!(self.current_actions(sensitive)))
            );
            for name in ["restricted_validate", "read_evidence"] {
                assert_eq!(listed_tool(tools, self.team, name).is_some(), sensitive);
            }
            let record = templates
                .iter()
                .find(|item| item.uri_template == self.source.as_str());
            let description = templates
                .iter()
                .find(|item| item.uri_template == self.pair.description_template.as_str());
            assert_eq!(record.is_some(), sensitive);
            assert_eq!(description.is_some(), sensitive);
            let entry_prefix = format!("ledger://{}/entries/", self.team);
            assert_eq!(
                templates
                    .iter()
                    .filter(|item| item.uri_template.starts_with(&entry_prefix))
                    .count(),
                if sensitive { 2 } else { 0 }
            );
            if let (Some(record), Some(description)) = (record, description) {
                assert_eq!(
                    record.meta.as_ref().unwrap().get(EXTENSION_ID),
                    Some(&json!(self.pair))
                );
                assert_eq!(description.mime_type.as_deref(), Some(MIME_TYPE));
                assert!(
                    description
                        .meta
                        .as_ref()
                        .and_then(|meta| meta.get(EXTENSION_ID))
                        .is_none()
                );
                assert_eq!(
                    self.pair
                        .description_uri(&self.source, &self.record)
                        .unwrap(),
                    self.description
                );
            } else {
                let runner_prefix = format!("ledger://{}/", self.team);
                assert!(
                    templates
                        .iter()
                        .filter(|item| item.uri_template.starts_with(&runner_prefix))
                        .all(|item| item
                            .meta
                            .as_ref()
                            .and_then(|meta| meta.get(EXTENSION_ID))
                            .is_none())
                );
            }
            assert!(
                templates
                    .iter()
                    .any(|item| item.uri_template
                        == format!("ledger://{}/docs/{{doc_id}}", self.team))
            );
        }
    }

    tokio::time::timeout(BOUND, async {
        let fixture = Fixture::start_with_provider(true).await;
        let client = fixture.client("admin").await;
        let initial_tools = tool_descriptors(&client).await;
        // Warm the ordinary client's advertised private catalogue cache,
        // then obtain the independent wire descriptors for the retained references.
        let mut initial_client_templates = client.list_all_resource_templates().await.unwrap();
        let mut initial_templates = template_descriptors(&client).await;
        initial_client_templates.sort_by(|left, right| left.uri_template.cmp(&right.uri_template));
        initial_templates.sort_by(|left, right| left.uri_template.cmp(&right.uri_template));
        assert_eq!(initial_client_templates, initial_templates);
        let cached =
            ["team-a", "team-b"].map(|team| cache(team, &initial_tools, &initial_templates));
        for refs in &cached {
            assert_eq!(refs.actions.bindings.len(), 2);
            refs.check_reads(&client, true, true).await;
        }

        let original = fixture.hub.control_plane().await;
        let (reduced, unlinked) = reduced_grants(&original);

        for (phase, plane, grants) in [
            (
                "sensitive read removed",
                &reduced,
                [(true, false), (true, false)],
            ),
            (
                "sensitive read restored",
                &original,
                [(true, true), (true, true)],
            ),
            (
                "team-a assignment removed",
                &unlinked,
                [(false, false), (true, true)],
            ),
            (
                "team-a assignment restored",
                &original,
                [(true, true), (true, true)],
            ),
        ] {
            fixture.hub.publish_control_plane(plane).await;
            for (refs, (reachable, sensitive)) in cached.iter().zip(grants) {
                // Exercise the original links before any client rediscovery.
                refs.check_reads(&client, reachable, sensitive).await;
            }
            let listed = tool_descriptors(&client).await;
            let templates = template_descriptors(&client).await;
            if phase == "sensitive read removed" {
                // This test does not open a downstream subscriptions/listen.
                // The cached convenience method may still show the previous
                // private listing, or already have refreshed if its TTL elapsed.
                // Record the observation, never base authorization assertions on it.
                let start = std::time::Instant::now();
                let client_templates = client.list_all_resource_templates().await.unwrap();
                let restricted_count = |items: &[ResourceTemplate]| {
                    items.iter().filter(|item| item.uri_template.contains("/entries/")).count()
                };
                eprintln!(
                    "private-template-cache observation client_pair_templates={} wire_pair_templates={} lookup_ms={} ttl_ms={}",
                    restricted_count(&client_templates),
                    restricted_count(&templates),
                    start.elapsed().as_millis(),
                    veoveo_hub_sdk::PRIVATE_CATALOG_TTL_MS
                );
            }
            let resources = resources(&client).await;
            for (refs, (reachable, sensitive)) in cached.iter().zip(grants) {
                refs.check_listing(&listed, &templates, reachable, sensitive);
                for (uri, allowed) in [
                    (&refs.context.resource_uri, sensitive),
                    (&refs.validator.resource_uri, reachable),
                    (&refs.guide, reachable),
                ] {
                    assert_eq!(
                        resources.iter().any(|listed| listed == uri.as_str()),
                        allowed
                    );
                }
            }
            eprintln!("cached linked semantic roles: {phase}");
        }
        assert_eq!(
            repository_details(&fixture.team_a),
            [json!({"type": REPOSITORY_DETAIL, "identifier": TEAM_A, "actions": []})]
        );
        assert_eq!(
            repository_details(&fixture.team_b),
            [json!({"type": REPOSITORY_DETAIL, "identifier": TEAM_B, "actions": []})]
        );
        client.cancel().await.unwrap();
    })
    .await
    .expect("live linked semantic grants test timed out");
}

/// The relay is an ordinary hosted server with a declared use. Its SDK obtains
/// a new caller-bound delegation from each forwarded request; neither the
/// client nor the fixture manufactures a token or changes the selected runner.
#[tokio::test]
async fn delegated_cached_rhai_roles_follow_current_grants() {
    use veoveo_hub_sdk::{
        HubInternalTokenVerifier,
        rhai::{RhaiContext, RhaiToolLink, ScriptValidation},
    };

    tokio::time::timeout(BOUND, async {
        let fixture = Fixture::start_with_provider(true).await;
        let _relay=serve_relay(&fixture).await;
        let client = fixture.client("admin").await;
        let listed = tool_descriptors(&client).await;
        let cached = ["team-a", "team-b"].map(|team| {
            ["context_probe", "validator_probe"].map(|route| {
                let tool = listed.iter().find(|tool|
                    tool.name == format!("ledger__{team}__{route}")
                ).unwrap();
                serde_json::from_value::<RhaiToolLink>(
                    tool.meta.as_ref().unwrap().get(metadata::CONTEXT_KEY).unwrap().clone()
                ).unwrap()
            })
        });

        async fn read_or_validate(
            client: &Client,
            refs: &[RhaiToolLink; 2],
            reachable: bool,
            sensitive: bool,
        ) {
            for (link, read_allowed, validate_allowed) in [
                (&refs[0], sensitive, reachable),
                (&refs[1], reachable, sensitive),
            ] {
                let read = client.call_tool(call("relay__read_context", json!({
                    "uri":link.resource_uri
                }))).await;
                if read_allowed {
                    let context: RhaiContext =
                        serde_json::from_value(read.unwrap().structured_content.unwrap()).unwrap();
                    assert_eq!(context, metadata::context());
                } else {
                    assert_refusal(read.unwrap_err(), "read", link.resource_uri.as_str(), reachable);
                }
                let validation = client.call_tool(call("relay__validate_context", json!({
                    "validator": link.validation_tool
                }))).await;
                if validate_allowed {
                    let validation: ScriptValidation = serde_json::from_value(
                        validation.unwrap().structured_content.unwrap()
                    ).unwrap();
                    assert!(validation.valid);
                } else {
                    assert_refusal(validation.unwrap_err(), "call", link.validation_tool.as_str(), reachable);
                }
            }
        }

        let original = fixture.hub.control_plane().await;
        let (reduced, unlinked) = reduced_grants(&original);
        for (phase, plane, grants) in [
            ("initial grants", &original, [(true, true), (true, true)]),
            ("sensitive read removed", &reduced, [(true, false), (true, false)]),
            ("sensitive read restored", &original, [(true, true), (true, true)]),
            ("team-a assignment removed", &unlinked, [(false, false), (true, true)]),
            ("team-a assignment restored", &original, [(true, true), (true, true)]),
        ] {
            if phase != "initial grants" {
                fixture.hub.publish_control_plane(plane).await;
            }
            for ((refs, (reachable, sensitive)), (served, repository)) in
                cached.iter().zip(grants).zip([(&fixture.team_a, TEAM_A), (&fixture.team_b, TEAM_B)])
            {
                let before = served.bearers.snapshot().len();
                // Original references, without any client rediscovery. The
                // permission and runner grant guard the actual downstream call.
                read_or_validate(&client, refs, reachable, sensitive).await;
                if reachable {
                    let requests = served.bearers.snapshot();
                    let verifier = HubInternalTokenVerifier::from_access_tokens(
                        served.registration.access_tokens(), served.metadata.slug().clone(),
                    ).unwrap();
                    assert!(requests[before..].iter().any(|token| {
                        let Ok(identity) = verifier.verify(token) else {
                            return false;
                        };
                        identity.acting_server().is_some_and(|slug| slug.as_str() == "relay")
                            && identity.client.as_str() == "acceptance-admin"
                            && identity.repository_grant().is_some_and(|grant|
                                grant.repository.as_str() == repository && grant.actions.is_empty()
                            )
                            && identity.permissions.iter().all(|permission|
                                permission.as_str() == "ledger.context.read"
                            )
                            && identity.permissions.is_empty() != sensitive
                    }), "the permitted operation did not reach its linked runner for the original caller through Relay");
                }
            }
            eprintln!("delegated linked Rhai roles: {phase}");
        }
        client.cancel().await.unwrap();
    })
    .await
    .expect("delegated linked grant test timed out");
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

/// The same open MCP connections see independent grants. Only the applied
/// linked repository can supply provenance, even for a cached descriptor.
#[tokio::test]
async fn multiple_declared_roots_follow_the_linked_readers_live_grant() {
    use veoveo_hub_sdk::publication::source as declared;
    async fn check(client: &Client, expected: &[&str]) {
        let mut roots = Vec::new();
        for item in client.list_all_resources().await.unwrap() {
            for entry in [
                declared::<metadata::Glossary>(&item)
                    .unwrap()
                    .map(|(s, p)| (s, p.0)),
                declared::<metadata::Benchmarks>(&item)
                    .unwrap()
                    .map(|(s, p)| (s, p.0)),
            ] {
                if let Some((source, root)) = entry {
                    assert_eq!(source.branch, BASE);
                    assert_eq!(source.server.as_str(), "ledger");
                    assert_eq!(source.revision, source.repository.as_str().repeat(2));
                    roots.push((source.repository.to_string(), root));
                }
            }
        }
        roots.sort();
        let wanted = expected
            .iter()
            .flat_map(|id| {
                ["lab/benchmarks", "logistics/glossary", "records/concepts"]
                    .map(|root| (id.to_string(), root.to_owned()))
            })
            .collect::<Vec<_>>();
        let relayed = client
            .call_tool(call("relay__list_sources", json!({})))
            .await
            .unwrap();
        assert_eq!(
            relayed.structured_content,
            Some(json!({"repositories":expected})),
            "{relayed:?}"
        );
        assert_eq!(roots, wanted);
    }
    tokio::time::timeout(BOUND, async {
        let fixture = Fixture::start_with_provider(true).await;
        let _relay = serve_relay(&fixture).await;
        let member = fixture.client("member").await;
        let admin = fixture.client("admin").await;
        check(&member, &[TEAM_A]).await;
        check(&admin, &[TEAM_A, TEAM_B]).await;
        let plane = fixture.hub.control_plane().await;
        let (_, unlinked) = reduced_grants(&plane);
        fixture.hub.publish_control_plane(&unlinked).await;
        check(&admin, &[TEAM_B]).await;
        check(&member, &[TEAM_A]).await;
        fixture.hub.publish_control_plane(&plane).await;
        check(&admin, &[TEAM_A, TEAM_B]).await;

        // A linked update can replace the applied files without changing the
        // provider's registration or the resource list it advertises.
        let (source, _) = member
            .list_all_resources()
            .await
            .unwrap()
            .iter()
            .find_map(|item| declared::<metadata::Glossary>(item).unwrap())
            .unwrap();
        let updated = "d".repeat(64);
        sqlx::query_file!(
            "src/factory/record/applied.sql",
            source.deployment.as_uuid(),
            "c".repeat(64),
            updated.as_str(),
            None::<&str>,
            None::<uuid::Uuid>
        )
        .execute(fixture.db.a.pool())
        .await
        .unwrap();
        let latest = member
            .list_all_resources()
            .await
            .unwrap()
            .iter()
            .filter_map(|item| declared::<metadata::Glossary>(item).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(latest.len(), 2);
        assert!(latest.iter().all(|(source, _)| source.revision == updated));
    })
    .await
    .unwrap();
}
