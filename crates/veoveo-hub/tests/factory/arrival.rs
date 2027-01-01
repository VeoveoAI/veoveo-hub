//! Registration and withdrawal across Factory launches and native restarts.
use super::*;
use rmcp::model::{
    CallToolRequestParams, ClientRequest, ErrorCode, ListToolsRequest, ServerResult,
};
use rmcp::service::ServiceError;

fn link(name: &str, digit: char) -> factory::Link {
    factory::Link {
        name: veoveo_hub_sdk::hub::LinkName::parse(name).unwrap(),
        repository: digit.to_string().repeat(32),
        tracked: factory::TrackedBranch {
            id: digit.to_string().repeat(32),
            name: BASE.into(),
        },
    }
}

async fn apply(fixture: &Fixture, link: Option<&factory::Link>, revision: char) {
    let prepared = fixture.prepared("FROM a", None);
    if let Some(link) = link {
        // A content push changes neither the parent program nor its other runner.
        fixture
            .factory
            .apply_runner(
                REPOSITORY,
                &branch_name(BASE),
                push('c', "alice"),
                prepared,
                factory::RunnerPush {
                    link: link.clone(),
                    linked: push(revision, "alice"),
                    prepared: factory::LinkedPrepared::default(),
                    own: factory::OwnTree {
                        digest: "a".repeat(64),
                        entries: vec!["openshell".into()],
                    },
                },
            )
            .await
            .unwrap();
    } else {
        fixture
            .apply(BASE, push(revision, "alice"), prepared)
            .await
            .unwrap();
    }
}

async fn status(fixture: &Fixture, link: Option<&factory::Link>) -> InstanceStatus {
    match link {
        Some(link) => fixture
            .factory
            .runner_status(REPOSITORY, &branch_name(BASE), &link.name, Duration::ZERO)
            .await
            .unwrap()
            .unwrap(),
        None => fixture.status(BASE).await.unwrap(),
    }
}

async fn register(fixture: &Fixture, hub: &hub::Hub, deployment: DeploymentId) -> servers::Served {
    let http = reqwest::Client::new();
    let server = servers::serve_instance(
        hub,
        &http,
        "ledger",
        ledger::authorization().unwrap(),
        &fixture.instance(deployment),
        async |registration, _, _| {
            servers::hosted::<LedgerDomain>(registration, &http)
                .handler(|| ledger::hosted(LedgerTasks::default()))
                .build()
        },
    )
    .await;
    let port = server.metadata.registration.endpoint.url().port().unwrap();
    fixture
        .gateway
        .forward_port(port, ([127, 0, 0, 1], port).into());
    server
}

async fn check(fixture: &Fixture, target: Option<&factory::Link>, revision: char, live: bool) {
    let observed = status(fixture, target).await;
    let inventory = fixture.factory.inventory().await.unwrap();
    let entry = inventory
        .iter()
        .find(|row| row.status.deployment == observed.deployment)
        .unwrap();
    assert_eq!(entry.status, observed);
    assert_eq!(entry.served_at.is_some(), live);
    assert_eq!(observed.sandbox.unwrap().phase, Phase::Ready);
    let program = if target.is_some() { 'c' } else { revision };
    assert_eq!(observed.applied_revision, Some(revision_of(program)));
    assert_eq!(
        observed.serving_revision,
        live.then(|| revision_of(program))
    );
    if let Some(link) = target {
        let runner = observed.runner.unwrap();
        assert_eq!(runner.link, link.name);
        assert_eq!(runner.linked_revision, Some(revision_of(revision)));
        assert_eq!(
            runner.serving_linked_revision,
            live.then(|| revision_of(revision))
        );
    }
}

async fn exercise(target: Option<factory::Link>) {
    let _ = veoveo_hub_sdk::tls::install();
    let fixture = Fixture::start(json!(null)).await;
    fixture.gateway.ready_on_start();
    let directory = tempfile::tempdir().unwrap();
    let sibling = link("second", 'b');
    let target = target.as_ref();
    let hub = factory_hub_with(&fixture, directory.path(), |config| {
        let Some(first) = target else { return };
        let source = &mut config["lore"];
        for runner in [first, &sibling] {
            let mut repo = source["repositories"][0].clone();
            repo["id"] = json!(runner.repository);
            repo["title"] = json!(runner.name);
            source["repositories"].as_array_mut().unwrap().push(repo);
            let mut grant = source["assignments"][0].clone();
            grant["repository"] = json!(runner.repository);
            source["assignments"].as_array_mut().unwrap().push(grant);
        }
    })
    .await;
    if target.is_some() {
        apply(&fixture, Some(&sibling), '4').await;
        register(
            &fixture,
            &hub,
            status(&fixture, Some(&sibling)).await.deployment,
        )
        .await;
        check(&fixture, Some(&sibling), '4', true).await;
    }
    apply(&fixture, target, '1').await;
    let deployment = status(&fixture, target).await.deployment;
    register(&fixture, &hub, deployment).await;
    check(&fixture, target, '1', true).await;

    let token = hub
        .access_token(&reqwest::Client::new(), hub.caller("member"))
        .await;
    let client = servers::mcp_client(&hub, token).await;
    let check_tools = async |live: bool| {
        // Send each list to the Hub on the same client, bypassing its local catalog cache.
        let request = ClientRequest::ListToolsRequest(ListToolsRequest {
            method: Default::default(),
            params: None,
            extensions: Default::default(),
        });
        let ServerResult::ListToolsResult(listed) = client.send_request(request).await.unwrap()
        else {
            panic!("expected tools/list");
        };
        let names = if target.is_some() {
            vec![
                ("ledger__first__inspect", live),
                ("ledger__second__inspect", true),
            ]
        } else {
            vec![("ledger__inspect", live)]
        };
        for (name, visible) in names {
            assert_eq!(
                listed.tools.iter().any(|tool| tool.name == name),
                visible,
                "{name}"
            );
            let call = CallToolRequestParams::new(name).with_arguments(Default::default());
            let result = client.call_tool(call).await;
            if visible {
                assert_ne!(result.unwrap().is_error, Some(true));
            } else {
                let Err(ServiceError::McpError(error)) = result else {
                    panic!("expected an explicit refusal for {name}, got {result:?}");
                };
                // With a live sibling the server is still available, but this
                // link's tool is undeclared. A missing direct route has no server.
                let expected = if target.is_some() {
                    ErrorCode::INVALID_REQUEST
                } else {
                    ErrorCode::INVALID_PARAMS
                };
                assert_eq!(error.code, expected, "{error}");
            }
        }
    };
    check_tools(true).await;
    let mut saved: Option<servers::Served> = None;
    for (old, new) in [('1', '2'), ('2', '3')] {
        let (started, release) = fixture.gateway.hold_reply("StartSandbox");
        let arrive = async {
            started.await.unwrap();
            if let Some(server) = &saved {
                server.client.read(&server.registration).await.unwrap();
            } else {
                saved = Some(register(&fixture, &hub, deployment).await);
            }
            check(&fixture, target, old, false).await;
            if target.is_some() {
                check(&fixture, Some(&sibling), '4', true).await;
            }
            check_tools(false).await;
            release.send(()).unwrap();
        };
        tokio::join!(apply(&fixture, target, new), arrive);
        check(&fixture, target, new, true).await;
        if target.is_some() {
            check(&fixture, Some(&sibling), '4', true).await;
        }
        check_tools(true).await;
    }
    // The gateway can pass through a terminal phase between observations.
    // Keep the original HTTP service alive so stale routing would succeed.
    let name = sandbox_name(deployment);
    for exit_code in [None, Some(101)] {
        fixture.gateway.set_status(
            WORKSPACE,
            &name,
            p::SandboxStatus {
                phase: p::SandboxPhase::Starting as i32,
                restart_count: 1,
                exit_code,
                ..Default::default()
            },
        );
        fixture.factory.reconcile_serving().await.unwrap();
        let entry = fixture
            .factory
            .inventory()
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.status.deployment == deployment)
            .unwrap();
        assert_eq!(entry.status.serving_revision, None);
        assert_eq!(entry.served_at.is_some(), exit_code.is_none());
    }
    check_tools(false).await;
    fixture
        .gateway
        .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
    check(&fixture, target, '3', false).await;
    check_tools(false).await;
    let server = saved.unwrap();
    server.client.read(&server.registration).await.unwrap();
    check(&fixture, target, '3', true).await;
    check_tools(true).await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn direct_registration_and_resume_wait_for_start_confirmation() {
    bounded(exercise(None)).await;
}

#[tokio::test]
async fn linked_registration_and_resume_wait_without_withdrawing_the_sibling() {
    bounded(exercise(Some(link("first", 'a')))).await;
}

async fn delayed_observation(target: Option<factory::Link>) {
    let fixture = Fixture::start(json!(null)).await;
    fixture.gateway.ready_on_start();
    let sibling = link("second", 'b');
    let target = target.as_ref();
    if target.is_some() {
        apply(&fixture, Some(&sibling), '4').await;
        let other = status(&fixture, Some(&sibling)).await;
        served(&fixture.db.a, other.deployment).await;
    }
    apply(&fixture, target, '1').await;
    let deployment = status(&fixture, target).await.deployment;
    served(&fixture.db.a, deployment).await;
    check(&fixture, target, '1', true).await;

    for (revision, registered) in [('2', false), ('3', true)] {
        let (get, release_get) = fixture.gateway.hold_reply("GetSandbox");
        let (list, release_list) = fixture.gateway.hold_reply("ListSandboxes");
        let replace = async {
            get.await.unwrap();
            list.await.unwrap();
            apply(&fixture, target, revision).await;
            if registered {
                served(&fixture.db.a, deployment).await;
            }
            release_get.send(()).unwrap();
            release_list.send(()).unwrap();
        };
        let (direct, listing, ()) = tokio::join!(
            status(&fixture, target),
            fixture.factory.inventory(),
            replace
        );
        let entries = listing.unwrap();
        let entry = entries
            .iter()
            .find(|row| row.status.deployment == deployment)
            .unwrap();
        assert_eq!(entry.status, direct);
        assert_eq!(direct.serving_revision, None);
        assert_eq!(direct.sandbox_id, None);
        assert_eq!(direct.sandbox.as_ref().unwrap().phase, Phase::Unknown);
        assert_eq!(direct.health().state, HubServerHealthState::Degraded);
        assert!(!direct.settled());
        assert_eq!(entry.served_at.is_some(), registered);
        if target.is_some() {
            let runner = direct.runner.unwrap();
            assert_eq!(runner.linked_revision, Some(revision_of(revision)));
            assert_eq!(runner.serving_linked_revision, None);
            let other = entries
                .iter()
                .find(|row| row.status.deployment != deployment)
                .unwrap();
            assert_eq!(other.status, status(&fixture, Some(&sibling)).await);
            assert!(other.status.serving_revision.is_some());
        } else {
            assert_eq!(direct.applied_revision, Some(revision_of(revision)));
        }
        check(&fixture, target, revision, registered).await;
        if !registered {
            served(&fixture.db.a, deployment).await;
            check(&fixture, target, revision, true).await;
        }
    }
}

#[tokio::test]
async fn delayed_observations_cannot_settle_a_replaced_instance() {
    bounded(delayed_observation(None)).await;
}

#[tokio::test]
async fn delayed_observations_keep_the_unchanged_runner_available() {
    bounded(delayed_observation(Some(link("first", 'a')))).await;
}

#[tokio::test]
async fn a_late_absence_or_exit_cannot_end_a_wait() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture.gateway.ready_on_start();
        apply(&fixture, None, '1').await;
        let deployment = status(&fixture, None).await.deployment;
        let name = sandbox_name(deployment);

        // Neither launch has registered. Only the launch ID distinguishes them.
        fixture.gateway.remove_sandbox(WORKSPACE, &name);
        let (read, release) = fixture.gateway.hold_reply("GetSandbox");
        let replace = async {
            read.await.unwrap();
            apply(&fixture, None, '2').await;
            release.send(()).unwrap();
        };
        let (late, ()) = tokio::join!(status(&fixture, None), replace);
        assert_eq!(late.applied_revision, Some(revision_of('2')));
        assert_eq!(late.sandbox.as_ref().unwrap().phase, Phase::Unknown);
        assert!(!late.settled());
        check(&fixture, None, '2', false).await;

        // A native restart and resume change only the registration timestamp.
        served(&fixture.db.a, deployment).await;
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Error);
        let (read, release) = fixture.gateway.hold_reply("GetSandbox");
        let resume = async {
            read.await.unwrap();
            fixture
                .gateway
                .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
            served(&fixture.db.a, deployment).await;
            release.send(()).unwrap();
        };
        let (late, ()) = tokio::join!(status(&fixture, None), resume);
        assert!(!late.settled());
        check(&fixture, None, '2', true).await;
    })
    .await;
}
