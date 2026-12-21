use std::fmt::Write as _;

use anyhow::{Context as _, Result};
use rmcp::{
    ErrorData as McpError,
    handler::server::ServerHandler,
    model::{
        DiscoverResult, ExtensionCapabilities, Implementation, JsonObject, ServerCapabilities,
        ServerConfig,
    },
    service::{RequestContext, RoleServer},
};

use super::HubMcp;
use crate::{
    AuthenticatedSubject, HubCatalog, computers::ComputerId, control_plane::Computers,
    person::Person,
};

impl HubMcp {
    fn auth_extension_capabilities(&self) -> Option<ExtensionCapabilities> {
        let catalog = self.catalog.current();
        let profile = catalog.profile(&self.profile_id)?;
        let extensions: ExtensionCapabilities = profile
            .auth_modes
            .iter()
            .filter_map(|mode| mode.mcp_extension_id())
            .map(|extension| (extension.to_string(), JsonObject::new()))
            .collect();
        if extensions.is_empty() {
            None
        } else {
            Some(extensions)
        }
    }

    /// Servers register and leave while a session lasts, so the Hub advertises
    /// every surface it routes and announces list changes for each of them.
    pub(super) fn handle_get_info(&self) -> ServerConfig {
        let mut capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_tool_list_changed()
            .enable_resources()
            .enable_resources_list_changed()
            .enable_resources_subscribe()
            .enable_prompts()
            .enable_prompts_list_changed()
            .enable_completions()
            .build();
        let mut extensions = self.auth_extension_capabilities().unwrap_or_default();
        extensions.insert(
            rmcp::model::TASKS_EXTENSION_ID.to_owned(),
            JsonObject::new(),
        );
        extensions.insert(
            veoveo_hub_sdk::rhai::EXTENSION_ID.to_owned(),
            JsonObject::new(),
        );
        extensions.insert(
            veoveo_hub_sdk::knowledge::EXTENSION_ID.to_owned(),
            JsonObject::new(),
        );
        extensions.insert(
            veoveo_hub_sdk::ontology::EXTENSION_ID.to_owned(),
            serde_json::to_value(
                veoveo_hub_sdk::ontology::OntologyCapability::new(vec![
                    veoveo_hub_sdk::ontology::OntologyRole::Description,
                    veoveo_hub_sdk::ontology::OntologyRole::Definitions,
                    veoveo_hub_sdk::ontology::OntologyRole::Metric,
                    veoveo_hub_sdk::ontology::OntologyRole::Concept,
                    veoveo_hub_sdk::ontology::OntologyRole::Relationships,
                    veoveo_hub_sdk::ontology::OntologyRole::Actions,
                ])
                .expect("supported ontology roles"),
            )
            .expect("typed ontology capability serializes")
            .as_object()
            .expect("ontology capability is an object")
            .clone(),
        );
        // Skills are listed per caller from the servers it reaches, without directory
        // reads: every manifest is complete.
        extensions.insert(
            rmcp::model::SKILLS_EXTENSION_ID.to_owned(),
            skills_capability(),
        );
        capabilities.extensions = Some(extensions);

        let mut info = ServerConfig::default();
        info.capabilities = capabilities;
        info.server_info = Implementation::new("veoveo-hub", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(self.instructions(None));
        info
    }

    /// The Hub's instructions: its one line, then for a Computer's own client the section
    /// about the person whose Computer it is, when `person` holds it, and the addresses
    /// of the installation's own skills.
    fn instructions(&self, person: Option<&str>) -> String {
        let mut instructions = HUB_INSTRUCTIONS.to_string();
        if let Some(person) = person {
            instructions.push_str("\n\n");
            instructions.push_str(person);
        }
        if let Some(pointers) = self.skill_pointers() {
            instructions.push_str("\n\n");
            instructions.push_str(&pointers);
        }
        instructions
    }

    /// `server/discover`'s answer, for the operation's authenticated caller.
    pub(super) async fn handle_discover(
        &self,
        context: &RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, McpError> {
        let subject = self.authenticated(context).ok();
        if let Some(subject) = &subject {
            self.capture_catalog_plan(context, subject)?;
        }
        Ok(DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.discovered_info(subject.as_ref()).await,
        ))
    }

    /// The server information `server/discover` answers `subject`: `get_info`'s, and for
    /// a Computer's own client the section about the person whose Computer it is after
    /// the Hub's line.
    async fn discovered_info(&self, subject: Option<&AuthenticatedSubject>) -> ServerConfig {
        let mut info = self.handle_get_info();
        let section = match subject {
            Some(subject) => self.person_section(subject).await,
            None => None,
        };
        info.instructions = Some(self.instructions(section.as_deref()));
        info
    }

    /// The installation's Computer settings in `catalog`, when this operation's caller is
    /// a Computer's own client on the Computers' profile: no other caller of the Hub gets
    /// what follows from them.
    pub(super) fn computers_of_caller<'a>(&self, catalog: &'a HubCatalog) -> Option<&'a Computers> {
        let client = self.client.as_ref()?;
        let computers = catalog.control_plane().computers.as_ref()?;
        (computers.profile == self.profile_id && &computers.oauth_client == client)
            .then_some(computers)
    }

    /// Where the installation's own skills are, for a Computer's own client on the
    /// Computers' profile only: each skill's address and description. Other callers of
    /// the Hub never learn of them, and an installation without skills names none.
    fn skill_pointers(&self) -> Option<String> {
        let catalog = self.catalog.current();
        self.computers_of_caller(&catalog)?;
        let skills = catalog.hub_skills().skills();
        if skills.is_empty() {
            return None;
        }
        let mut text = String::from(
            "## Skills\n\nLoad a skill with `skills/get` when a task needs it, and read its \
             files with `resources/read`:\n",
        );
        for skill in skills {
            let _ = write!(
                text,
                "\n- `{}`: {}",
                skill.uri,
                skill.frontmatter.description.trim()
            );
        }
        Some(text)
    }

    /// The section about the person whose Computer `subject`'s client is, for a
    /// Computer's own client only. A record that cannot be read leaves it out, so the
    /// Computer still connects.
    async fn person_section(&self, subject: &AuthenticatedSubject) -> Option<String> {
        let catalog = self.catalog.current();
        self.computers_of_caller(&catalog)?;
        match self.person_brief(&catalog, subject).await {
            Ok(brief) => brief.map(|brief| brief.markdown()),
            Err(error) => {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "discovery answers a Computer without the section about its person"
                );
                None
            }
        }
    }

    /// Who `subject`'s person is and which Computer is theirs, as the Hub's own records
    /// name them; none when they own no Computer. Only facts fixed for the Computer's
    /// life: what changes while it runs, the agent reads live through its tools.
    async fn person_brief(
        &self,
        catalog: &HubCatalog,
        subject: &AuthenticatedSubject,
    ) -> Result<Option<PersonBrief>> {
        let principal = &subject.principal;
        let Some(tenant) = &principal.tenant else {
            return Ok(None);
        };
        let store = self.state.hub_store();
        let Some(computer) = store
            .owned_computer(tenant, &principal.id)
            .await
            .context("read the caller's Computer")?
        else {
            return Ok(None);
        };
        let person = store
            .people(tenant, std::slice::from_ref(&principal.id))
            .await?
            .into_iter()
            .next();
        Ok(Some(PersonBrief {
            name: person
                .as_ref()
                .map(|person| person.name.as_str().to_owned())
                .or_else(|| {
                    subject
                        .principal_display_name
                        .as_ref()
                        .map(|name| name.as_str().to_owned())
                })
                .unwrap_or_else(|| principal.id.as_str().to_owned()),
            person,
            principal: principal.id.as_str().to_owned(),
            tenant: titled(
                tenant.as_str(),
                catalog.tenant(tenant).and_then(|t| t.title.as_deref()),
            ),
            computer: computer.id.clone(),
        }))
    }
}

/// `id` with its title before it, when it has one.
fn titled(id: &str, title: Option<&str>) -> String {
    match title.map(str::trim).filter(|title| !title.is_empty()) {
        Some(title) => format!("{title} (`{id}`)"),
        None => format!("`{id}`"),
    }
}

/// The person whose Computer a client is, as the Hub's own records name them.
struct PersonBrief {
    /// The name to call them by: their last sign-in's, else their principal's.
    name: String,
    person: Option<Person>,
    principal: String,
    tenant: String,
    computer: ComputerId,
}

impl PersonBrief {
    fn markdown(&self) -> String {
        let mut text = String::from("## Who you work for\n\n");
        let _ = write!(text, "You work for {}", self.name);
        if let Some(email) = self
            .person
            .as_ref()
            .and_then(|person| person.email.as_ref())
        {
            let _ = write!(text, ", {email}");
        }
        let _ = write!(
            text,
            ". Their principal is `{}` in the tenant {}.\n\nThis is their Computer `{}`. \
             Everything here acts as {}: every Hub tool, and every command line that holds \
             this Computer's credentials.",
            self.principal, self.tenant, self.computer, self.name
        );
        text
    }
}

/// The skills extension's settings: no `directoryRead`, since every manifest is complete.
fn skills_capability() -> JsonObject {
    match serde_json::to_value(rmcp::model::SkillsCapability::new()) {
        Ok(serde_json::Value::Object(settings)) => settings,
        _ => JsonObject::new(),
    }
}

const HUB_INSTRUCTIONS: &str = "Veoveo Hub for registered MCP servers. Tool names are namespaced at this MCP surface. Resource URIs remain server-owned. For resource reads, use the client-configured server name of this connection and the unchanged URI. Never infer the server name from the URI scheme.";

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use rmcp::handler::server::ServerHandler;
    use veoveo_hub_sdk::{HubProfileId, OAuthClientId};
    use veoveo_types::TenantId;

    use super::HUB_INSTRUCTIONS;
    use crate::{
        HubCatalog, HubCatalogHandle,
        contract::PrincipalDisplayName,
        control_plane::HubControlPlane,
        mcp::HubMcp,
        person::{Email, Person},
    };

    const HOME: &str = "---\nname: home\ndescription: What your Computer keeps and what each version brings.\n---\n# Home\n\n`~` is always kept; everything else comes with the Computer version.\n";

    /// The pointers a Computer's own client reads to the installation's `home` skill.
    const POINTERS: &str = "## Skills\n\nLoad a skill with `skills/get` when a task needs it, and read its files with `resources/read`:\n\n- `skill://veoveo/home/SKILL.md`: What your Computer keeps and what each version brings.";

    /// The test installation with Computers, and the `home` skill when `skills` is set.
    fn plane(skills: bool) -> HubControlPlane {
        let mut plane: HubControlPlane =
            serde_json::from_str(include_str!("../../testdata/hub.json")).unwrap();
        plane.secrets.push(
            serde_json::from_value(serde_json::json!({
                "id": "computer-model-api-key", "source": "env", "purpose": "provider_api_key",
                "locator": "UNUSED_MODEL_API_KEY", "owner": {"kind": "hub"}, "metadata": {}
            }))
            .unwrap(),
        );
        let mut computers: crate::control_plane::Computers = serde_json::from_value(serde_json::json!({
            "gateway": {"endpoint": "https://gateway.example/", "certificateAuthority": "/unused/ca", "bearerEnvironment": "UNUSED"},
            "template": {"workspace": "installation", "name": "computer"},
            "policyFile": "/unused/policy", "command": ["/usr/local/bin/opencode", "serve"],
            "oauthClient": "operator-local-public", "profile": "operator", "port": 4096,
            "hubProvider": {"profile": "vv-computer-hub", "credentialKey": "COMPUTER_HUB_REFERENCE"},
            "modelProvider": {"profile": "vv-computer-model", "credentialKey": "DEEPINFRA_API_KEY", "secret": "computer-model-api-key"},
            "loreProvider": {"profile": "vv-lore", "credentialKey": "LORE_ACCESS_TOKEN"}
        }))
        .unwrap();
        if skills {
            computers.skills = std::collections::BTreeMap::from([(
                "home".to_owned(),
                std::collections::BTreeMap::from([("SKILL.md".to_owned(), HOME.to_owned())]),
            )]);
        }
        plane.computers = Some(computers);
        plane
    }

    /// The Hub as an operation of a caller of `client` on `profile` sees it.
    fn hub(
        state: &crate::HubState,
        plane: HubControlPlane,
        profile: &str,
        client: Option<&str>,
    ) -> HubMcp {
        let _ = veoveo_hub_sdk::tls::install();
        let catalog = HubCatalogHandle::new(Arc::new(
            HubCatalog::from_control_plane(plane, crate::test_catalog::binding()).unwrap(),
        ));
        HubMcp {
            client: client.map(|client| OAuthClientId::parse(client).unwrap()),
            ..HubMcp::new(
                catalog,
                HubProfileId::parse(profile).unwrap(),
                state.clone(),
                crate::test_catalog::token_issuer(),
                Default::default(),
            )
        }
    }

    /// The instructions `get_info` gives a caller of `client` on `profile`.
    fn instructions(
        state: &crate::HubState,
        plane: HubControlPlane,
        profile: &str,
        client: Option<&str>,
    ) -> String {
        hub(state, plane, profile, client)
            .get_info()
            .instructions
            .unwrap()
    }

    fn assert_resource_routing(instructions: &str) {
        let line = instructions.lines().next().unwrap();
        for routing in [
            "Tool names are namespaced",
            "Resource URIs remain server-owned",
            "client-configured server name of this connection",
            "unchanged URI",
            "Never infer the server name from the URI scheme",
        ] {
            assert!(line.contains(routing), "{routing}");
        }
    }

    #[tokio::test]
    async fn computer_clients_are_pointed_at_the_installations_skills() {
        tokio::time::timeout(Duration::from_secs(90), async {
            let db = crate::test_store::TestDb::new().await;
            let state = crate::HubState::new(db.a.clone());
            let computer = instructions(
                &state,
                plane(true),
                "operator",
                Some("operator-local-public"),
            );
            assert_eq!(computer, format!("{HUB_INSTRUCTIONS}\n\n{POINTERS}"));
            assert_resource_routing(&computer);
            for (profile, client) in [
                // Another client of the Computers' profile.
                ("operator", Some("operator-delegated")),
                // The Computers' client on another profile.
                ("admin", Some("operator-local-public")),
                ("operator", None),
            ] {
                let ordinary = instructions(&state, plane(true), profile, client);
                assert_resource_routing(&ordinary);
                assert_eq!(
                    ordinary, HUB_INSTRUCTIONS,
                    "{profile} {client:?} must not learn of the installation's skills"
                );
            }
            assert_eq!(
                instructions(
                    &state,
                    plane(false),
                    "operator",
                    Some("operator-local-public")
                ),
                HUB_INSTRUCTIONS
            );
            // Every caller is told the Hub serves skills.
            let capabilities = hub(&state, plane(true), "admin", None)
                .get_info()
                .capabilities;
            assert!(capabilities.supports_skills());
        })
        .await
        .expect("instructions fixture deadline");
    }

    #[tokio::test]
    async fn a_computer_client_discovers_whom_it_works_for_before_its_skills() {
        tokio::time::timeout(Duration::from_secs(90), async {
            let db = crate::test_store::TestDb::new().await;
            let state = crate::HubState::new(db.a.clone());
            let mut plane = plane(true);
            // The person holds an installation role and their sign-in carries one: neither
            // is a fact fixed for the Computer's life, so the section names neither.
            plane.authorization = serde_json::from_value(serde_json::json!({
                "roles": [{"name": "member", "access": ["read", "write"]}],
                "grants": [{"role": "member", "subject": {"principal": "issuer#subject"}}]
            }))
            .unwrap();
            let tenant = TenantId::parse("tenant-a").unwrap();
            let mut subject = crate::mcp::task_ownership_tests::subject();
            subject.principal.tenant = Some(tenant.clone());
            let discovered = |hub: HubMcp| {
                let subject = subject.clone();
                async move {
                    hub.discovered_info(Some(&subject))
                        .await
                        .instructions
                        .unwrap()
                }
            };
            let computer_client = || {
                hub(
                    &state,
                    plane.clone(),
                    "operator",
                    Some("operator-local-public"),
                )
            };
            let pointed = format!("{HUB_INSTRUCTIONS}\n\n{POINTERS}");

            // A person without a Computer is told about no Computer.
            assert_eq!(discovered(computer_client()).await, pointed);

            state
                .hub_store()
                .record_person(
                    &Person {
                        tenant: tenant.clone(),
                        principal: subject.principal.id.clone(),
                        name: PrincipalDisplayName::new("Alex Rozgo").unwrap(),
                        email: Some(Email::parse("alex@example.com").unwrap()),
                    },
                    chrono::Utc::now(),
                )
                .await
                .unwrap();
            let computer = state
                .hub_store()
                .ensure_computer(
                    &tenant,
                    &subject.principal.id,
                    &crate::computers::ComputerProvisionSpec::fixture(
                        plane.computers.clone().unwrap(),
                    ),
                )
                .await
                .unwrap();
            let version = computer.provisioning.version().unwrap();
            let instructions = discovered(computer_client()).await;
            assert_resource_routing(&instructions);
            let section = instructions
                .strip_prefix(&format!("{HUB_INSTRUCTIONS}\n\n"))
                .and_then(|rest| rest.strip_suffix(&format!("\n\n{POINTERS}")))
                .expect("the section is between the Hub's line and the skills");
            assert_eq!(
                section,
                format!(
                    "## Who you work for\n\n\
                     You work for Alex Rozgo, alex@example.com. Their principal is \
                     `issuer#subject` in the tenant Smoke tenant (`tenant-a`).\n\n\
                     This is their Computer `{}`. Everything here acts as Alex Rozgo: every \
                     Hub tool, and every command line that holds this Computer's credentials.",
                    computer.id
                )
            );
            // What changes while the Computer runs is read live through tools.
            for changing in ["role", "member", "operator", "group", version.as_str()] {
                assert!(!section.contains(changing), "{changing} in {section}");
            }

            // No other caller learns about the person, nor does a caller without a subject.
            for (profile, client) in [
                ("operator", Some("operator-delegated")),
                ("admin", Some("operator-local-public")),
                ("operator", None),
            ] {
                let ordinary = discovered(hub(&state, plane.clone(), profile, client)).await;
                assert_resource_routing(&ordinary);
                assert_eq!(ordinary, HUB_INSTRUCTIONS, "{profile} {client:?}");
            }
            assert_eq!(
                computer_client()
                    .discovered_info(None)
                    .await
                    .instructions
                    .unwrap(),
                pointed
            );
        })
        .await
        .expect("person section fixture deadline");
    }
}
