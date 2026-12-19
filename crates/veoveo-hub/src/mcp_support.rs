use crate::control_plane::{HubResourceProjection, PolicyTarget};
use rmcp::model::{
    CallToolResult, ContentBlock, ErrorData as McpError, ReadResourceResult, Resource,
    ResourceContents, ResourceTemplate, ServerResult, Tool,
};
use serde_json::Value;
use std::collections::BTreeMap;
use veoveo_hub_sdk::hub::HubToolName;
use veoveo_hub_sdk::ontology::{
    EXTENSION_ID as ONTOLOGY_EXTENSION, MIME_TYPE as ONTOLOGY_MIME, OntologyDescription,
    OntologyMarker, OntologyReadMarker, templates_overlap,
};
use veoveo_hub_sdk::rhai::{EXTENSION_ID as RHAI_EXTENSION, RhaiToolLink};
use veoveo_hub_sdk::tool_resource_links::{
    TOOL_RESOURCE_LINKS_META, ToolResourceLink, ToolResourceLinks, valid_extension_key,
};
use veoveo_hub_sdk::{LocalToolName, ServerSlug};
use veoveo_types::{ResourceTemplateUri, ResourceUri};

use crate::registration::RegisteredServer;

use crate::HubCatalog;

pub(crate) fn hub_resource_uri(uri: &str) -> Result<ResourceUri, McpError> {
    ResourceUri::new(uri.to_string())
        .map_err(|err| mcp_invalid_params(format!("invalid resource URI: {err}")))
}

/// Registered servers keep their own URIs: each server's URI scheme equals its slug, its
/// Apps live under `ui://<slug>/` and its skills under `skill://<slug>/`, so the Hub
/// routes them unchanged. A runner's URIs under its scheme carry its link after the
/// scheme, `{slug}://{rest}` on the runner being `{slug}://{link}/{rest}` in the Hub, so
/// the program never knows its link's name; its Apps and skills are one set for the server
/// and stay unchanged.
pub(crate) fn project_upstream_resource_uri_for_hub(
    server: &RegisteredServer,
    upstream_uri: &str,
) -> Result<ResourceUri, McpError> {
    hub_resource_uri(&linked_uri(server, upstream_uri))
}

/// `uri`, a URI or a URI template of `server`, as the Hub names it.
pub(crate) fn linked_uri<'a>(server: &RegisteredServer, uri: &'a str) -> std::borrow::Cow<'a, str> {
    let scheme = format!("{}://", server.uri_scheme);
    match (server.link(), uri.strip_prefix(&scheme)) {
        (Some(link), Some(rest)) if server.uri_scheme.as_str() != "ui" => {
            std::borrow::Cow::Owned(format!("{scheme}{link}/{rest}"))
        }
        _ => std::borrow::Cow::Borrowed(uri),
    }
}

/// The runner's own URI for a Hub URI of a runner, or none when it names another link.
pub(crate) fn project_hub_resource_uri_for_upstream(
    server: &RegisteredServer,
    hub_uri: &str,
    _upstream_resources: &[Resource],
) -> Result<Option<ResourceUri>, McpError> {
    unlinked_uri(server, hub_uri)
        .map(|uri| hub_resource_uri(&uri))
        .transpose()
}

/// `uri`, a URI or a URI template as the Hub names one of `server`, as `server` names
/// it: without the link of a runner, or none when it names another link.
pub(crate) fn unlinked_uri<'a>(
    server: &RegisteredServer,
    uri: &'a str,
) -> Option<std::borrow::Cow<'a, str>> {
    let Some(link) = server.link() else {
        return Some(std::borrow::Cow::Borrowed(uri));
    };
    if uri.starts_with("ui://") || uri.starts_with("skill://") {
        return Some(std::borrow::Cow::Borrowed(uri));
    }
    let scheme = format!("{}://", server.uri_scheme);
    uri.strip_prefix(&scheme)
        .and_then(|rest| rest.strip_prefix(&format!("{link}/")))
        .map(|rest| std::borrow::Cow::Owned(format!("{scheme}{rest}")))
}

pub(crate) fn project_listed_resource_uri(
    server: &RegisteredServer,
    resource: &mut Resource,
) -> Result<(), McpError> {
    resource.uri = project_upstream_resource_uri_for_hub(server, &resource.uri)?.to_string();
    if let Some(meta) = &mut resource.meta {
        project_app_resource_metadata(server, meta)?;
    }
    Ok(())
}

/// Project one provider's complete caller-admitted native template listing.
pub(crate) fn project_resource_templates(
    server: &RegisteredServer,
    templates: &mut [ResourceTemplate],
) -> Result<(), McpError> {
    let mut ontology_pairs = admitted_ontology_pairs(server, templates);
    for (index, template) in templates.iter_mut().enumerate() {
        template.uri_template = linked_uri(server, &template.uri_template).into_owned();
        if let Some(meta) = &mut template.meta {
            meta.0
                .retain(|key, _| !key.eq_ignore_ascii_case(ONTOLOGY_EXTENSION));
            if let Some(marker) = ontology_pairs.remove(&index) {
                meta.insert(
                    ONTOLOGY_EXTENSION.to_owned(),
                    serde_json::to_value(marker).expect("typed ontology marker serializes"),
                );
            }
            project_app_resource_metadata(server, meta)?;
        }
    }
    Ok(())
}

fn admitted_ontology_pairs(
    server: &RegisteredServer,
    templates: &[ResourceTemplate],
) -> BTreeMap<usize, OntologyMarker> {
    if !templates.iter().any(|template| {
        template
            .meta
            .as_ref()
            .is_some_and(|meta| meta.get(ONTOLOGY_EXTENSION).is_some())
    }) {
        return BTreeMap::new();
    }
    let scheme = format!("{}://", server.uri_scheme);
    let native: Vec<_> = templates
        .iter()
        .enumerate()
        .filter_map(|(index, template)| {
            template.uri_template.strip_prefix(&scheme)?;
            Some((
                index,
                ResourceTemplateUri::new(&template.uri_template).ok()?,
            ))
        })
        .collect();
    let mut by_uri = BTreeMap::<&str, Vec<usize>>::new();
    let mut by_authority = BTreeMap::<&str, Vec<(usize, &ResourceTemplateUri)>>::new();
    for (index, uri) in &native {
        by_uri.entry(uri.as_str()).or_default().push(*index);
        by_authority
            .entry(template_authority(uri))
            .or_default()
            .push((*index, uri));
    }
    let unique_shape = |index, uri: &ResourceTemplateUri| {
        by_authority[template_authority(uri)]
            .iter()
            .all(|(other_index, other)| {
                *other_index == index || templates_overlap(uri, other) == Ok(false)
            })
    };
    let mut candidates = Vec::new();
    let mut references = BTreeMap::<usize, usize>::new();
    for (source_index, source) in &native {
        let Some(marker) = templates[*source_index]
            .meta
            .as_ref()
            .and_then(|meta| meta.get(ONTOLOGY_EXTENSION))
            .and_then(|value| serde_json::from_value::<OntologyMarker>(value.clone()).ok())
        else {
            continue;
        };
        if marker.validate(source).is_err() || !unique_shape(*source_index, source) {
            continue;
        }
        let Some([target_index]) = by_uri
            .get(marker.description_template.as_str())
            .map(Vec::as_slice)
        else {
            continue;
        };
        let target = &templates[*target_index];
        if target.mime_type.as_deref() != Some(ONTOLOGY_MIME)
            || target.meta.as_ref().is_some_and(|meta| {
                meta.0
                    .keys()
                    .any(|key| key.eq_ignore_ascii_case(ONTOLOGY_EXTENSION))
            })
            || !unique_shape(*target_index, &marker.description_template)
        {
            continue;
        }
        let Ok(projected_source) =
            ResourceTemplateUri::new(linked_uri(server, source.as_str()).into_owned())
        else {
            continue;
        };
        let Ok(projected_target) = ResourceTemplateUri::new(
            linked_uri(server, marker.description_template.as_str()).into_owned(),
        ) else {
            continue;
        };
        let Ok(projected) = OntologyMarker::new(&projected_source, projected_target) else {
            continue;
        };
        *references.entry(*target_index).or_default() += 1;
        candidates.push((*source_index, *target_index, projected));
    }
    candidates
        .into_iter()
        .filter_map(|(source, target, marker)| {
            (references[&target] == 1).then_some((source, marker))
        })
        .collect()
}

/// The literal authority is only an index into the candidate native routes.
/// The SDK's native matcher decides overlap.
fn template_authority(uri: &ResourceTemplateUri) -> &str {
    let (_, suffix) = uri.as_str().split_once("://").expect("validated template");
    suffix.split(['/', '{']).next().expect("literal root")
}

/// The metric role links only admitted tools from this provider's complete
/// listing. Use the actual projected names rather than a guessed namespace.
fn take_metric_link(
    meta: &mut rmcp::model::MetaObject,
    name: &str,
    admitted_tools: &BTreeMap<LocalToolName, HubToolName>,
) -> Option<veoveo_hub_sdk::ontology::OntologyMetricLink> {
    use veoveo_hub_sdk::ontology::{EXTENSION_ID, OntologyMetricLink};
    let value = meta.0.remove(EXTENSION_ID);
    let ambiguous = meta
        .0
        .keys()
        .any(|key| key.eq_ignore_ascii_case(EXTENSION_ID));
    meta.0
        .retain(|key, _| !key.eq_ignore_ascii_case(EXTENSION_ID));
    if ambiguous {
        return None;
    }
    let mut marker: OntologyMetricLink = serde_json::from_value(value?).ok()?;
    let computation = HubToolName::parse(name).ok()?;
    marker.validate(&computation).ok()?;
    let local = |name: &str| {
        if name.contains("__") {
            return None;
        }
        LocalToolName::parse(name).ok()
    };
    let computation = admitted_tools.get(&local(name)?)?;
    marker.definition_tool = admitted_tools
        .get(&local(marker.definition_tool.as_str())?)?
        .clone();
    marker.evidence_tool = admitted_tools
        .get(&local(marker.evidence_tool.as_str())?)?
        .clone();
    marker.validate(computation).ok()?;
    Some(marker)
}

pub(crate) fn project_tool_resource_metadata(
    server: &RegisteredServer,
    tool: &mut Tool,
    admitted_tools: &BTreeMap<LocalToolName, HubToolName>,
) -> Result<Vec<(String, PolicyTarget)>, McpError> {
    let Some(meta) = &mut tool.meta else {
        return Ok(Vec::new());
    };
    project_app_resource_metadata(server, meta)?;
    use veoveo_hub_sdk::ontology::EXTENSION_ID as METRIC_EXTENSION;
    let metric = take_metric_link(meta, tool.name.as_ref(), admitted_tools);
    // The Rhai key is reserved. A provider must mark its typed link before
    // it is eligible for discovery, unlike unrelated extension metadata.
    let rhai = meta.0.remove(RHAI_EXTENSION);
    meta.0
        .retain(|key, _| !key.eq_ignore_ascii_case(RHAI_EXTENSION));
    let Some(marker) = meta.0.remove(TOOL_RESOURCE_LINKS_META) else {
        if let Some(metric) = metric {
            meta.0.insert(
                METRIC_EXTENSION.to_owned(),
                serde_json::to_value(metric).expect("typed metric link serializes"),
            );
        }
        if meta.0.is_empty() {
            tool.meta = None;
        }
        return Ok(Vec::new());
    };
    let invalid_marker = || mcp_internal("upstream tool contains an invalid resource link marker");
    let marker =
        serde_json::from_value::<ToolResourceLinks>(marker).map_err(|_| invalid_marker())?;
    if marker.extensions.is_empty()
        || marker
            .extensions
            .iter()
            .any(|key| !valid_extension_key(key))
    {
        return Err(invalid_marker());
    }
    if !marker
        .extensions
        .iter()
        .any(|key| key.eq_ignore_ascii_case(METRIC_EXTENSION))
        && let Some(metric) = metric
    {
        meta.0.insert(
            METRIC_EXTENSION.to_owned(),
            serde_json::to_value(metric).expect("typed metric link serializes"),
        );
    }
    if marker.extensions.iter().any(|key| key == RHAI_EXTENSION)
        && let Some(rhai) = rhai
    {
        meta.0.insert(RHAI_EXTENSION.to_owned(), rhai);
    }
    let mut targets = Vec::new();
    let scheme = format!("{}://", server.uri_scheme);
    for key in marker
        .extensions
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
    {
        if key.eq_ignore_ascii_case(METRIC_EXTENSION) {
            continue;
        }
        let Some(value) = meta.0.remove(&key) else {
            continue;
        };
        if key == RHAI_EXTENSION {
            let Ok(mut link) = serde_json::from_value::<RhaiToolLink>(value) else {
                continue;
            };
            if !link.resource_uri.as_str().starts_with(&scheme)
                || !server
                    .authorization
                    .requirements
                    .resources
                    .contains_key(&link.resource_uri)
            {
                continue;
            }
            let validator = link.validation_tool.as_str();
            if validator == tool.name.as_ref() || validator.contains("__") {
                continue;
            }
            let Ok(local) = LocalToolName::parse(validator) else {
                continue;
            };
            let Some(projected) = admitted_tools.get(&local) else {
                continue;
            };
            let target = resource_policy_target(server.slug.clone(), link.resource_uri.as_str())?;
            link.resource_uri =
                project_upstream_resource_uri_for_hub(server, link.resource_uri.as_str())?;
            link.validation_tool = projected.clone();
            meta.0.insert(
                key.clone(),
                serde_json::to_value(link).expect("typed Rhai link serializes"),
            );
            targets.push((key, target));
            continue;
        }
        let Ok(mut link) = serde_json::from_value::<ToolResourceLink>(value) else {
            continue;
        };
        if !link.resource_uri.as_str().starts_with(&scheme) {
            continue;
        }
        let target = resource_policy_target(server.slug.clone(), link.resource_uri.as_str())?;
        link.resource_uri =
            project_upstream_resource_uri_for_hub(server, link.resource_uri.as_str())?;
        meta.0.insert(
            key.clone(),
            serde_json::to_value(link).expect("typed tool resource link serializes"),
        );
        targets.push((key, target));
    }
    if meta.0.is_empty() {
        tool.meta = None;
    }
    Ok(targets)
}

pub(crate) fn project_call_tool_resource_uris(
    server: &RegisteredServer,
    result: &mut CallToolResult,
) -> Result<(), McpError> {
    if let Some(meta) = &mut result.meta {
        project_app_resource_metadata(server, meta)?;
    }
    for content in &mut result.content {
        match content {
            ContentBlock::Resource(resource) => {
                project_resource_content_uri(server, &mut resource.resource)?;
                if let Some(meta) = &mut resource.meta {
                    project_app_resource_metadata(server, meta)?;
                }
            }
            ContentBlock::ResourceLink(resource) => {
                project_listed_resource_uri(server, resource)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn project_resource_content_uri(
    server: &RegisteredServer,
    content: &mut ResourceContents,
) -> Result<(), McpError> {
    match content {
        ResourceContents::TextResourceContents { uri, .. }
        | ResourceContents::BlobResourceContents { uri, .. } => {
            *uri = project_upstream_resource_uri_for_hub(server, uri)?.to_string();
        }
        _ => {}
    }
    Ok(())
}

/// The MCP Apps resource link's own projection. Domain payloads and unrelated
/// extension fields keep their upstream values.
fn project_app_resource_metadata(
    server: &RegisteredServer,
    meta: &mut rmcp::model::MetaObject,
) -> Result<(), McpError> {
    let Some(uri) = meta
        .0
        .get_mut(veoveo_hub_sdk::apps::UI_META_KEY)
        .and_then(|ui| ui.get_mut("resourceUri"))
    else {
        return Ok(());
    };
    let original = uri
        .as_str()
        .ok_or_else(|| mcp_internal("MCP Apps resourceUri must be a resource URI string"))?;
    *uri = Value::String(project_upstream_resource_uri_for_hub(server, original)?.to_string());
    Ok(())
}

pub(crate) fn project_upstream_resource(
    server: &RegisteredServer,
    uri: &str,
) -> Result<HubResourceProjection, McpError> {
    Ok(HubResourceProjection {
        server: server.slug.clone(),
        hub_uri: project_upstream_resource_uri_for_hub(server, uri)?,
        upstream_uri: hub_resource_uri(uri)?,
    })
}

pub(crate) fn project_listed_resource(
    resource: &mut rmcp::model::Resource,
    projection: &HubResourceProjection,
) {
    resource.uri = projection.hub_uri.to_string();
}

pub(crate) fn project_read_resource_result(
    server: &RegisteredServer,
    result: &mut ReadResourceResult,
    projection: &HubResourceProjection,
) -> Result<(), McpError> {
    project_ontology_read(server, result, projection)?;
    for content in &mut result.contents {
        match content {
            ResourceContents::TextResourceContents { uri, .. }
            | ResourceContents::BlobResourceContents { uri, .. }
                if uri == projection.upstream_uri.as_str() =>
            {
                *uri = projection.hub_uri.to_string();
            }
            _ => {}
        }
    }
    Ok(())
}

fn project_ontology_read(
    server: &RegisteredServer,
    result: &mut ReadResourceResult,
    projection: &HubResourceProjection,
) -> Result<(), McpError> {
    let Some(marker) = result
        .meta
        .as_ref()
        .and_then(|meta| meta.get(ONTOLOGY_EXTENSION))
    else {
        return Ok(());
    };
    let invalid = || mcp_internal("upstream returned an invalid ontology description");
    serde_json::from_value::<OntologyReadMarker>(marker.clone()).map_err(|_| invalid())?;
    let [
        ResourceContents::TextResourceContents {
            uri,
            mime_type,
            text,
            ..
        },
    ] = result.contents.as_mut_slice()
    else {
        return Err(invalid());
    };
    if uri.as_str() != projection.upstream_uri.as_str()
        || mime_type.as_deref() != Some(ONTOLOGY_MIME)
    {
        return Err(invalid());
    }
    let mut description: OntologyDescription = serde_json::from_str(text).map_err(|_| invalid())?;
    description.validate().map_err(|_| invalid())?;
    if description.id.components().map_err(|_| invalid())?.scheme() != server.uri_scheme.as_str() {
        return Err(invalid());
    }
    let project = |id: &mut ResourceUri| {
        *id = project_upstream_resource_uri_for_hub(server, id.as_str()).map_err(|_| invalid())?;
        Ok::<_, McpError>(())
    };
    project(&mut description.id)?;
    for nodes in description
        .direct
        .values_mut()
        .chain(description.reverse.values_mut())
    {
        for node in nodes {
            project(&mut node.id)?;
            for reference in &mut node.referenced_by {
                project(&mut reference.id)?;
            }
        }
    }
    description.validate().map_err(|_| invalid())?;
    *text = serde_json::to_string(&description).map_err(|_| invalid())?;
    Ok(())
}

pub(crate) fn resource_template_policy_target(
    server: ServerSlug,
    uri: &str,
) -> Result<PolicyTarget, McpError> {
    let uri = ResourceTemplateUri::new(uri)
        .map_err(|err| mcp_invalid_params(format!("invalid resource template: {err}")))?;
    Ok(PolicyTarget::ResourceTemplate { server, uri })
}

pub(crate) fn resource_policy_target(
    server: ServerSlug,
    uri: &str,
) -> Result<PolicyTarget, McpError> {
    let uri = hub_resource_uri(uri)?;
    Ok(PolicyTarget::Resource { server, uri })
}

pub(crate) fn parse_hub_tool(
    catalog: &HubCatalog,
    name: &str,
) -> Result<crate::HubToolProjection, McpError> {
    let hub_name = HubToolName::parse(name)
        .map_err(|err| mcp_invalid_params(format!("invalid hub tool name: {err}")))?;
    catalog
        .parse_tool_name(&hub_name)
        .map_err(|err| mcp_invalid_params(err.to_string()))
}

pub(crate) fn ensure_unique_prompts(prompts: &[rmcp::model::Prompt]) -> Result<(), McpError> {
    let mut seen = std::collections::BTreeSet::<&str>::new();
    for prompt in prompts {
        if !seen.insert(prompt.name.as_str()) {
            return Err(mcp_internal(format!(
                "prompt `{}` is ambiguous across profile servers",
                prompt.name
            )));
        }
    }
    Ok(())
}

pub(crate) fn upstream_error(error: rmcp::ServiceError) -> McpError {
    match error {
        rmcp::ServiceError::McpError(error) => error,
        error => mcp_internal(format!("upstream MCP request failed: {error}")),
    }
}

pub(crate) fn unexpected_upstream_response(method: &str, response: ServerResult) -> McpError {
    mcp_internal(format!(
        "upstream returned unexpected response for {method}: {}",
        server_result_name(&response)
    ))
}

fn server_result_name(result: &ServerResult) -> &'static str {
    match result {
        ServerResult::CompleteResult(_) => "complete",
        ServerResult::GetPromptResult(_) => "get_prompt",
        ServerResult::ListPromptsResult(_) => "list_prompts",
        ServerResult::ListResourcesResult(_) => "list_resources",
        ServerResult::ListResourceTemplatesResult(_) => "list_resource_templates",
        ServerResult::ReadResourceResult(_) => "read_resource",
        ServerResult::ListToolsResult(_) => "list_tools",
        ServerResult::ElicitResult(_) => "elicit",
        ServerResult::CreateTaskResult(_) => "create_task",
        ServerResult::GetTaskResult(_) => "get_task",
        ServerResult::TaskAckResult(_) => "task_ack",
        ServerResult::CallToolResult(_) => "call_tool",
        ServerResult::InputRequiredResult(_) => "input_required",
        ServerResult::EmptyResult(_) => "empty",
        ServerResult::CustomResult(_) => "custom",
        _ => "unknown",
    }
}

pub(crate) fn mcp_invalid_request(message: impl Into<String>) -> McpError {
    McpError::invalid_request(message.into(), None)
}

pub(crate) fn mcp_invalid_params(message: impl Into<String>) -> McpError {
    McpError::invalid_params(message.into(), None)
}

pub(crate) fn mcp_internal(message: impl Into<String>) -> McpError {
    McpError::internal_error(message.into(), None)
}

#[cfg(test)]
#[path = "../tests/support/rhai.rs"]
mod rhai_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    fn ontology_runner() -> RegisteredServer {
        let mut runner =
            crate::test_catalog::registered_server("forge", "http://127.0.0.1:1/forge");
        runner.runner = Some(crate::registration::RunnerOf {
            link: "team-a".parse().unwrap(),
            repository: "0123456789abcdef0123456789abcdef".parse().unwrap(),
        });
        runner
    }

    #[test]
    fn ontology_pair_requires_unambiguous_admitted_local_templates() {
        use rmcp::model::MetaObject;
        use serde_json::json;
        let runner = ontology_runner();
        let source = "forge://builds/{id}";
        let target = "forge://builds/{id}/description";
        let marker = json!({
            "revision":1,"descriptionTemplate":target,"bindings":{"id":"id"}
        });
        let record = |marker: Value| {
            let mut meta = MetaObject::new();
            meta.insert(ONTOLOGY_EXTENSION.into(), marker);
            meta.insert("org.example/knowledge".into(), json!({"keep":true}));
            ResourceTemplate::new(source, "Build")
                .with_mime_type("application/json")
                .with_meta(meta)
        };
        let description =
            ResourceTemplate::new(target, "Description").with_mime_type(ONTOLOGY_MIME);
        let mut visible = vec![record(marker.clone()), description.clone()];
        project_resource_templates(&runner, &mut visible).unwrap();
        assert_eq!(visible[0].uri_template, "forge://team-a/builds/{id}");
        assert_eq!(
            visible[1].uri_template,
            "forge://team-a/builds/{id}/description"
        );
        let meta = visible[0].meta.as_ref().unwrap();
        let projected =
            serde_json::from_value::<OntologyMarker>(meta.get(ONTOLOGY_EXTENSION).unwrap().clone())
                .unwrap();
        let projected_source = ResourceTemplateUri::new(&visible[0].uri_template).unwrap();
        assert_eq!(
            projected.description_template.as_str(),
            visible[1].uri_template
        );
        assert_eq!(
            projected
                .description_uri(
                    &projected_source,
                    &hub_resource_uri("forge://team-a/builds/one").unwrap()
                )
                .unwrap()
                .as_str(),
            "forge://team-a/builds/one/description"
        );
        assert_eq!(
            meta.get("org.example/knowledge"),
            Some(&json!({"keep":true}))
        );

        let mut cyclic_meta = MetaObject::new();
        cyclic_meta.insert(
            ONTOLOGY_EXTENSION.into(),
            json!({
                "revision":1,"descriptionTemplate":source,"bindings":{"id":"id"}
            }),
        );
        let second_source = ResourceTemplate::new("forge://jobs/{id}", "Job")
            .with_meta(record(marker.clone()).meta.unwrap());
        for (bad_marker, other_templates) in [
            (marker.clone(), vec![]), // independently denied or absent target
            (
                marker.clone(),
                vec![description.clone(), description.clone()],
            ),
            (
                marker.clone(),
                vec![
                    description.clone(),
                    ResourceTemplate::new("forge://builds/{name}/description", "Shadow"),
                ],
            ),
            (
                marker.clone(),
                vec![
                    description.clone(),
                    ResourceTemplate::new("forge://builds/{name}", "Shadow"),
                ],
            ),
            (
                marker.clone(),
                vec![
                    description.clone(),
                    ResourceTemplate::new("forge://builds/{+tail}", "Shadow"),
                ],
            ),
            (
                marker.clone(),
                vec![description.clone().with_mime_type("application/json")],
            ),
            (
                marker.clone(),
                vec![description.clone().with_meta(cyclic_meta)],
            ),
            (marker.clone(), vec![description.clone(), second_source]),
            (
                json!({"revision":2,"descriptionTemplate":target,"bindings":{"id":"id"}}),
                vec![description.clone()],
            ),
            (
                json!({"revision":1,"descriptionTemplate":"foreign://builds/{id}/description","bindings":{"id":"id"}}),
                vec![description.clone()],
            ),
            (
                json!({"revision":1,"descriptionTemplate":source,"bindings":{"id":"id"}}),
                vec![description.clone()],
            ),
            (
                json!({"revision":1,"descriptionTemplate":target,"bindings":{"id":"wrong"}}),
                vec![description.clone()],
            ),
        ] {
            let mut listed = vec![record(bad_marker)];
            listed.extend(other_templates);
            project_resource_templates(&runner, &mut listed).unwrap();
            let meta = listed[0].meta.as_ref().unwrap();
            assert!(meta.get(ONTOLOGY_EXTENSION).is_none(), "{listed:?}");
            assert_eq!(
                meta.get("org.example/knowledge"),
                Some(&json!({"keep":true}))
            );
            assert_eq!(listed[0].uri_template, "forge://team-a/builds/{id}");
        }
    }

    #[test]
    fn ontology_read_projects_only_marked_native_identifiers() {
        use rmcp::model::MetaObject;
        use serde_json::json;
        use veoveo_hub_sdk::ontology::REFERENCED_BY;
        let runner = ontology_runner();
        let request = "forge://builds/one/description";
        let projection = project_upstream_resource(&runner, request).unwrap();
        let document = json!({
            "@id":"forge://builds/one",
            "@type":["http://www.w3.org/ns/prov#Entity"],
            "https://schema.org/hasPart":[{
                "@id":"foreign://parts/one",
                "@type":["https://schema.org/Thing"],
                (REFERENCED_BY):[{"@id":"forge://reports/one"}]
            }],
            "@reverse":{"https://schema.org/hasPart":[{
                "@id":"forge://builds/parent",
                "@type":["http://www.w3.org/ns/prov#Entity"],
                (REFERENCED_BY):[{"@id":"foreign://reports/one"}]
            }]}
        });
        let response = |value: &Value, address: &str, mime: &str, marker: Option<Value>| {
            let mut result = ReadResourceResult::new(vec![
                ResourceContents::text(value.to_string(), address).with_mime_type(mime),
            ]);
            if let Some(marker) = marker {
                let mut meta = MetaObject::new();
                meta.insert(ONTOLOGY_EXTENSION.into(), marker);
                meta.insert(
                    "org.example/context".into(),
                    json!({"uri":"forge://unrelated"}),
                );
                result.meta = Some(meta);
            }
            result
        };
        let mut marked = response(
            &document,
            request,
            ONTOLOGY_MIME,
            Some(json!({"revision":1})),
        );
        project_read_resource_result(&runner, &mut marked, &projection).unwrap();
        let ResourceContents::TextResourceContents { uri, text, .. } = &marked.contents[0] else {
            panic!("ontology response is text");
        };
        assert_eq!(uri.as_str(), projection.hub_uri.as_str());
        let mut projected = document.clone();
        projected["@id"] = json!("forge://team-a/builds/one");
        projected["https://schema.org/hasPart"][0][REFERENCED_BY][0]["@id"] =
            json!("forge://team-a/reports/one");
        projected["@reverse"]["https://schema.org/hasPart"][0]["@id"] =
            json!("forge://team-a/builds/parent");
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), projected);
        assert_eq!(
            marked.meta.as_ref().unwrap().get("org.example/context"),
            Some(&json!({"uri":"forge://unrelated"}))
        );

        let mut unmarked = response(&document, request, ONTOLOGY_MIME, None);
        project_read_resource_result(&runner, &mut unmarked, &projection).unwrap();
        let ResourceContents::TextResourceContents { text, .. } = &unmarked.contents[0] else {
            panic!("response is text");
        };
        assert_eq!(*text, document.to_string());

        let mut foreign_subject = document.clone();
        foreign_subject["@id"] = json!("foreign://builds/one");
        let mut invalid_property = document.clone();
        invalid_property["private"] = json!("secret");
        let mut multiple = response(
            &document,
            request,
            ONTOLOGY_MIME,
            Some(json!({"revision":1})),
        );
        multiple.contents.push(multiple.contents[0].clone());
        for mut malformed in [
            response(
                &document,
                request,
                ONTOLOGY_MIME,
                Some(json!({"revision":2})),
            ),
            response(
                &document,
                "forge://builds/two/description",
                ONTOLOGY_MIME,
                Some(json!({"revision":1})),
            ),
            response(
                &document,
                request,
                "application/json",
                Some(json!({"revision":1})),
            ),
            response(
                &foreign_subject,
                request,
                ONTOLOGY_MIME,
                Some(json!({"revision":1})),
            ),
            response(
                &invalid_property,
                request,
                ONTOLOGY_MIME,
                Some(json!({"revision":1})),
            ),
            multiple,
        ] {
            let error =
                project_read_resource_result(&runner, &mut malformed, &projection).unwrap_err();
            assert_eq!(
                error,
                mcp_internal("upstream returned an invalid ontology description")
            );
        }
    }

    #[test]
    fn upstream_protocol_errors_preserve_code_message_and_domain_data() {
        for error in [
            McpError::invalid_request("access unavailable", None),
            McpError::invalid_params("resource unavailable", None),
            McpError::internal_error(
                "provider unavailable",
                Some(serde_json::json!({
                    "providerCode": "capacity-exhausted",
                    "retryAfterSeconds": 15
                })),
            ),
        ] {
            assert_eq!(
                upstream_error(rmcp::ServiceError::McpError(error.clone())),
                error
            );
        }
        assert_eq!(
            upstream_error(rmcp::ServiceError::TransportClosed).code,
            rmcp::model::ErrorCode::INTERNAL_ERROR
        );
    }

    #[test]
    fn a_runners_apps_and_skills_keep_their_addresses() {
        let mut runner =
            crate::test_catalog::registered_server("forge", "http://127.0.0.1:1/forge");
        runner.runner = Some(crate::registration::RunnerOf {
            link: "team-a".parse().unwrap(),
            repository: "0123456789abcdef0123456789abcdef".parse().unwrap(),
        });
        for unchanged in ["ui://forge/board.html", "skill://forge/build/SKILL.md"] {
            assert_eq!(linked_uri(&runner, unchanged), unchanged);
            assert_eq!(unlinked_uri(&runner, unchanged).as_deref(), Some(unchanged));
        }
        assert_eq!(
            linked_uri(&runner, "forge://builds"),
            "forge://team-a/builds"
        );
        assert_eq!(
            unlinked_uri(&runner, "forge://team-a/builds").as_deref(),
            Some("forge://builds")
        );
    }

    #[test]
    fn linked_tool_metadata_projects_only_marked_provider_owned_resources() {
        use rmcp::model::MetaObject;
        use serde_json::json;
        let mut runner =
            crate::test_catalog::registered_server("forge", "http://127.0.0.1:1/forge");
        runner.runner = Some(crate::registration::RunnerOf {
            link: "team-a".parse().unwrap(),
            repository: "0123456789abcdef0123456789abcdef".parse().unwrap(),
        });
        let mut meta = MetaObject::new();
        meta.insert(
            TOOL_RESOURCE_LINKS_META.into(),
            json!({"extensions": ["ai.veoveo/context", "ai.veoveo/wrong", "org.school.lab/Course.context_v1"]}),
        );
        meta.insert(
            "ai.veoveo/context".into(),
            json!({"resourceUri":"forge://settings/context"}),
        );
        meta.insert(
            "ai.veoveo/wrong".into(),
            json!({"resourceUri":"another://settings/context"}),
        );
        meta.insert(
            "ai.veoveo/untouched".into(),
            json!({"resourceUri":"forge://settings/unmarked"}),
        );
        meta.insert(
            "org.school.lab/Course.context_v1".into(),
            json!({"resourceUri":"forge://class/guide"}),
        );
        meta.insert("ui".into(), json!({"resourceUri":"ui://forge/board"}));
        let mut tool = Tool::new("show", "Show", std::sync::Arc::default()).with_meta(meta);
        let policy = project_tool_resource_metadata(&runner, &mut tool, &BTreeMap::new()).unwrap();
        assert_eq!(policy.len(), 2);
        assert_eq!(policy[0].0, "ai.veoveo/context");
        assert!(
            matches!(&policy[0].1, PolicyTarget::Resource { server, uri }
            if server.as_str() == "forge" && uri.as_str() == "forge://settings/context")
        );
        let meta = tool.meta.unwrap().0;
        assert_eq!(
            meta["ai.veoveo/context"]["resourceUri"],
            "forge://team-a/settings/context"
        );
        assert_eq!(
            meta["ai.veoveo/untouched"]["resourceUri"],
            "forge://settings/unmarked"
        );
        assert_eq!(
            meta["org.school.lab/Course.context_v1"]["resourceUri"],
            "forge://team-a/class/guide"
        );
        assert_eq!(meta["ui"]["resourceUri"], "ui://forge/board");
        assert!(!meta.contains_key("ai.veoveo/wrong"));
        assert!(!meta.contains_key(TOOL_RESOURCE_LINKS_META));
    }

    #[test]
    fn malformed_tool_resource_markers_refuse_the_descriptor_but_absent_markers_do_not() {
        use rmcp::model::MetaObject;
        use serde_json::json;
        let server = crate::test_catalog::registered_server("forge", "http://127.0.0.1:1/forge");
        let mut metadata = MetaObject::new();
        metadata.insert(
            "ai.veoveo/context".into(),
            json!({"resourceUri":"forge://private/context"}),
        );
        metadata.insert(
            "org.school.lab/unrelated".into(),
            json!({"note":"unrelated metadata"}),
        );
        let mut untouched =
            Tool::new("show", "Show", std::sync::Arc::default()).with_meta(metadata.clone());
        assert!(
            project_tool_resource_metadata(&server, &mut untouched, &BTreeMap::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(untouched.meta.unwrap().0, metadata.0);

        for marker in [
            json!({"extensions": "ai.veoveo/context"}),
            json!({"extensions": []}),
            json!({"extensions": ["ai.veoveo/context", "ui"]}),
        ] {
            let mut marked = metadata.clone();
            marked.insert(TOOL_RESOURCE_LINKS_META.into(), marker);
            let mut tool = Tool::new("show", "Show", std::sync::Arc::default()).with_meta(marked);
            let error =
                project_tool_resource_metadata(&server, &mut tool, &BTreeMap::new()).unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
            assert!(!error.message.contains("private/context"));
        }
    }

    #[tokio::test]
    async fn sdk_rhai_links_project_through_the_registered_runner() {
        use crate::HubToolProjection;
        use serde_json::json;
        use veoveo_hub_sdk::hosting::{
            Hosted,
            testing::{self, TestHub},
        };

        let provider = TestHub::new(
            testing::for_domain::<rhai_fixture::Domain>()
                .handler(|| Hosted::new(rhai_fixture::Domain))
                .build(),
        );
        let list = provider.rpc("tools/list", json!({})).await;
        let tools: Vec<Tool> = serde_json::from_value(list["result"]["tools"].clone()).unwrap();
        let mut runner =
            crate::test_catalog::registered_server("ledger", "http://127.0.0.1:1/ledger");
        runner.runner = Some(crate::registration::RunnerOf {
            link: "team-a".parse().unwrap(),
            repository: "0123456789abcdef0123456789abcdef".parse().unwrap(),
        });
        runner.authorization = std::sync::Arc::new(rhai_fixture::authorization());
        let names: BTreeMap<_, _> = tools
            .iter()
            .map(|tool| {
                let local = LocalToolName::parse(tool.name.as_ref()).unwrap();
                let projected = HubToolProjection::of(&runner, local.clone())
                    .hub_name()
                    .unwrap();
                (local, projected)
            })
            .collect();

        for (name, resource, validator) in [
            (
                "context_probe",
                rhai_fixture::LINKED_CONTEXT,
                rhai_fixture::LINKED_VALIDATOR,
            ),
            (
                "validator_probe",
                rhai_fixture::LINKED_OPEN_CONTEXT,
                rhai_fixture::LINKED_RESTRICTED_VALIDATOR,
            ),
        ] {
            let mut tool = tools.iter().find(|tool| tool.name == name).unwrap().clone();
            let native: RhaiToolLink = serde_json::from_value(
                tool.meta
                    .as_ref()
                    .unwrap()
                    .get(RHAI_EXTENSION)
                    .unwrap()
                    .clone(),
            )
            .unwrap();
            let targets = project_tool_resource_metadata(&runner, &mut tool, &names).unwrap();
            let meta = tool.meta.unwrap();
            let projected: RhaiToolLink =
                serde_json::from_value(meta.get(rhai_fixture::CONTEXT_KEY).unwrap().clone())
                    .unwrap();
            assert_eq!(projected.resource_uri.as_str(), resource);
            assert_eq!(projected.validation_tool.as_str(), validator);
            assert_eq!(
                &projected.validation_tool,
                &names[&LocalToolName::parse(native.validation_tool.as_str()).unwrap()]
            );
            assert!(targets.iter().any(|(key, target)| {
                key == rhai_fixture::CONTEXT_KEY
                    && matches!(target, PolicyTarget::Resource { server, uri }
                        if *server == runner.slug && *uri == native.resource_uri)
            }));
            assert!(!meta.0.contains_key(TOOL_RESOURCE_LINKS_META));
            if name == "context_probe" {
                assert_eq!(
                    meta.get(rhai_fixture::GUIDE_KEY),
                    Some(&json!({"resourceUri": rhai_fixture::LINKED_GUIDE}))
                );
            }
            let read = provider
                .rpc("resources/read", json!({"uri": native.resource_uri}))
                .await;
            let context: veoveo_hub_sdk::rhai::RhaiContext =
                serde_json::from_str(read["result"]["contents"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(context, rhai_fixture::context());
        }
    }

    #[test]
    fn metric_links_require_the_same_admitted_distinct_native_tools_and_keep_other_metadata() {
        use rmcp::model::MetaObject;
        use serde_json::json;
        let runner = crate::test_catalog::registered_server("forge", "http://127.0.0.1:1/forge");
        let names = BTreeMap::from([
            (
                LocalToolName::parse("compute").unwrap(),
                HubToolName::parse("forge__team-a__compute").unwrap(),
            ),
            (
                LocalToolName::parse("definition").unwrap(),
                HubToolName::parse("forge__team-a__definition").unwrap(),
            ),
            (
                LocalToolName::parse("evidence").unwrap(),
                HubToolName::parse("forge__team-a__evidence").unwrap(),
            ),
        ]);
        let valid = json!({"revision":1,"role":"metric","runtime":"fixture-v1",
            "definitionTool":"definition","evidenceTool":"evidence"});
        for (marker, admitted, alias, generic, visible) in [
            (valid.clone(), names.clone(), false, false, true),
            (
                valid.clone(),
                names
                    .iter()
                    .filter(|(local, _)| local.as_str() != "evidence")
                    .map(|(local, hub)| (local.clone(), hub.clone()))
                    .collect(),
                false,
                false,
                false,
            ),
            (
                json!({"revision":1,"role":"metric","runtime":"fixture-v1","definitionTool":"compute","evidenceTool":"evidence"}),
                names.clone(),
                false,
                false,
                false,
            ),
            (
                json!({"revision":1,"role":"metric","runtime":"fixture-v1","definitionTool":"definition","evidenceTool":"definition"}),
                names.clone(),
                false,
                false,
                false,
            ),
            (
                json!({"revision":1,"role":"metric","runtime":"fixture-v1","definitionTool":"forge__team-b__definition","evidenceTool":"evidence"}),
                names.clone(),
                false,
                false,
                false,
            ),
            (
                json!({"revision":1,"role":"metric","runtime":"","definitionTool":"definition","evidenceTool":"evidence"}),
                names.clone(),
                false,
                false,
                false,
            ),
            (valid.clone(), names.clone(), true, false, false),
            (valid.clone(), names.clone(), false, true, false),
        ] {
            let mut tool = Tool::new("compute", "fixture", std::sync::Arc::default());
            let mut meta = MetaObject::new();
            meta.insert(ONTOLOGY_EXTENSION.into(), marker);
            meta.insert("example.org/note".into(), json!({"note":"retained"}));
            if alias {
                meta.insert("AI.VEOVEO/ONTOLOGY".into(), valid.clone());
            }
            if generic {
                meta.insert(
                    TOOL_RESOURCE_LINKS_META.into(),
                    json!({"extensions":[ONTOLOGY_EXTENSION]}),
                );
            }
            tool.meta = Some(meta);
            let targets = project_tool_resource_metadata(&runner, &mut tool, &admitted).unwrap();
            assert!(targets.is_empty());
            let meta = tool.meta.unwrap();
            assert_eq!(
                meta.get("example.org/note"),
                Some(&json!({"note":"retained"}))
            );
            assert_eq!(meta.get(ONTOLOGY_EXTENSION).cloned(), visible.then(|| json!({
                "revision":1,"role":"metric","runtime":"fixture-v1",
                "definitionTool":"forge__team-a__definition","evidenceTool":"forge__team-a__evidence"
            })));
            assert!(!meta.0.contains_key("AI.VEOVEO/ONTOLOGY"));
        }
    }

    #[test]
    fn rhai_requires_a_marked_registered_context_and_an_admitted_local_validator() {
        use rmcp::model::MetaObject;
        use serde_json::json;
        use veoveo_hub_sdk::registration::RouteAccess;

        let mut runner =
            crate::test_catalog::registered_server("forge", "http://127.0.0.1:1/forge");
        runner.runner = Some(crate::registration::RunnerOf {
            link: "team-a".parse().unwrap(),
            repository: "0123456789abcdef0123456789abcdef".parse().unwrap(),
        });
        let context = "forge://rhai/build";
        std::sync::Arc::make_mut(&mut runner.authorization)
            .requirements
            .resources
            .insert(
                hub_resource_uri(context).unwrap(),
                RouteAccess::Authenticated,
            );
        let names = BTreeMap::from([
            (
                LocalToolName::parse("show").unwrap(),
                HubToolName::parse("forge__team-a__show").unwrap(),
            ),
            (
                LocalToolName::parse("validate").unwrap(),
                HubToolName::parse("forge__team-a__validate").unwrap(),
            ),
        ]);
        let mut metadata = MetaObject::new();
        metadata.insert(
            "org.example/context".into(),
            json!({"resourceUri": context}),
        );
        metadata.insert("ui".into(), json!({"resourceUri":"ui://forge/board"}));
        for (marked, link, validators, visible) in [
            (
                true,
                json!({"resourceUri":context,"validationTool":"validate"}),
                names.clone(),
                true,
            ),
            (
                false,
                json!({"resourceUri":context,"validationTool":"validate"}),
                names.clone(),
                false,
            ),
            (
                true,
                json!({"resourceUri":context,"validationTool":"validate"}),
                BTreeMap::new(),
                false,
            ),
            (true, json!({"resourceUri":context}), names.clone(), false),
            (
                true,
                json!({"resourceUri":context,"validationTool":"validate","extra":true}),
                names.clone(),
                false,
            ),
            (
                true,
                json!({"resourceUri":context,"validationTool":"show"}),
                names.clone(),
                false,
            ),
            (
                true,
                json!({"resourceUri":context,"validationTool":"forge__team-b__validate"}),
                names.clone(),
                false,
            ),
            (
                true,
                json!({"resourceUri":context,"validationTool":"bad/validate"}),
                names.clone(),
                false,
            ),
            (
                true,
                json!({"resourceUri":"other://rhai/build","validationTool":"validate"}),
                names.clone(),
                false,
            ),
            (
                true,
                json!({"resourceUri":"forge://rhai/missing","validationTool":"validate"}),
                names.clone(),
                false,
            ),
        ] {
            let mut meta = metadata.clone();
            meta.insert(RHAI_EXTENSION.into(), link);
            if marked {
                meta.insert(
                    TOOL_RESOURCE_LINKS_META.into(),
                    json!({"extensions":[RHAI_EXTENSION]}),
                );
            }
            let mut tool = Tool::new("show", "Show", std::sync::Arc::default()).with_meta(meta);
            let targets = project_tool_resource_metadata(&runner, &mut tool, &validators).unwrap();
            assert_eq!(targets.len(), if visible { 1 } else { 0 });
            if visible {
                assert_eq!(targets[0].0, RHAI_EXTENSION);
                assert!(matches!(
                    &targets[0].1, PolicyTarget::Resource { server, uri }
                    if server.as_str() == "forge" && uri.as_str() == context
                ));
            }
            let meta = tool.meta.unwrap();
            assert_eq!(
                meta.get(RHAI_EXTENSION).cloned(),
                visible.then(|| json!({
                    "resourceUri":"forge://team-a/rhai/build",
                    "validationTool":"forge__team-a__validate"
                }))
            );
            assert_eq!(meta.0["org.example/context"]["resourceUri"], context);
            assert_eq!(meta.0["ui"]["resourceUri"], "ui://forge/board");
            assert!(!meta.0.contains_key(TOOL_RESOURCE_LINKS_META));
        }
    }
}
