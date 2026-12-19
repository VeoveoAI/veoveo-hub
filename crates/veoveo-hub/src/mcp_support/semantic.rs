//! Projection of the SDK's explicitly marked, synchronous structured results.
use super::*;
use crate::HubToolProjection;
use veoveo_hub_sdk::{
    knowledge::{EXTENSION_ID as KNOWLEDGE_EXTENSION, KnowledgeResultMarker, KnowledgeResults},
    ontology::{
        ActionResults, ActionSelection, OntologyActionsLink, OntologyError, OntologyResultLayout,
        OntologyResultMarker, project_result,
    },
};

#[derive(Clone, Copy)]
pub(crate) enum SemanticResult {
    Knowledge,
    Ontology(OntologyResultMarker),
}
impl SemanticResult {
    pub(crate) fn actions(self) -> bool {
        matches!(
            self,
            Self::Ontology(OntologyResultMarker {
                layout: OntologyResultLayout::Actions,
                ..
            })
        )
    }
}

fn invalid() -> McpError {
    mcp_internal("invalid upstream semantic result")
}

/// Reserved result markers are mutually exclusive and must decode exactly.
/// An ordinary result does not enter the semantic projection path.
pub(crate) fn semantic_result(result: &CallToolResult) -> Result<Option<SemanticResult>, McpError> {
    let Some(meta) = &result.meta else {
        return Ok(None);
    };
    let mut markers = meta.0.iter().filter(|(key, _)| {
        key.eq_ignore_ascii_case(KNOWLEDGE_EXTENSION)
            || key.eq_ignore_ascii_case(ONTOLOGY_EXTENSION)
    });
    let Some((key, value)) = markers.next() else {
        return Ok(None);
    };
    if markers.next().is_some() || result.is_error == Some(true) {
        return Err(invalid());
    }
    match key.as_str() {
        KNOWLEDGE_EXTENSION => {
            let _: KnowledgeResultMarker =
                serde_json::from_value(value.clone()).map_err(|_| invalid())?;
            Ok(Some(SemanticResult::Knowledge))
        }
        ONTOLOGY_EXTENSION => Ok(Some(SemanticResult::Ontology(
            serde_json::from_value(value.clone()).map_err(|_| invalid())?,
        ))),
        _ => Err(invalid()),
    }
}

/// The action reader's admitted descriptor is from the current selected
/// provider listing. An unavailable listing supplies no eligible choices.
pub(crate) fn project_semantic_result(
    server: &RegisteredServer,
    reader: &LocalToolName,
    result: &mut CallToolResult,
    marker: SemanticResult,
    admitted: Option<&OntologyActionsLink>,
    requested: Option<&ActionSelection>,
) -> Result<(), McpError> {
    let original = result.structured_content.as_ref().ok_or_else(invalid)?;
    let mut text_count = 0;
    let mut links = Vec::new();
    for content in &result.content {
        match content {
            ContentBlock::Text(text) => {
                if serde_json::from_str::<Value>(&text.text).ok().as_ref() != Some(original) {
                    return Err(invalid());
                }
                text_count += 1;
            }
            ContentBlock::ResourceLink(resource) => links.push((
                resource.uri.as_str(),
                resource.name.as_str(),
                resource.mime_type.as_deref(),
            )),
            _ => return Err(invalid()),
        }
    }
    if text_count == 0 {
        return Err(invalid());
    }
    let projected = match marker {
        SemanticResult::Knowledge => {
            let hits: KnowledgeResults =
                serde_json::from_value(original.clone()).map_err(|_| invalid())?;
            if links.iter().copied().ne(hits.hits().iter().map(|hit| {
                (
                    hit.uri.as_str(),
                    hit.title.as_str(),
                    Some("application/json"),
                )
            })) {
                return Err(invalid());
            }
            let mut hits = hits.into_hits();
            for hit in &mut hits {
                // The SDK search operates on the provider's marked collection.
                if !hit
                    .uri
                    .as_str()
                    .starts_with(&format!("{}://", server.uri_scheme))
                {
                    return Err(invalid());
                }
                hit.uri = project_upstream_resource_uri_for_hub(server, hit.uri.as_str())
                    .map_err(|_| invalid())?;
            }
            serde_json::to_value(KnowledgeResults::new(hits).map_err(|_| invalid())?)
                .map_err(|_| invalid())?
        }
        SemanticResult::Ontology(marker) => {
            if !links.is_empty() {
                return Err(invalid());
            }
            if marker.layout == OntologyResultLayout::Actions {
                let requested = requested.ok_or_else(invalid)?;
                let link = server
                    .link()
                    .map(|link| veoveo_hub_sdk::hub::HubCallSelection { link: link.clone() });
                let expected = veoveo_hub_sdk::ontology::native_subject(
                    &requested.subject,
                    server.uri_scheme.as_str(),
                    link.as_ref(),
                )
                .map_err(|_| invalid())?;
                let native: ActionResults =
                    serde_json::from_value(original.clone()).map_err(|_| invalid())?;
                for mut choice in native.choices {
                    if choice.selection.subject != expected {
                        return Err(invalid());
                    }
                    choice.selection.subject = project_upstream_resource_uri_for_hub(
                        server,
                        choice.selection.subject.as_str(),
                    )
                    .map_err(|_| invalid())?;
                    if &choice.selection != requested {
                        return Err(invalid());
                    }
                }
            }
            let native_reader = HubToolName::parse(reader.as_str()).map_err(|_| invalid())?;
            let targets = admitted
                .into_iter()
                .flat_map(|marker| &marker.bindings)
                .filter_map(|binding| {
                    let projection = HubToolProjection::parse(&binding.target_tool).ok()?;
                    if projection.server != server.slug || projection.link.as_ref() != server.link()
                    {
                        return None;
                    }
                    Some((projection.tool, binding.target_tool.clone()))
                })
                .collect::<BTreeMap<_, _>>();
            let projected = project_result(
                marker,
                original.clone(),
                &native_reader,
                |id| {
                    project_upstream_resource_uri_for_hub(server, id.as_str())
                        .map_err(|_| OntologyError::InvalidResult)
                },
                |name| {
                    if name.as_str().contains("__") {
                        return None;
                    }
                    targets
                        .get(&LocalToolName::parse(name.as_str()).ok()?)
                        .cloned()
                },
            )
            .map_err(|_| invalid())?;
            if marker.layout == OntologyResultLayout::Actions {
                let mut actions: ActionResults =
                    serde_json::from_value(projected).map_err(|_| invalid())?;
                actions.choices.retain(|choice| {
                    admitted.is_some_and(|marker| marker.bindings.contains(&choice.binding))
                });
                serde_json::to_value(actions).map_err(|_| invalid())?
            } else {
                projected
            }
        }
    };
    let text = serde_json::to_string(&projected).map_err(|_| invalid())?;
    for content in &mut result.content {
        if let ContentBlock::Text(mirror) = content {
            mirror.text = text.clone();
        }
        // Resource links remain native until the ordinary projection pass.
    }
    result.structured_content = Some(projected);
    Ok(())
}
