// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn api_capability_tree() -> ApiResult<Value> {
    let tree = CapabilityTagTree::load_from_path("../../docs/capability-tree-v1.json").unwrap_or(
        CapabilityTagTree {
            version: 1,
            tags: vec![],
            tree: vec![],
        },
    );
    Ok(Json(json!(tree)))
}

pub(super) async fn api_suggest_tags(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let text = payload["description"]
        .as_str()
        .or_else(|| payload["query"].as_str())
        .unwrap_or("");
    let input = RegistrationSuggestionInput {
        resource_type: None,
        name: payload["name"].as_str().unwrap_or("").to_owned(),
        description: text.to_owned(),
        endpoint: payload["endpoint"].as_str().map(ToOwned::to_owned),
        manifest_text: payload["manifestText"].as_str().map(ToOwned::to_owned),
        schema_text: payload["schemaText"].as_str().map(ToOwned::to_owned),
        locale: payload["locale"].as_str().map(ToOwned::to_owned),
    };
    let result = state
        .recommender
        .suggest_registration_metadata(input, registration_suggestion_context(&state)?)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    let suggestions = result
        .capability_tags
        .iter()
        .map(|tag| tag.value.clone())
        .collect::<Vec<_>>();
    Ok(Json(
        json!({ "suggestions": suggestions, "capabilityTags": result.capability_tags }),
    ))
}

pub(super) async fn api_normalize_tags(Json(payload): Json<Value>) -> ApiResult<Value> {
    let tags = payload["tags"]
        .as_array()
        .or_else(|| payload["capabilityTags"].as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let normalized = normalize_capability_tags(&tags);
    Ok(Json(json!({
        "tags": normalized,
        "capabilityTags": normalized
    })))
}

pub(super) async fn api_registration_domain_catalog(
    State(state): State<AppState>,
) -> ApiResult<Value> {
    let registrar_domains = registrar_authorized_domains(&state)?;
    let domains = state
        .recommender
        .taxonomy()
        .domains
        .iter()
        .filter(|domain| {
            domain_covered_by_scope(&state, &domain.id, &registrar_domains).unwrap_or(false)
        })
        .map(|domain| {
            json!({
                "id": domain.id,
                "label": domain.label,
                "aliases": domain.aliases,
                "selectable": true
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "registrarDid": state.did,
        "authorizedDomains": registrar_domains,
        "catalogVersion": state.recommender.taxonomy().version,
        "snapshotHash": state.recommender.taxonomy().snapshot_hash,
        "domains": domains
    })))
}

pub(super) async fn api_registration_suggestions(
    State(state): State<AppState>,
    Json(payload): Json<RegistrationSuggestionInput>,
) -> ApiResult<Value> {
    let result = state
        .recommender
        .suggest_registration_metadata(payload, registration_suggestion_context(&state)?)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    Ok(Json(
        serde_json::to_value(result).map_err(ApiError::internal)?,
    ))
}

pub(super) fn registration_suggestion_context(
    state: &AppState,
) -> std::result::Result<RegistrationSuggestionContext, ApiError> {
    Ok(RegistrationSuggestionContext {
        registrar_did: state.did.clone(),
        allowed_domains: registrar_authorized_domains(state)?,
        max_authorized_domain_candidates: 8,
        max_capability_tag_candidates: 12,
    })
}

pub(super) fn registrar_authorized_domains(
    state: &AppState,
) -> std::result::Result<Vec<String>, ApiError> {
    let registrar_document: DidDocument = state
        .data
        .read("did-document.json")
        .map_err(ApiError::internal)?;
    Ok(registrar_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default())
}

pub(super) fn domain_covered_by_scope(
    state: &AppState,
    domain: &str,
    scope: &[String],
) -> std::result::Result<bool, ApiError> {
    if scope.iter().any(|item| item == "*") {
        return Ok(true);
    }
    Ok(state
        .recommender
        .taxonomy()
        .covers_authorized_domains(&[domain.to_owned()], scope))
}
