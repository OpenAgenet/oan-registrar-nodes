// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn build_router(state: &AppState) -> Result<Router> {
    Ok(Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/registrar/did", get(registrar_did_document))
        .route("/resources/register", post(register_resource_raw))
        .route("/resources/submit", post(register_resource_raw))
        .route("/registrar/status", get(api_status))
        .route("/registrar/stats", get(api_stats))
        .route("/registrar/root-authorization", get(api_root_authorization))
        .route("/resources", get(api_resources))
        .route("/resources/{did}", get(api_resource_detail))
        .route(
            "/resources/{did}/status",
            get(api_registration_credential_status),
        )
        .route(
            "/resources/{did}/registration-credential",
            post(api_registration_credential),
        )
        .route(
            "/resources/{did}/registration-credential/issue",
            post(api_issue_registration_credential),
        )
        .route(
            "/credentials/{status_id}/status",
            get(api_registration_credential_status_by_id),
        )
        .route(
            "/registrar/credentials/{status_id}/status",
            get(api_registration_credential_status_by_id),
        )
        .route(
            "/credentials/{credential_id}/revoke",
            post(api_revoke_registration_credential),
        )
        .route("/capability-tree", get(api_capability_tree))
        .route("/capability-tags/suggest", post(api_suggest_tags))
        .route("/capability-tags/normalize", post(api_normalize_tags))
        .route(
            "/registration/domain-catalog",
            get(api_registration_domain_catalog),
        )
        .route(
            "/registration/suggestions",
            post(api_registration_suggestions),
        )
        .layer(build_cors_layer(&state.config.cors)?)
        .with_state(state.clone()))
}
