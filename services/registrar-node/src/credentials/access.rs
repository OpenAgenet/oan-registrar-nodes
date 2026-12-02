// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn api_registration_credential(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
    Json(request): Json<RegistrationCredentialQueryRequest>,
) -> std::result::Result<Response, ApiError> {
    let record = read_resource_record(&state, &did)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
    let registration_credential = record
        .get("registrationCredential")
        .cloned()
        .ok_or_else(|| ApiError::forbidden("registration_credential_access_denied"))?;
    verify_registration_credential_query(&state, &did, &record, &request)?;
    let body = json!({
        "resourceDid": did,
        "controllerDid": request.challenge.controller_did,
        "registrationCredential": registration_credential
    });
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response())
}

pub(crate) fn verify_registration_credential_query(
    state: &AppState,
    resource_did: &str,
    record: &Value,
    request: &RegistrationCredentialQueryRequest,
) -> std::result::Result<(), ApiError> {
    let challenge = &request.challenge;
    if challenge.method != "POST"
        || challenge.path != registration_credential_query_path(resource_did)
        || challenge.resource_did != resource_did
        || challenge.purpose != PURPOSE_REGISTRATION_CREDENTIAL_QUERY
        || challenge.aud != state.did
        || challenge.protocol_version != PROTOCOL_REGISTRATION_CREDENTIAL_QUERY_V1
        || challenge.request_nonce.trim().is_empty()
    {
        return Err(ApiError::bad_request(
            "invalid_registration_credential_query",
        ));
    }
    if challenge.request_timestamp
        > Utc::now() + Duration::seconds(REGISTRATION_CREDENTIAL_QUERY_MAX_CLOCK_SKEW_SECONDS)
        || Utc::now()
            > challenge.request_timestamp
                + Duration::seconds(REGISTRATION_CREDENTIAL_QUERY_MAX_CLOCK_SKEW_SECONDS)
    {
        return Err(ApiError::bad_request(
            "registration_credential_query_expired",
        ));
    }
    let access = record
        .get("registrationCredentialAccess")
        .and_then(Value::as_object)
        .ok_or_else(|| ApiError::forbidden("registration_credential_access_denied"))?;
    if access.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err(ApiError::forbidden("registration_credential_access_denied"));
    }
    if access
        .get("controllerDid")
        .and_then(Value::as_str)
        .map(|value| value != challenge.controller_did)
        .unwrap_or(true)
    {
        return Err(ApiError::forbidden("registration_credential_access_denied"));
    }
    if access
        .get("verifiedVerificationMethod")
        .and_then(Value::as_str)
        .map(|value| value != challenge.verification_method)
        .unwrap_or(true)
    {
        return Err(ApiError::forbidden("registration_credential_access_denied"));
    }
    if request.controller_did_document.id != challenge.controller_did {
        return Err(ApiError::unauthorized("invalid_controller_signature"));
    }
    let method = find_relationship_method(
        &request.controller_did_document,
        VerificationRelationship::CapabilityInvocation,
        Some(&challenge.verification_method),
    )
    .or_else(|_| {
        find_relationship_method(
            &request.controller_did_document,
            VerificationRelationship::Authentication,
            Some(&challenge.verification_method),
        )
    })
    .or_else(|_| {
        find_relationship_method(
            &request.controller_did_document,
            VerificationRelationship::AssertionMethod,
            Some(&challenge.verification_method),
        )
    })
    .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    let verifying_key = verifying_key_from_method(method)
        .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    let expected_method_hash = access
        .get("verifiedControllerMethodHash")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::forbidden("registration_credential_access_denied"))?;
    let actual_method_hash = hash_json_with_suite(state.signing_key.crypto_suite(), method)
        .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    if actual_method_hash != expected_method_hash {
        return Err(ApiError::forbidden("registration_credential_access_denied"));
    }
    verify_payload_with_proof(challenge, &request.proof, &verifying_key)
        .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    verify_and_store_nonce(
        &state.config.paths.registration_credential_query_nonce_file,
        &challenge.request_nonce,
        challenge.request_timestamp,
        Utc::now(),
        REGISTRATION_CREDENTIAL_QUERY_NONCE_TTL_SECONDS,
    )
    .map_err(|err| {
        if err.to_string().contains("nonce_replayed") {
            ApiError::forbidden("registration_credential_query_replay")
        } else {
            ApiError::bad_request("invalid_registration_credential_query")
        }
    })?;
    Ok(())
}

pub(crate) fn registration_credential_query_path(resource_did: &str) -> String {
    format!(
        "/resources/{}/registration-credential",
        percent_encode_path_segment(resource_did)
    )
}

pub(crate) fn controller_method_hash(
    state: &AppState,
    controller_document: &DidDocument,
    verification_method: &str,
) -> std::result::Result<String, ApiError> {
    let method = controller_document
        .verification_method
        .iter()
        .find(|method| method.id == verification_method)
        .ok_or_else(|| ApiError::bad_request("controller_authorization_method_missing"))?;
    hash_json_with_suite(state.signing_key.crypto_suite(), method).map_err(ApiError::internal)
}

pub(crate) fn percent_encode_path_segment(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(byte as char)
            }
            _ => output.push_str(&format!("%{byte:02X}")),
        }
    }
    output
}

