// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) async fn api_registration_credential_status(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let record = read_resource_record(&state, &did)
        .await
        .map_err(ApiError::internal)?;
    let Some(record) = record else {
        return Ok(Json(json!({
            "issuerDid": state.did,
            "credentialId": format!("urn:oan:credential:resource-registration:{}", did_to_file_name(&did).trim_end_matches(".json")),
            "subjectDid": did,
            "status": "unknown",
            "reason": "not_found",
            "observedAt": Utc::now(),
        })));
    };
    let status = record
        .get("rootResponse")
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("active");
    Ok(Json(json!({
        "issuerDid": state.did,
        "credentialId": record.pointer("/registrationCredential/id"),
        "subjectDid": did,
        "status": status,
        "observedAt": record.get("submittedAt").cloned().unwrap_or_else(|| json!(Utc::now())),
    })))
}

pub(crate) async fn api_registration_credential_status_by_id(
    State(state): State<AppState>,
    AxumPath(status_id): AxumPath<String>,
) -> ApiResult<Value> {
    if status_id.len() != 32 || !status_id.bytes().all(|value| value.is_ascii_hexdigit()) {
        return Err(ApiError::not_found("credential_status_not_found"));
    }
    if let Some(index) = read_credential_status_index(&state, &status_id)
        .await
        .map_err(ApiError::internal)?
    {
        if let Some(record) = read_resource_record(&state, &index.resource_did)
            .await
            .map_err(ApiError::internal)?
        {
            if let Some(response) = credential_status_response(&state, &record, &status_id)? {
                return Ok(Json(response));
            }
        }
    }
    let mut cursor = None;
    loop {
        let page = read_resource_record_page(
            &state,
            cursor.as_ref(),
            CREDENTIAL_REVOCATION_RECOVERY_PAGE_SIZE,
        )
        .await
        .map_err(ApiError::internal)?;
        for record in page.items {
            if let Some(response) = credential_status_response(&state, &record, &status_id)? {
                if let Some(resource_did) = record.get("resourceDid").and_then(Value::as_str) {
                    if let Err(error) =
                        write_credential_status_index(&state, &status_id, resource_did).await
                    {
                        eprintln!(
                            "credential status {status_id} resolved but index update is pending: {error}"
                        );
                    }
                }
                return Ok(Json(response));
            }
        }
        let Some(next_cursor) = page.next_cursor else {
            break;
        };
        cursor = Some(next_cursor);
    }
    Err(ApiError::not_found("credential_status_not_found"))
}

fn credential_status_response(
    state: &AppState,
    record: &Value,
    status_id: &str,
) -> std::result::Result<Option<Value>, ApiError> {
    let Some(issuance) = record.get("registrationCredentialIssuance") else {
        return Ok(None);
    };
    let issuance_state: RegistrationCredentialIssuanceState =
        serde_json::from_value(issuance.clone()).map_err(ApiError::internal)?;
    let Some(generation) = issuance_state
        .ledger
        .credentials
        .values()
        .find(|generation| generation.status_id == status_id)
    else {
        return Ok(None);
    };
    let updated_at = generation.status_updated_at.unwrap_or(generation.issued_at);
    let credential_digest =
        oan_protocol::credential_id_digest_hex(&state.did, &generation.credential_id);
    let revocation = issuance_state
        .revocation_outbox
        .values()
        .find(|entry| entry.credential_id_digest == credential_digest);
    Ok(Some(json!({
        "issuerDid": state.did,
        "credentialId": generation.credential_id,
        "subjectDid": record.get("resourceDid"),
        "state": generation.status,
        "reasonCode": generation.reason,
        "replacementCredentialId": generation.replacement_credential_id,
        "requestId": revocation.map(|entry| entry.request_id.as_str()),
        "deliveryStatus": revocation.map(|entry| entry.status),
        "updatedAt": updated_at,
        "nextUpdate": Utc::now() + Duration::seconds(30),
    })))
}

pub(crate) async fn api_revoke_registration_credential(
    State(state): State<AppState>,
    AxumPath(credential_id): AxumPath<String>,
    Json(request): Json<CredentialRevokeRequest>,
) -> ApiResult<Value> {
    if !state.config.security.credential_revocation.enabled {
        return Err(ApiError::unavailable("credential_revocation_disabled"));
    }
    if request.challenge.credential_id != credential_id {
        return Err(ApiError::bad_request(
            "credential_revocation_identifier_mismatch",
        ));
    }
    let mut record = find_resource_record_by_credential_id(&state, &credential_id)
        .await?
        .ok_or_else(|| ApiError::not_found("credential_revocation_credential_not_found"))?;
    let resource_did = record
        .get("resourceDid")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::internal(anyhow!("resource_did_missing")))?
        .to_owned();
    let now = Utc::now();
    {
        let _guard = state.credential_issuance_lock.lock().await;
        record = read_resource_record(&state, &resource_did)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
        verify_credential_revoke_request(&state, &record, &request)?;
        let mut issuance = issuance_state_from_record(&record)?;
        if let Some(existing) = issuance
            .revocation_outbox
            .get(&request.challenge.idempotency_key)
        {
            if existing.credential_id_digest
                != oan_protocol::credential_id_digest_hex(&state.did, &credential_id)
                || existing.reason_code != request.challenge.reason_code
            {
                return Err(ApiError::bad_request(
                    "credential_revocation_idempotency_conflict",
                ));
            }
            return Ok(Json(json!({
                "status": "revoked",
                "credentialId": credential_id,
                "requestId": existing.request_id,
                "deliveryStatus": existing.status,
            })));
        }
        issuance
            .ledger
            .revoke(&credential_id, &request.challenge.reason_code, None, now)
            .map_err(ApiError::bad_request)?;
        let outbox = new_credential_revocation_outbox(
            &state,
            &credential_id,
            &request.challenge.reason_code,
            now,
        )?;
        let request_id = outbox.request_id.clone();
        issuance
            .revocation_outbox
            .insert(request.challenge.idempotency_key.clone(), outbox);
        record["registrationCredentialIssuance"] =
            serde_json::to_value(&issuance).map_err(ApiError::internal)?;
        write_resource_record(&state, &record).await?;
        state.revocation_pending.lock().await.insert(resource_did);
        state.revocation_notify.notify_one();
        Ok(Json(json!({
            "status": "revoked",
            "credentialId": credential_id,
            "requestId": request_id,
            "deliveryStatus": "ready",
        })))
    }
}

pub(crate) async fn find_resource_record_by_credential_id(
    state: &AppState,
    credential_id: &str,
) -> std::result::Result<Option<Value>, ApiError> {
    let mut cursor = None;
    loop {
        let page = read_resource_record_page(
            state,
            cursor.as_ref(),
            CREDENTIAL_REVOCATION_RECOVERY_PAGE_SIZE,
        )
        .await
        .map_err(ApiError::internal)?;
        for record in page.items {
            let issuance = issuance_state_from_record(&record)?;
            if issuance.ledger.credentials.contains_key(credential_id) {
                return Ok(Some(record));
            }
        }
        let Some(next_cursor) = page.next_cursor else {
            return Ok(None);
        };
        cursor = Some(next_cursor);
    }
}

pub(crate) fn verify_credential_revoke_request(
    state: &AppState,
    record: &Value,
    request: &CredentialRevokeRequest,
) -> std::result::Result<(), ApiError> {
    let challenge = &request.challenge;
    if challenge.validate_at(&state.did, Utc::now()).is_err()
        || request.controller_did_document.id != challenge.controller_did
        || request.proof.proof_purpose != "capabilityInvocation"
        || request.proof.creator != challenge.verification_method
        || request.proof.verification_method.as_deref()
            != Some(challenge.verification_method.as_str())
    {
        return Err(ApiError::bad_request(
            "invalid_credential_revocation_request",
        ));
    }
    let authoritative_document: DidDocument = serde_json::from_value(
        record
            .get("didDocument")
            .cloned()
            .ok_or_else(|| ApiError::forbidden("credential_revocation_authority_unknown"))?,
    )
    .map_err(ApiError::internal)?;
    let resource_did = authoritative_document.id.as_str();
    let expected_controller = authoritative_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.controller_did.as_deref())
        .unwrap_or(resource_did);
    if challenge.controller_did != expected_controller {
        return Err(ApiError::forbidden(
            "credential_revocation_controller_not_current",
        ));
    }
    let method = find_relationship_method(
        &request.controller_did_document,
        VerificationRelationship::CapabilityInvocation,
        Some(&challenge.verification_method),
    )
    .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    let verifying_key = verifying_key_from_method(method)
        .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    if expected_controller == resource_did {
        let expected_hash =
            hash_json_with_suite(state.signing_key.crypto_suite(), &authoritative_document)
                .map_err(ApiError::internal)?;
        let actual_hash = hash_json_with_suite(
            state.signing_key.crypto_suite(),
            &request.controller_did_document,
        )
        .map_err(ApiError::internal)?;
        if expected_hash != actual_hash {
            return Err(ApiError::forbidden(
                "credential_revocation_controller_not_current",
            ));
        }
    } else {
        let access = record
            .get("registrationCredentialAccess")
            .and_then(Value::as_object)
            .ok_or_else(|| ApiError::forbidden("credential_revocation_authority_unknown"))?;
        let method_hash = hash_json_with_suite(state.signing_key.crypto_suite(), method)
            .map_err(ApiError::internal)?;
        if access.get("controllerDid").and_then(Value::as_str) != Some(expected_controller)
            || access
                .get("verifiedVerificationMethod")
                .and_then(Value::as_str)
                != Some(challenge.verification_method.as_str())
            || access
                .get("verifiedControllerMethodHash")
                .and_then(Value::as_str)
                != Some(method_hash.as_str())
        {
            return Err(ApiError::forbidden(
                "credential_revocation_controller_not_current",
            ));
        }
    }
    verify_payload_with_proof(challenge, &request.proof, &verifying_key)
        .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    verify_and_store_nonce(
        &state.config.paths.credential_revocation_nonce_file,
        &challenge.nonce,
        challenge.created,
        Utc::now(),
        600,
    )
    .map_err(|error| {
        if error.to_string().contains("nonce_replayed") {
            ApiError::forbidden("credential_revocation_replay")
        } else {
            ApiError::bad_request("invalid_credential_revocation_request")
        }
    })
}

pub(crate) fn parse_revocation_publish_mode(
    value: &str,
) -> std::result::Result<CredentialRevocationPublishMode, ApiError> {
    match value {
        "root_proxy" => Ok(CredentialRevocationPublishMode::RootProxy),
        "root_or_issuer" => Ok(CredentialRevocationPublishMode::RootOrIssuer),
        "issuer_direct" => Ok(CredentialRevocationPublishMode::IssuerDirect),
        _ => Err(ApiError::internal(anyhow!(
            "credential_revocation_publish_mode_invalid"
        ))),
    }
}

pub(crate) fn new_credential_revocation_outbox(
    state: &AppState,
    credential_id: &str,
    reason_code: &str,
    created_at: DateTime<Utc>,
) -> std::result::Result<CredentialRevocationOutboxRecord, ApiError> {
    let config = &state.config.security.credential_revocation;
    let issuer_state_id = config
        .issuer_state_id
        .clone()
        .ok_or_else(|| ApiError::unavailable("credential_revocation_issuer_state_missing"))?;
    Ok(CredentialRevocationOutboxRecord {
        request_id: request_id("credential-revocation"),
        issuer_did: state.did.clone(),
        issuer_state_id: oan_protocol::canonical_hex_32(&issuer_state_id)
            .map_err(ApiError::bad_request)?,
        credential_id_digest: oan_protocol::credential_id_digest_hex(&state.did, credential_id),
        publish_mode: parse_revocation_publish_mode(&config.publish_mode)?,
        publish_config_version: config.publish_config_version,
        reason_code: reason_code.to_owned(),
        status: CredentialRevocationDeliveryStatus::Ready,
        attempts: 0,
        created_at,
        next_attempt_at: None,
        last_error: None,
        transaction_digest: None,
        issuer_sequence: None,
        checkpoint: None,
        confirmed_at: None,
    })
}

pub(crate) fn spawn_credential_revocation_worker(state: AppState) {
    if !state.config.security.credential_revocation.enabled {
        return;
    }
    tokio::spawn(async move {
        if let Err(error) = recover_credential_revocation_pending(&state).await {
            eprintln!("credential revocation recovery failed: {error}");
        }
        loop {
            let next = {
                let mut pending = state.revocation_pending.lock().await;
                pending.pop_first()
            };
            if let Some(resource_did) = next {
                if process_credential_revocation(&state, &resource_did)
                    .await
                    .is_err()
                {
                    tokio::time::sleep(std::time::Duration::from_secs(
                        state
                            .config
                            .security
                            .credential_revocation
                            .retry_seconds
                            .max(1),
                    ))
                    .await;
                    state.revocation_pending.lock().await.insert(resource_did);
                }
                continue;
            }
            state.revocation_notify.notified().await;
        }
    });
}

pub(crate) async fn recover_credential_revocation_pending(state: &AppState) -> Result<usize> {
    let mut cursor = None;
    let mut recovered = 0usize;
    loop {
        let page = read_resource_record_page(
            state,
            cursor.as_ref(),
            CREDENTIAL_REVOCATION_RECOVERY_PAGE_SIZE,
        )
        .await?;
        let mut page_pending = Vec::new();
        for record in page.items {
            let issuance = issuance_state_from_record(&record).map_err(|error| {
                anyhow!(
                    "credential_revocation_recovery_invalid_record:{}",
                    error.message
                )
            })?;
            if issuance.revocation_outbox.values().any(|item| {
                item.status != CredentialRevocationDeliveryStatus::Confirmed
                    && item.status != CredentialRevocationDeliveryStatus::DeadLetter
            }) {
                let resource_did = record
                    .get("resourceDid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow!("credential_revocation_recovery_resource_did_missing")
                    })?;
                page_pending.push(resource_did.to_owned());
            }
        }
        recovered = recovered.saturating_add(page_pending.len());
        state.revocation_pending.lock().await.extend(page_pending);
        let Some(next_cursor) = page.next_cursor else {
            return Ok(recovered);
        };
        cursor = Some(next_cursor);
    }
}

pub(crate) async fn process_credential_revocation(
    state: &AppState,
    resource_did: &str,
) -> Result<()> {
    let record = read_resource_record(state, resource_did)
        .await?
        .ok_or_else(|| anyhow!("resource_not_found"))?;
    let issuance = issuance_state_from_record(&record).map_err(|error| anyhow!(error.message))?;
    let pending = issuance
        .revocation_outbox
        .iter()
        .find(|(_, item)| {
            item.status != CredentialRevocationDeliveryStatus::Confirmed
                && item.status != CredentialRevocationDeliveryStatus::DeadLetter
        })
        .map(|(key, item)| (key.clone(), item.clone()));
    let Some((outbox_key, pending_outbox)) = pending else {
        return Ok(());
    };
    if let Some(next_attempt_at) = pending_outbox.next_attempt_at {
        if next_attempt_at > Utc::now() {
            let wait = (next_attempt_at - Utc::now())
                .to_std()
                .unwrap_or_else(|_| std::time::Duration::from_secs(1));
            tokio::time::sleep(wait).await;
        }
    }
    let outbox = prepare_credential_revocation_attempt(state, resource_did, &outbox_key).await?;
    let payload = CredentialRevocationPublishPayload {
        issuer_did: state.did.clone(),
        issuer_state_id: outbox.issuer_state_id.clone(),
        credential_id_digest: outbox.credential_id_digest.clone(),
        idempotency_key: outbox_key.clone(),
        publish_config_version: outbox.publish_config_version,
    };
    let published = match publish_credential_revocation(state, &outbox, &payload).await {
        Ok(published) => published,
        Err(error) => {
            update_credential_revocation_failure(
                state,
                resource_did,
                &outbox_key,
                &error.to_string(),
            )
            .await?;
            return Err(error);
        }
    };
    let _guard = state.credential_issuance_lock.lock().await;
    let mut record = read_resource_record(state, resource_did)
        .await?
        .ok_or_else(|| anyhow!("resource_not_found"))?;
    let mut issuance =
        issuance_state_from_record(&record).map_err(|error| anyhow!(error.message))?;
    if let Some(item) = issuance.revocation_outbox.get_mut(&outbox_key) {
        item.transaction_digest = published.transaction_digest;
        item.issuer_sequence = published.issuer_sequence;
        item.checkpoint = published.checkpoint;
        item.status = match published.status {
            CredentialRevocationPublishResultStatus::Confirmed => {
                item.confirmed_at = Some(Utc::now());
                CredentialRevocationDeliveryStatus::Confirmed
            }
            CredentialRevocationPublishResultStatus::Rejected => {
                item.last_error = published.error_code;
                CredentialRevocationDeliveryStatus::DeadLetter
            }
            CredentialRevocationPublishResultStatus::Accepted
            | CredentialRevocationPublishResultStatus::Pending => {
                item.next_attempt_at = Some(
                    Utc::now()
                        + Duration::seconds(
                            state.config.security.credential_revocation.retry_seconds as i64,
                        ),
                );
                CredentialRevocationDeliveryStatus::Retry
            }
        };
    }
    let has_pending = issuance.revocation_outbox.values().any(|item| {
        item.status != CredentialRevocationDeliveryStatus::Confirmed
            && item.status != CredentialRevocationDeliveryStatus::DeadLetter
    });
    record["registrationCredentialIssuance"] = serde_json::to_value(issuance)?;
    write_resource_record(state, &record)
        .await
        .map_err(|error| anyhow!(error.message))?;
    if has_pending {
        state
            .revocation_pending
            .lock()
            .await
            .insert(resource_did.to_owned());
    }
    Ok(())
}

pub(crate) async fn prepare_credential_revocation_attempt(
    state: &AppState,
    resource_did: &str,
    outbox_key: &str,
) -> Result<CredentialRevocationOutboxRecord> {
    let _guard = state.credential_issuance_lock.lock().await;
    let mut record = read_resource_record(state, resource_did)
        .await?
        .ok_or_else(|| anyhow!("resource_not_found"))?;
    let mut issuance =
        issuance_state_from_record(&record).map_err(|error| anyhow!(error.message))?;
    let item = issuance
        .revocation_outbox
        .get_mut(outbox_key)
        .ok_or_else(|| anyhow!("credential_revocation_outbox_missing"))?;
    if matches!(
        item.status,
        CredentialRevocationDeliveryStatus::Confirmed
            | CredentialRevocationDeliveryStatus::DeadLetter
    ) {
        return Err(anyhow!("credential_revocation_outbox_terminal"));
    }
    let config = &state.config.security.credential_revocation;
    let issuer_state_id = config
        .issuer_state_id
        .as_deref()
        .ok_or_else(|| anyhow!("credential_revocation_issuer_state_missing"))?;
    let issuer_state_id =
        oan_protocol::canonical_hex_32(issuer_state_id).map_err(|error| anyhow!(error))?;
    if item.issuer_state_id != issuer_state_id {
        item.status = CredentialRevocationDeliveryStatus::DeadLetter;
        item.last_error = Some("credential_revocation_issuer_generation_changed".to_owned());
        item.next_attempt_at = None;
        record["registrationCredentialIssuance"] = serde_json::to_value(issuance)?;
        write_resource_record(state, &record)
            .await
            .map_err(|error| anyhow!(error.message))?;
        return Err(anyhow!("credential_revocation_issuer_state_changed"));
    }
    item.publish_mode = parse_revocation_publish_mode(&config.publish_mode)
        .map_err(|error| anyhow!(error.message))?;
    item.publish_config_version = config.publish_config_version;
    item.status = CredentialRevocationDeliveryStatus::Leased;
    item.attempts = item.attempts.saturating_add(1);
    item.next_attempt_at = None;
    let prepared = item.clone();
    record["registrationCredentialIssuance"] = serde_json::to_value(issuance)?;
    write_resource_record(state, &record)
        .await
        .map_err(|error| anyhow!(error.message))?;
    Ok(prepared)
}

pub(crate) async fn publish_credential_revocation(
    state: &AppState,
    outbox: &CredentialRevocationOutboxRecord,
    payload: &CredentialRevocationPublishPayload,
) -> Result<oan_protocol::CredentialRevocationPublishResponse> {
    match outbox.publish_mode {
        CredentialRevocationPublishMode::IssuerDirect => {
            publish_credential_revocation_direct(state, payload).await
        }
        CredentialRevocationPublishMode::RootProxy => {
            match publish_credential_revocation_via_root(state, outbox, payload).await {
                Ok(response) => Ok(response),
                Err(error) => {
                    match query_root_credential_revocation(state, &outbox.request_id).await {
                        Ok(Some(response)) => Ok(response),
                        _ => Err(error),
                    }
                }
            }
        }
        CredentialRevocationPublishMode::RootOrIssuer => {
            match publish_credential_revocation_via_root(state, outbox, payload).await {
                Ok(response) => Ok(response),
                Err(root_error) => {
                    if let Ok(Some(response)) =
                        query_root_credential_revocation(state, &outbox.request_id).await
                    {
                        return Ok(response);
                    }
                    publish_credential_revocation_direct(state, payload)
                        .await
                        .map_err(|direct_error| {
                            anyhow!(
                                "credential_revocation_dual_publish_failed:root={root_error};direct={direct_error}"
                            )
                        })
                }
            }
        }
    }
}

pub(crate) async fn publish_credential_revocation_direct(
    state: &AppState,
    payload: &CredentialRevocationPublishPayload,
) -> Result<oan_protocol::CredentialRevocationPublishResponse> {
    let endpoint = state
        .config
        .security
        .credential_revocation
        .publisher_endpoint
        .as_deref()
        .ok_or_else(|| anyhow!("credential_revocation_direct_publisher_not_configured"))?;
    decode_credential_revocation_publish_response(
        state.client.post(endpoint).json(payload).send().await?,
    )
    .await
}

pub(crate) async fn publish_credential_revocation_via_root(
    state: &AppState,
    outbox: &CredentialRevocationOutboxRecord,
    payload: &CredentialRevocationPublishPayload,
) -> Result<oan_protocol::CredentialRevocationPublishResponse> {
    let envelope = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: outbox.request_id.clone(),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_CREDENTIAL_REVOCATION_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH.to_owned(),
        aud: state.config.security.upstream.root_did.clone(),
        payload,
        creator: state.did.clone(),
        verification_method: format!("{}#key-1", state.did),
        signing_key: &state.signing_key,
        nonce: request_nonce("credential-revocation-publish"),
    })?;
    let request = CredentialRevocationPublishRequest {
        payload: payload.clone(),
        envelope,
    };
    decode_credential_revocation_publish_response(
        state
            .client
            .post(format!(
                "{}{}",
                state.config.upstream.root_endpoint.trim_end_matches('/'),
                PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH
            ))
            .json(&request)
            .send()
            .await?,
    )
    .await
}

pub(crate) async fn query_root_credential_revocation(
    state: &AppState,
    request_id: &str,
) -> Result<Option<oan_protocol::CredentialRevocationPublishResponse>> {
    let response = state
        .client
        .get(format!(
            "{}/root/credential-revocations/{request_id}",
            state.config.upstream.root_endpoint.trim_end_matches('/')
        ))
        .send()
        .await?;
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(anyhow!("credential_revocation_publisher_rejected"));
    }
    Ok(Some(response.json().await?))
}

pub(crate) async fn decode_credential_revocation_publish_response(
    response: reqwest::Response,
) -> Result<oan_protocol::CredentialRevocationPublishResponse> {
    if !response.status().is_success() {
        return Err(anyhow!("credential_revocation_publisher_rejected"));
    }
    Ok(response.json().await?)
}

pub(crate) async fn update_credential_revocation_failure(
    state: &AppState,
    resource_did: &str,
    outbox_key: &str,
    error: &str,
) -> Result<()> {
    let _guard = state.credential_issuance_lock.lock().await;
    let mut record = read_resource_record(state, resource_did)
        .await?
        .ok_or_else(|| anyhow!("resource_not_found"))?;
    let mut issuance =
        issuance_state_from_record(&record).map_err(|error| anyhow!(error.message))?;
    if let Some(item) = issuance.revocation_outbox.get_mut(outbox_key) {
        item.status = CredentialRevocationDeliveryStatus::Retry;
        item.last_error = Some(error.to_owned());
        item.next_attempt_at = Some(
            Utc::now()
                + Duration::seconds(
                    state
                        .config
                        .security
                        .credential_revocation
                        .retry_seconds
                        .max(1) as i64,
                ),
        );
    }
    record["registrationCredentialIssuance"] = serde_json::to_value(issuance)?;
    write_resource_record(state, &record)
        .await
        .map_err(|error| anyhow!(error.message))
}
