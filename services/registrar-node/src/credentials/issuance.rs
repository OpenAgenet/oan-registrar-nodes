// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn issue_resource_registration_credential(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
    did_document_hash: &str,
    credential_id: &str,
    status_id: &str,
    issued_at: DateTime<Utc>,
) -> std::result::Result<Value, ApiError> {
    let key_id = credential_signing_method(state)?;
    let authorized_domains = submission
        .did_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default();
    let external_identifiers = submission
        .did_document
        .oan_metadata
        .as_ref()
        .map(|metadata| {
            metadata
                .external_identifiers
                .iter()
                .map(|identifier| json!({ "id": identifier.id }))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let subject_type = submission
        .did_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.subject_type.clone())
        .ok_or_else(|| ApiError::bad_request("resource_subject_type_missing"))?;
    let subject = ResourceRegistrationCredentialSubject {
        id: submission.resource_did.clone(),
        resource_type: submission.resource_type.clone(),
        subject_type,
        registrar_did: state.did.clone(),
        did_document_hash: did_document_hash.to_owned(),
        metadata_hash: submission.metadata_hash.clone(),
        package_hash: submission.package_hash.clone(),
        package_version: submission.package_version.clone(),
        hash_algorithm: submission.hash_algorithm.clone(),
        authorized_domains,
        external_identifiers: external_identifiers
            .into_iter()
            .filter_map(|value| {
                value
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|id| ExternalIdentifierReference { id: id.to_owned() })
            })
            .collect(),
        lifecycle_state: submission.metadata["lifecycleState"]
            .as_str()
            .unwrap_or("active")
            .to_owned(),
    };
    sign_resource_registration_credential(
        state,
        subject,
        credential_id,
        status_id,
        issued_at,
        &key_id,
    )
}

pub(crate) fn credential_signing_method(state: &AppState) -> std::result::Result<String, ApiError> {
    if let CredentialSigningKey::MlDsa44(key) = &state.credential_signing_key {
        return Ok(key.verification_method().to_owned());
    }
    let document: DidDocument = state
        .data
        .read("did-document.json")
        .map_err(ApiError::internal)?;
    let expected_multibase = ed25519_public_key_multibase(&state.signing_key.verifying_key())
        .map_err(ApiError::internal)?;
    document
        .verification_method
        .iter()
        .find(|method| {
            method.method_type == "Multikey"
                && method.controller == state.did
                && method.public_key_jwk.is_none()
                && method.public_key_multibase.as_deref() == Some(expected_multibase.as_str())
                && document
                    .assertion_method
                    .iter()
                    .any(|method_id| method_id == &method.id)
        })
        .map(|method| method.id.clone())
        .ok_or_else(|| ApiError::internal(anyhow!("registrar_credential_multikey_missing")))
}

pub(crate) fn sign_resource_registration_credential(
    state: &AppState,
    subject: ResourceRegistrationCredentialSubject,
    credential_id: &str,
    status_id: &str,
    issued_at: DateTime<Utc>,
    key_id: &str,
) -> std::result::Result<Value, ApiError> {
    let subject_did = subject.id.clone();
    let mut credential = OanResourceRegistrationCredential {
        context: OAN_VC_CONTEXTS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        id: credential_id.to_owned(),
        credential_type: vec![
            "VerifiableCredential".to_owned(),
            VC_RESOURCE_REGISTRATION.to_owned(),
        ],
        issuer: state.did.clone(),
        valid_from: issued_at,
        valid_until: None,
        credential_subject: subject,
        credential_status: Some(CredentialStatusReference {
            id: credential_status_url(&state.config.server, status_id),
            status_type: "OANCredentialStatus".to_owned(),
            credential_id: Some(credential_id.to_owned()),
            subject_did: Some(subject_did),
            issuer_did: Some(state.did.clone()),
            extra: Default::default(),
        }),
        credential_schema: Some(CredentialSchemaReference {
            id: format!(
                "https://www.openagenet.xyz/schemas/credentials/{VC_RESOURCE_REGISTRATION}.json"
            ),
            schema_type: "JsonSchema".to_owned(),
        }),
        proof: CredentialProof {
            context: OAN_VC_CONTEXTS.map(str::to_owned).to_vec(),
            proof_type: "DataIntegrityProof".to_owned(),
            cryptosuite: "eddsa-jcs-2022".to_owned(),
            created: issued_at,
            verification_method: key_id.to_owned(),
            proof_purpose: "assertionMethod".to_owned(),
            proof_value: "z1".to_owned(),
        },
    };
    let mut unsigned = serde_json::to_value(&credential).map_err(ApiError::internal)?;
    unsigned
        .as_object_mut()
        .expect("credential serializes as object")
        .remove("proof");
    if let CredentialSigningKey::MlDsa44(key) = &state.credential_signing_key {
        unsigned["proof"] =
            sign_mldsa44_jcs_credential(&unsigned, issued_at, key).map_err(ApiError::internal)?;
        let parsed: OanResourceRegistrationCredential =
            serde_json::from_value(unsigned.clone()).map_err(ApiError::internal)?;
        validate_resource_registration_credential(&parsed).map_err(ApiError::internal)?;
        return Ok(unsigned);
    }
    credential.proof =
        sign_eddsa_jcs_credential(&unsigned, key_id.to_owned(), issued_at, &state.signing_key)
            .map_err(ApiError::internal)?;
    validate_resource_registration_credential(&credential).map_err(ApiError::internal)?;
    serde_json::to_value(credential).map_err(ApiError::internal)
}

pub(crate) fn credential_status_url(config: &ServerConfig, status_id: &str) -> String {
    format!(
        "{}/credentials/{}/status",
        config
            .credential_status_base_url
            .as_deref()
            .or(config.endpoint.as_deref())
            .unwrap_or("http://127.0.0.1:8000")
            .trim_end_matches('/'),
        status_id
    )
}

pub(crate) fn issue_resource_registration_credential_from_record(
    state: &AppState,
    record: &Value,
    credential_id: &str,
    status_id: &str,
    issued_at: DateTime<Utc>,
) -> std::result::Result<Value, ApiError> {
    let did_document: DidDocument = serde_json::from_value(
        record
            .get("didDocument")
            .cloned()
            .ok_or_else(|| ApiError::bad_request("resource_did_document_missing"))?,
    )
    .map_err(ApiError::internal)?;
    let metadata = did_document
        .oan_metadata
        .as_ref()
        .ok_or_else(|| ApiError::bad_request("resource_metadata_missing"))?;
    let subject = ResourceRegistrationCredentialSubject {
        id: required_record_string(record, "resourceDid")?,
        resource_type: serde_json::from_value(
            record
                .get("resourceType")
                .cloned()
                .ok_or_else(|| ApiError::bad_request("resource_type_missing"))?,
        )
        .map_err(ApiError::internal)?,
        subject_type: metadata.subject_type.clone(),
        registrar_did: state.did.clone(),
        did_document_hash: required_record_string(record, "didDocumentHash")?,
        metadata_hash: required_record_string(record, "metadataHash")?,
        package_hash: required_record_string(record, "packageHash")?,
        package_version: required_record_string(record, "packageVersion")?,
        hash_algorithm: "sha256".to_owned(),
        authorized_domains: metadata.authorized_domains.clone(),
        external_identifiers: metadata
            .external_identifiers
            .iter()
            .map(|value| ExternalIdentifierReference {
                id: value.id.clone(),
            })
            .collect(),
        lifecycle_state: metadata
            .lifecycle_state
            .clone()
            .unwrap_or_else(|| "active".to_owned()),
    };
    sign_resource_registration_credential(
        state,
        subject,
        credential_id,
        status_id,
        issued_at,
        &credential_signing_method(state)?,
    )
}

pub(crate) fn required_record_string(
    record: &Value,
    field: &str,
) -> std::result::Result<String, ApiError> {
    record
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ApiError::bad_request(format!("resource_{field}_missing")))
}

pub(crate) fn issuance_state_from_record(
    record: &Value,
) -> std::result::Result<RegistrationCredentialIssuanceState, ApiError> {
    if let Some(value) = record.get("registrationCredentialIssuance") {
        return serde_json::from_value(value.clone()).map_err(ApiError::internal);
    }
    let Some(credential) = record.get("registrationCredential") else {
        return Ok(RegistrationCredentialIssuanceState::default());
    };
    if validate_current_credential_structure(credential).is_err() {
        return Ok(RegistrationCredentialIssuanceState::default());
    }
    let credential_id = credential
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::internal(anyhow!("current_credential_id_missing")))?
        .to_owned();
    let status_url = credential
        .pointer("/credentialStatus/id")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::internal(anyhow!("current_credential_status_missing")))?;
    let status_id = status_url
        .trim_end_matches('/')
        .split('/')
        .nth_back(1)
        .ok_or_else(|| ApiError::internal(anyhow!("current_credential_status_invalid")))?
        .to_owned();
    let issued_at = credential
        .get("validFrom")
        .and_then(Value::as_str)
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc))
        .ok_or_else(|| ApiError::internal(anyhow!("current_credential_valid_from_invalid")))?;
    let digest = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, credential).map_err(ApiError::internal)?
    );
    let mut result = RegistrationCredentialIssuanceState::default();
    result.ledger.generation = 1;
    result.ledger.current_credential_id = Some(credential_id.clone());
    result.ledger.credentials.insert(
        credential_id.clone(),
        CredentialGenerationRecord {
            generation: 1,
            credential_id,
            status_id,
            status: CredentialGenerationStatus::Active,
            reason: None,
            previous_credential_id: None,
            replacement_credential_id: None,
            issued_at,
            status_updated_at: Some(issued_at),
            credential_digest: digest,
        },
    );
    Ok(result)
}

pub(crate) fn credential_fact_digest(
    state: &AppState,
    record: &Value,
) -> std::result::Result<String, ApiError> {
    let facts = json!({
        "resourceDid": record.get("resourceDid"),
        "resourceType": record.get("resourceType"),
        "didDocumentHash": record.get("didDocumentHash"),
        "metadataHash": record.get("metadataHash"),
        "packageHash": record.get("packageHash"),
        "packageVersion": record.get("packageVersion"),
        "didDocument": record.get("didDocument"),
        "rootResponse": record.get("rootResponse"),
    });
    Ok(format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &facts)
            .map_err(ApiError::internal)?
    ))
}

pub(crate) fn validate_registration_credential_issue_eligibility(
    record: &Value,
) -> std::result::Result<(), ApiError> {
    let did_document: DidDocument = serde_json::from_value(
        record
            .get("didDocument")
            .cloned()
            .ok_or_else(|| ApiError::forbidden("credential_issue_resource_state_unknown"))?,
    )
    .map_err(|_| ApiError::forbidden("credential_issue_resource_state_unknown"))?;
    let lifecycle_state = did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.lifecycle_state.as_deref())
        .unwrap_or("active");
    if lifecycle_state != "active" {
        return Err(ApiError::forbidden("credential_issue_resource_not_active"));
    }
    if record
        .pointer("/rootResponse/status")
        .and_then(Value::as_str)
        != Some("resource-verified-and-queued")
    {
        return Err(ApiError::forbidden(
            "credential_issue_root_acceptance_unknown",
        ));
    }
    Ok(())
}

pub(crate) fn random_uuid_v4() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub(crate) fn random_opaque_status_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|value| format!("{value:02x}")).collect()
}

pub(crate) async fn api_issue_registration_credential(
    State(state): State<AppState>,
    AxumPath(resource_did): AxumPath<String>,
    Json(request): Json<RegistrationCredentialIssueRequest>,
) -> ApiResult<Value> {
    let issuer_lease = acquire_credential_issuer_lease(&state)
        .await
        .map_err(|_| ApiError::unavailable("credential_issuer_not_ready"))?;
    verify_registration_credential_issue_request(&state, &resource_did, &request).await?;
    let issuance_request = json!({
        "resourceDid": request.challenge.resource_did,
        "controllerDid": request.challenge.controller_did,
        "verificationMethod": request.challenge.verification_method,
        "purpose": request.challenge.purpose,
        "audience": request.challenge.audience,
        "control": request.challenge.control,
    });
    let request_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &issuance_request)
            .map_err(ApiError::internal)?
    );
    let scope = format!(
        "{}|{}|{}|{:?}|{}",
        state.did,
        resource_did,
        request.challenge.controller_did,
        request.challenge.control.operation,
        request.challenge.control.idempotency_key
    );
    let (intent_id, credential_id, status_id, issued_at, generation, fact_digest) = {
        let _guard = state.credential_issuance_lock.lock().await;
        let mut record = read_resource_record(&state, &resource_did)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
        let mut issuance = issuance_state_from_record(&record)?;
        if let Some(result) = issuance.ledger.idempotency.get(&scope) {
            if result.request_digest != request_digest {
                return Err(ApiError::bad_request(
                    "credential_issue_idempotency_conflict",
                ));
            }
            return issuance
                .responses
                .get(&scope)
                .cloned()
                .map(Json)
                .ok_or_else(|| ApiError::internal(anyhow!("credential_issue_result_missing")));
        }
        if let Some(intent) = issuance.ledger.intents.values().find(|intent| {
            intent.status == CredentialIssuanceIntentStatus::Preparing
                && intent.idempotency_scope == scope
        }) {
            if intent.request_digest != request_digest {
                return Err(ApiError::bad_request(
                    "credential_issue_idempotency_conflict",
                ));
            }
            (
                intent.intent_id.clone(),
                intent.credential_id.clone(),
                intent.status_id.clone(),
                intent.created_at,
                intent.generation,
                intent.fact_digest.clone(),
            )
        } else {
            if issuance
                .ledger
                .intents
                .values()
                .any(|intent| intent.status == CredentialIssuanceIntentStatus::Preparing)
            {
                return Err(ApiError::bad_request("credential_issue_in_progress"));
            }
            issuance
                .ledger
                .validate_operation(&request.challenge.control)
                .map_err(ApiError::bad_request)?;
            let intent_id = request_id("credential-issue-intent");
            let credential_id = format!("urn:uuid:{}", random_uuid_v4());
            let status_id = random_opaque_status_id();
            let issued_at = Utc::now();
            let generation = issuance.ledger.generation + 1;
            let fact_digest = credential_fact_digest(&state, &record)?;
            issuance.ledger.intents.insert(
                intent_id.clone(),
                CredentialIssuanceIntent {
                    intent_id: intent_id.clone(),
                    operation: request.challenge.control.operation,
                    idempotency_scope: scope.clone(),
                    request_digest: request_digest.clone(),
                    fact_digest: fact_digest.clone(),
                    generation,
                    credential_id: credential_id.clone(),
                    status_id: status_id.clone(),
                    status: CredentialIssuanceIntentStatus::Preparing,
                    created_at: issued_at,
                    completed_at: None,
                },
            );
            record["registrationCredentialIssuance"] =
                serde_json::to_value(&issuance).map_err(ApiError::internal)?;
            assert_credential_issuer_lease(&state, issuer_lease.as_ref())
                .await
                .map_err(|_| ApiError::unavailable("credential_issuer_lease_lost"))?;
            write_resource_record(&state, &record).await?;
            (
                intent_id,
                credential_id,
                status_id,
                issued_at,
                generation,
                fact_digest,
            )
        }
    };

    let snapshot = read_resource_record(&state, &resource_did)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
    let credential = issue_resource_registration_credential_from_record(
        &state,
        &snapshot,
        &credential_id,
        &status_id,
        issued_at,
    )?;
    let credential_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &credential)
            .map_err(ApiError::internal)?
    );
    let response = json!({
        "status": "issued",
        "operation": request.challenge.control.operation,
        "resourceDid": resource_did,
        "generation": generation,
        "credential": credential,
    });
    let response_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &response)
            .map_err(ApiError::internal)?
    );
    {
        let _guard = state.credential_issuance_lock.lock().await;
        let mut record = read_resource_record(&state, &resource_did)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
        let mut issuance = issuance_state_from_record(&record)?;
        if credential_fact_digest(&state, &record)? != fact_digest {
            if let Some(intent) = issuance.ledger.intents.get_mut(&intent_id) {
                intent.status = CredentialIssuanceIntentStatus::Stale;
            }
            record["registrationCredentialIssuance"] =
                serde_json::to_value(issuance).map_err(ApiError::internal)?;
            assert_credential_issuer_lease(&state, issuer_lease.as_ref())
                .await
                .map_err(|_| ApiError::unavailable("credential_issuer_lease_lost"))?;
            write_resource_record(&state, &record).await?;
            return Err(ApiError::bad_request("credential_issue_intent_stale"));
        }
        let previous_credential_id = issuance.ledger.current_credential_id.clone();
        let completed_at = Utc::now();
        issuance
            .ledger
            .complete(&intent_id, credential_digest, response_digest, completed_at)
            .map_err(ApiError::bad_request)?;
        let mut revocation_queued = false;
        if state.config.security.credential_revocation.enabled
            && request.challenge.control.operation == CredentialIssueOperation::Reissue
        {
            if let Some(previous_id) = previous_credential_id {
                let previous = issuance
                    .ledger
                    .credentials
                    .get(&previous_id)
                    .ok_or_else(|| {
                        ApiError::internal(anyhow!("credential_issue_previous_missing"))
                    })?;
                if previous.reason.as_deref() == Some("superseded") {
                    let outbox_key = format!("superseded:{previous_id}");
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        issuance.revocation_outbox.entry(outbox_key)
                    {
                        entry.insert(new_credential_revocation_outbox(
                            &state,
                            &previous_id,
                            "superseded",
                            completed_at,
                        )?);
                        revocation_queued = true;
                    }
                }
            }
        }
        issuance.responses.insert(scope, response.clone());
        record["registrationCredential"] = response["credential"].clone();
        record["registrationCredentialIssuance"] =
            serde_json::to_value(issuance).map_err(ApiError::internal)?;
        assert_credential_issuer_lease(&state, issuer_lease.as_ref())
            .await
            .map_err(|_| ApiError::unavailable("credential_issuer_lease_lost"))?;
        write_resource_record(&state, &record).await?;
        if let Err(error) = write_credential_status_index(&state, &status_id, &resource_did).await {
            eprintln!(
                "credential {} issued but status index update is pending: {error}",
                credential_id
            );
        }
        if revocation_queued {
            state
                .revocation_pending
                .lock()
                .await
                .insert(resource_did.clone());
            state.revocation_notify.notify_one();
        }
    }
    Ok(Json(response))
}

pub(crate) async fn verify_registration_credential_issue_request(
    state: &AppState,
    resource_did: &str,
    request: &RegistrationCredentialIssueRequest,
) -> std::result::Result<(), ApiError> {
    let challenge = &request.challenge;
    challenge
        .control
        .validate()
        .map_err(ApiError::bad_request)?;
    if challenge.resource_did != resource_did
        || challenge.purpose != PURPOSE_REGISTRATION_CREDENTIAL_ISSUE
        || challenge.audience != state.did
        || challenge.nonce.len() < 16
        || challenge.created
            > Utc::now() + Duration::seconds(REGISTRATION_CREDENTIAL_ISSUE_MAX_CLOCK_SKEW_SECONDS)
        || Utc::now()
            > challenge.created
                + Duration::seconds(REGISTRATION_CREDENTIAL_ISSUE_MAX_CLOCK_SKEW_SECONDS)
        || request.controller_did_document.id != challenge.controller_did
        || request.proof.proof_purpose != "capabilityInvocation"
        || request.proof.creator != challenge.verification_method
        || request.proof.verification_method.as_deref()
            != Some(challenge.verification_method.as_str())
    {
        return Err(ApiError::bad_request(
            "invalid_registration_credential_issue_request",
        ));
    }
    let record = read_resource_record(state, resource_did)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
    validate_registration_credential_issue_eligibility(&record)?;
    let authoritative_document: DidDocument = serde_json::from_value(
        record
            .get("didDocument")
            .cloned()
            .ok_or_else(|| ApiError::forbidden("credential_issue_authority_unknown"))?,
    )
    .map_err(ApiError::internal)?;
    let expected_controller = authoritative_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.controller_did.as_deref())
        .unwrap_or(resource_did);
    if challenge.controller_did != expected_controller {
        return Err(ApiError::forbidden(
            "credential_issue_controller_not_current",
        ));
    }
    let method = find_relationship_method(
        &request.controller_did_document,
        VerificationRelationship::CapabilityInvocation,
        Some(&challenge.verification_method),
    )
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
                "credential_issue_controller_not_current",
            ));
        }
    } else {
        let access = record
            .get("registrationCredentialAccess")
            .and_then(Value::as_object)
            .ok_or_else(|| ApiError::forbidden("credential_issue_authority_unknown"))?;
        if access.get("controllerDid").and_then(Value::as_str) != Some(expected_controller)
            || access
                .get("verifiedVerificationMethod")
                .and_then(Value::as_str)
                != Some(challenge.verification_method.as_str())
            || access
                .get("verifiedControllerMethodHash")
                .and_then(Value::as_str)
                != Some(
                    hash_json_with_suite(state.signing_key.crypto_suite(), method)
                        .map_err(ApiError::internal)?
                        .as_str(),
                )
        {
            return Err(ApiError::forbidden(
                "credential_issue_controller_not_current",
            ));
        }
    }
    verify_payload_with_proof(challenge, &request.proof, &verifying_key)
        .map_err(|_| ApiError::unauthorized("invalid_controller_signature"))?;
    verify_and_store_nonce(
        &state.config.paths.registration_credential_query_nonce_file,
        &challenge.nonce,
        challenge.created,
        Utc::now(),
        REGISTRATION_CREDENTIAL_QUERY_NONCE_TTL_SECONDS,
    )
    .map_err(|error| {
        if error.to_string().contains("nonce_replayed") {
            ApiError::forbidden("registration_credential_issue_replay")
        } else {
            ApiError::bad_request("invalid_registration_credential_issue_request")
        }
    })
}
