// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn register_resource_raw(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let did_document = payload
        .get("didDocument")
        .cloned()
        .ok_or_else(|| ApiError::bad_request("did_document_missing"))?;
    let verified_did_document = verify_registration_did_document_for_wire(did_document).await?;
    let submission: ResourceRegistrationSubmission = serde_json::from_value(payload)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    register_resource_with_raw_document(state, submission, verified_did_document).await
}


pub(super) async fn register_resource_with_raw_document(
    state: AppState,
    submission: ResourceRegistrationSubmission,
    verified_did_document: VerifiedWireDidDocument,
) -> ApiResult<Value> {
    let issuer_lease = acquire_credential_issuer_lease(&state)
        .await
        .map_err(|_| ApiError::unavailable("credential_issuer_not_ready"))?;
    validate_resource_routing_code(&submission.resource_did, &state.did)
        .map_err(ApiError::bad_request)?;
    submission.validate_shape().map_err(ApiError::bad_request)?;
    verify_subject_control_for_submission(&state, &submission)
        .await
        .map_err(ApiError::bad_request)?;
    verify_controller_authorization_for_submission(&state, &submission)
        .await
        .map_err(ApiError::bad_request)?;
    let authorized_domains =
        validate_resource_authorized_domains_for_registrar(&state, &submission)?;
    let request = build_resource_verify_and_publish_request_with_raw(
        &state,
        submission.clone(),
        verified_did_document.as_value().clone(),
    )?;
    let response = state
        .client
        .post(format!(
            "{}{}",
            state.config.upstream.root_endpoint, PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH
        ))
        .json(&request)
        .send()
        .await
        .map_err(ApiError::internal)?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        return Err(ApiError {
            status,
            message: body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("root_resource_registration_failed")
                .to_owned(),
        });
    }
    validate_root_acceptance_response(&body, &submission)?;
    let did_document_hash =
        hash_json_with_suite(state.signing_key.crypto_suite(), &submission.did_document)
            .map_err(ApiError::internal)?;
    let credential_id = format!("urn:uuid:{}", random_uuid_v4());
    let status_id = random_opaque_status_id();
    let issued_at = Utc::now();
    let registration_credential = issue_resource_registration_credential(
        &state,
        &submission,
        &did_document_hash,
        &credential_id,
        &status_id,
        issued_at,
    )?;
    let credential_digest = format!(
        "sha256:{}",
        hash_json_with_suite(state.signing_key.crypto_suite(), &registration_credential)
            .map_err(ApiError::internal)?
    );
    let mut issuance = RegistrationCredentialIssuanceState::default();
    issuance.ledger.generation = 1;
    issuance.ledger.current_credential_id = Some(credential_id.clone());
    issuance.ledger.credentials.insert(
        credential_id.clone(),
        CredentialGenerationRecord {
            generation: 1,
            credential_id: credential_id.clone(),
            status_id: status_id.clone(),
            status: CredentialGenerationStatus::Active,
            reason: None,
            previous_credential_id: None,
            replacement_credential_id: None,
            issued_at,
            status_updated_at: Some(issued_at),
            credential_digest,
        },
    );
    let mut record = json!({
        "resourceDid": submission.resource_did,
        "resourceType": submission.resource_type,
        "packageVersion": submission.package_version,
        "didDocumentHash": did_document_hash,
        "metadataHash": submission.metadata_hash,
        "packageHash": submission.package_hash,
        "didDocument": submission.did_document,
        "authorizedDomains": authorized_domains,
        "registrationCredential": registration_credential,
        "registrationCredentialIssuance": issuance,
        "rootResponse": body,
        "submittedAt": chrono::Utc::now()
    });
    if let Some(access) = build_registration_credential_access(&state, &submission).await {
        record["registrationCredentialAccess"] = access;
    }
    assert_credential_issuer_lease(&state, issuer_lease.as_ref())
        .await
        .map_err(|_| ApiError::unavailable("credential_issuer_lease_lost"))?;
    write_resource_record(&state, &record).await?;
    if let Err(error) =
        write_credential_status_index(&state, &status_id, &submission.resource_did).await
    {
        eprintln!(
            "resource {} accepted but credential status index update is pending: {error}",
            submission.resource_did
        );
    }
    if submission
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.controller_did.as_deref())
        == Some(submission.resource_did.as_str())
    {
        if let Err(error) =
            upsert_controller_index_from_document(&state, &submission.did_document).await
        {
            eprintln!(
                "resource {} accepted but controller index update is pending: {error}",
                submission.resource_did
            );
        }
    }
    Ok(Json(json!({
        "status": "submitted",
        "resourceDid": record["resourceDid"],
        "resourceType": record["resourceType"],
        "registrationCredential": record["registrationCredential"],
        "rootResponse": record["rootResponse"]
    })))
}

pub(super) async fn verify_subject_control_for_submission(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
) -> std::result::Result<(), String> {
    let previous_version = submission
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.package_info.as_ref())
        .and_then(|package_info| package_info.previous_version.as_deref());
    let (trusted_document, authoritative_local_state) = if previous_version.is_none() {
        (std::borrow::Cow::Borrowed(&submission.did_document), true)
    } else {
        let record = match read_resource_record(state, &submission.resource_did).await {
            Ok(Some(record)) => record,
            Ok(None) => return Ok(()),
            Err(error) => {
                eprintln!(
                    "local subject state unavailable for {}; Root will decide: {error}",
                    submission.resource_did
                );
                return Ok(());
            }
        };
        let current_document: DidDocument = match record
            .get("didDocument")
            .cloned()
            .ok_or_else(|| "resource_record_did_document_missing".to_owned())
            .and_then(|value| {
                serde_json::from_value(value)
                    .map_err(|_| "resource_record_did_document_invalid".to_owned())
            }) {
            Ok(document) => document,
            Err(error) => {
                eprintln!(
                    "local subject state is unusable for {}; Root will decide: {error}",
                    submission.resource_did
                );
                return Ok(());
            }
        };
        let current_is_self = current_document
            .registration_controller()
            .map(|(controller, _)| controller == submission.resource_did)
            .unwrap_or(false);
        if current_is_self {
            (std::borrow::Cow::Owned(current_document), false)
        } else {
            (std::borrow::Cow::Borrowed(&submission.did_document), false)
        }
    };
    let result = verify_subject_control_proof_with_clock_skew(
        &submission.subject_control_proof,
        trusted_document.as_ref(),
        &DidControlVerificationContext {
            expected_subject_did: &submission.resource_did,
            expected_did_document_hash: &submission.did_document_hash,
            expected_registrar_did: &state.did,
            expected_purpose: "resource-registration",
            now: Utc::now(),
        },
        60,
    );
    match result {
        Ok(_) => Ok(()),
        Err(error) if !authoritative_local_state => {
            eprintln!(
                "local subject-control precheck deferred to Root for resource {}: {}",
                submission.resource_did, error
            );
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

pub(super) async fn verify_registration_did_document_for_wire(
    raw_did_document: Value,
) -> std::result::Result<VerifiedWireDidDocument, ApiError> {
    verify_did_document_proof_compatible_value_isolated(raw_did_document)
        .await
        .map_err(|error| ApiError::bad_request(error.to_string()))
}

pub(super) async fn verify_controller_authorization_for_submission(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
) -> std::result::Result<(), String> {
    let next_controller_did = submission
        .did_document
        .registration_controller()
        .map_err(|error| error.to_string())?
        .0;
    let current_record = match read_resource_record(state, &submission.resource_did).await {
        Ok(record) => record,
        Err(error) => {
            eprintln!(
                "local resource state unavailable for {}; Root will decide: {error}",
                submission.resource_did
            );
            return Ok(());
        }
    };
    let (authorizer_did, trusted_document, authoritative_local_state) = if let Some(record) =
        current_record
    {
        let current_document: DidDocument = match record
            .get("didDocument")
            .cloned()
            .ok_or_else(|| "resource_record_did_document_missing".to_owned())
            .and_then(|value| {
                serde_json::from_value(value)
                    .map_err(|_| "resource_record_did_document_invalid".to_owned())
            }) {
            Ok(document) => document,
            Err(error) => {
                eprintln!(
                    "local resource state is unusable for {}; Root will decide: {error}",
                    submission.resource_did
                );
                return Ok(());
            }
        };
        let current_controller_did = match current_document
            .registration_controller()
            .map_err(|error| error.to_string())
        {
            Ok((controller_did, _)) => controller_did,
            Err(error) => {
                eprintln!(
                    "local controller state is unusable for {}; Root will decide: {error}",
                    submission.resource_did
                );
                return Ok(());
            }
        };
        if current_controller_did == submission.resource_did {
            return Ok(());
        }
        let document = match read_registered_resource_document(state, &current_controller_did).await
        {
            Ok(Some(document)) => document,
            Ok(None) => return Ok(()),
            Err(error) => {
                eprintln!(
                    "local authorizer state is unusable for {}; Root will decide: {error}",
                    submission.resource_did
                );
                return Ok(());
            }
        };
        (current_controller_did, document, false)
    } else {
        if next_controller_did == submission.resource_did {
            return Ok(());
        }
        let bundle = submission
            .controller_authorization_proof
            .as_ref()
            .ok_or_else(|| "controller_authorization_proof_required".to_owned())?;
        let document = match read_registered_resource_document(state, &next_controller_did).await? {
            Some(document) => document,
            None => {
                if let Err(error) = validate_controller_index(
                    state,
                    &bundle.controller_did_document,
                    &bundle.challenge.verification_method,
                )
                .await
                {
                    eprintln!(
                        "local controller projection unavailable for {}; Root will decide: {error}",
                        submission.resource_did
                    );
                    return Ok(());
                }
                bundle.controller_did_document.clone()
            }
        };
        (next_controller_did, document, true)
    };
    let Some(bundle) = submission.controller_authorization_proof.as_ref() else {
        return if authoritative_local_state {
            Err("controller_authorization_proof_required".to_owned())
        } else {
            Ok(())
        };
    };
    let result = verify_controller_authorization_proof_with_document(
        bundle,
        &trusted_document,
        &ControllerAuthorizationVerificationContext {
            expected_resource_did: &submission.resource_did,
            expected_controller_did: &authorizer_did,
            expected_publisher_did: submission
                .did_document
                .oan_metadata
                .as_ref()
                .and_then(|metadata| metadata.publisher_did.as_deref()),
            expected_did_document_hash: &submission.did_document_hash,
            expected_metadata_hash: &submission.metadata_hash,
            expected_registrar_did: &state.did,
            expected_purpose: PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION,
            max_clock_skew_seconds: 60,
            now: Utc::now(),
        },
    );
    match result {
        Ok(_) => Ok(()),
        Err(error) if !authoritative_local_state => {
            eprintln!(
                "local controller precheck deferred to Root for resource {}: {}",
                submission.resource_did, error
            );
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

pub(super) fn validate_root_acceptance_response(
    body: &Value,
    submission: &ResourceRegistrationSubmission,
) -> std::result::Result<(), ApiError> {
    let matches = body.get("status").and_then(Value::as_str)
        == Some("resource-verified-and-queued")
        && body.get("resourceDid").and_then(Value::as_str)
            == Some(submission.resource_did.as_str())
        && body.get("packageVersion").and_then(Value::as_str)
            == Some(submission.package_version.as_str())
        && body.get("didDocumentHash").and_then(Value::as_str)
            == Some(submission.did_document_hash.as_str())
        && body.get("metadataHash").and_then(Value::as_str)
            == Some(submission.metadata_hash.as_str())
        && body.get("packageHash").and_then(Value::as_str)
            == Some(submission.package_hash.as_str());
    if matches {
        Ok(())
    } else {
        Err(ApiError {
            status: StatusCode::BAD_GATEWAY,
            message: "root_resource_acceptance_mismatch".to_owned(),
        })
    }
}

pub(super) async fn read_registered_resource_document(
    state: &AppState,
    resource_did: &str,
) -> std::result::Result<Option<DidDocument>, String> {
    let Some(record) = read_resource_record(state, resource_did)
        .await
        .map_err(|_| "resource_record_not_ready".to_owned())?
    else {
        return Ok(None);
    };
    let document: DidDocument = record
        .get("didDocument")
        .cloned()
        .ok_or_else(|| "resource_record_did_document_missing".to_owned())
        .and_then(|value| {
            serde_json::from_value(value)
                .map_err(|_| "resource_record_did_document_invalid".to_owned())
        })?;
    if document.id != resource_did {
        return Err("resource_record_did_document_mismatch".to_owned());
    }
    if document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.lifecycle_state.as_deref())
        .is_some_and(|status| status != "active")
    {
        return Err("controller_inactive".to_owned());
    }
    Ok(Some(document))
}

pub(super) async fn build_registration_credential_access(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
) -> Option<Value> {
    let (controller_did, is_external) = submission.did_document.registration_controller().ok()?;
    if !is_external {
        return None;
    }
    let controller_document = match read_registered_resource_document(state, &controller_did)
        .await
        .ok()
        .flatten()
    {
        Some(document) => document,
        None => {
            let bundle = submission
                .controller_authorization_proof
                .as_ref()
                .filter(|bundle| bundle.controller_did_document.id == controller_did)?;
            validate_controller_index(
                state,
                &bundle.controller_did_document,
                &bundle.challenge.verification_method,
            )
            .await
            .ok()?;
            bundle.controller_did_document.clone()
        }
    };
    let method = find_relationship_method(
        &controller_document,
        VerificationRelationship::CapabilityInvocation,
        None,
    )
    .or_else(|_| {
        find_relationship_method(
            &controller_document,
            VerificationRelationship::AssertionMethod,
            None,
        )
    })
    .ok()?;
    let verification_method = method.id.clone();
    let controller_method_hash =
        controller_method_hash(state, &controller_document, &verification_method).ok()?;
    let authority_binding_hash = hash_json_with_suite(
        state.signing_key.crypto_suite(),
        &json!({
            "resourceDid": submission.resource_did,
            "controllerDid": controller_did,
            "verificationMethod": verification_method,
            "didDocumentHash": submission.did_document_hash,
            "metadataHash": submission.metadata_hash,
            "registrarDid": state.did,
            "purpose": PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION
        }),
    )
    .ok()?;
    Some(json!({
        "enabled": true,
        "controllerDid": controller_did,
        "verifiedVerificationMethod": verification_method,
        "verifiedControllerMethodHash": controller_method_hash,
        "verifiedAuthorityBindingHash": authority_binding_hash,
        "verifiedAt": Utc::now(),
        "policyVersion": "registration-credential-access-v1"
    }))
}

pub(super) fn validate_resource_authorized_domains_for_registrar(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
) -> std::result::Result<Vec<String>, ApiError> {
    let registrar_document: DidDocument = state
        .data
        .read("did-document.json")
        .map_err(ApiError::internal)?;
    let registrar_domains = registrar_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default();
    let resource_domains = submission
        .did_document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default();

    if let Some(metadata_domains) = submission
        .metadata
        .get("authorizedDomains")
        .and_then(Value::as_array)
        .map(|domains| {
            domains
                .iter()
                .map(|domain| {
                    domain
                        .as_str()
                        .map(ToOwned::to_owned)
                        .ok_or_else(|| "invalid_authorized_domains".to_owned())
                })
                .collect::<std::result::Result<Vec<_>, _>>()
        })
        .transpose()
        .map_err(ApiError::bad_request)?
    {
        if metadata_domains != resource_domains {
            return Err(ApiError::bad_request("authorized_domains_mismatch"));
        }
    }

    validate_resource_authorized_domains(&resource_domains, &registrar_domains)
        .map_err(ApiError::bad_request)?;
    Ok(resource_domains)
}

pub(super) fn validate_authorized_domain_list(
    domains: &[String],
) -> std::result::Result<(), String> {
    if domains.iter().any(|domain| domain == "*") {
        return if domains.len() == 1 {
            Ok(())
        } else {
            Err("invalid_authorized_domains".to_owned())
        };
    }
    for domain in domains {
        if domain.trim().is_empty()
            || domain != domain.trim()
            || domain.contains("..")
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err("invalid_authorized_domains".to_owned());
        }
    }
    if domains.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("invalid_authorized_domains".to_owned());
    }
    Ok(())
}

pub(super) fn authorized_domain_covers(granted: &str, requested: &str) -> bool {
    granted == requested
        || requested
            .strip_prefix(granted)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

pub(super) fn authorized_domains_cover(granted: &[String], requested: &[String]) -> bool {
    if requested.is_empty() {
        return true;
    }
    if granted.iter().any(|domain| domain == "*") {
        return true;
    }
    if granted.is_empty() {
        return false;
    }
    requested.iter().all(|requested_domain| {
        granted
            .iter()
            .any(|granted_domain| authorized_domain_covers(granted_domain, requested_domain))
    })
}

pub(super) fn validate_resource_authorized_domains(
    resource_domains: &[String],
    registrar_domains: &[String],
) -> std::result::Result<(), String> {
    if resource_domains.is_empty() {
        return Err("resource_domains_required".to_owned());
    }
    validate_authorized_domain_list(resource_domains)?;
    validate_authorized_domain_list(registrar_domains)?;
    if !authorized_domains_cover(registrar_domains, resource_domains) {
        return Err("unauthorized_domains".to_owned());
    }
    Ok(())
}

pub(super) fn build_resource_verify_and_publish_request_with_raw(
    state: &AppState,
    submission: ResourceRegistrationSubmission,
    raw_did_document: Value,
) -> std::result::Result<ResourceVerifyAndPublishRequest, ApiError> {
    let mut root_submission = submission;
    root_submission.registration_credential = Value::Null;
    let envelope = create_signed_request_envelope(SignedRequestEnvelopeInput {
        request_id: request_id("resource-verify-and-publish"),
        protocol_version: OAN_RESOURCE_PROTOCOL_VERSION.to_owned(),
        purpose: PURPOSE_VERIFY_AND_PUBLISH.to_owned(),
        method: "POST".to_owned(),
        path: PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH.to_owned(),
        aud: state.config.security.upstream.root_did.clone(),
        payload: &root_submission,
        creator: state.did.clone(),
        verification_method: format!("{}#key-1", state.did),
        signing_key: &state.signing_key,
        nonce: request_nonce("resource-verify-and-publish"),
    })
    .map_err(ApiError::internal)?;
    let admission_mode = state
        .config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()
        .map_err(|error| ApiError::internal(anyhow!(error)))?;
    let admission_binding = state
        .infrastructure_admission
        .binding(
            admission_mode,
            &state.did,
            &envelope,
            &state.signing_key,
            state
                .config
                .security
                .infrastructure_admission
                .allow_optional_legacy_fallback,
        )
        .map_err(|error| ApiError::internal(anyhow!(error)))?;
    Ok(ResourceVerifyAndPublishRequest {
        registrar_did: state.did.clone(),
        submission: root_submission,
        did_document_raw: Some(raw_did_document),
        upstream_auth: envelope,
        admission_binding,
    })
}


pub(super) async fn write_resource_record(
    state: &AppState,
    record: &Value,
) -> std::result::Result<(), ApiError> {
    let did = record["resourceDid"]
        .as_str()
        .ok_or_else(|| ApiError::bad_request("resource_did_missing"))?;
    if let Some(sqlite) = &state.sqlite {
        sqlite
            .upsert_json("registrar.resource_records", did, record)
            .await
            .map_err(ApiError::internal)?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        postgres
            .upsert_json("registrar.resource_records", did, record)
            .await
            .map_err(ApiError::internal)?;
        return Ok(());
    }
    state
        .data
        .write(
            format!("resource-records/{}", did_to_file_name(did)),
            record,
        )
        .map_err(ApiError::internal)?;
    Ok(())
}

pub(super) async fn write_credential_status_index(
    state: &AppState,
    status_id: &str,
    resource_did: &str,
) -> Result<()> {
    let record = CredentialStatusIndexRecord {
        resource_did: resource_did.to_owned(),
    };
    if let Some(sqlite) = &state.sqlite {
        sqlite
            .upsert_json(CREDENTIAL_STATUS_INDEX_NAMESPACE, status_id, &record)
            .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        postgres
            .upsert_json(CREDENTIAL_STATUS_INDEX_NAMESPACE, status_id, &record)
            .await?;
        return Ok(());
    }
    state
        .data
        .write(format!("credential-status-index/{status_id}.json"), &record)?;
    Ok(())
}

pub(super) async fn read_credential_status_index(
    state: &AppState,
    status_id: &str,
) -> Result<Option<CredentialStatusIndexRecord>> {
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .read_json(CREDENTIAL_STATUS_INDEX_NAMESPACE, status_id)
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .read_json(CREDENTIAL_STATUS_INDEX_NAMESPACE, status_id)
            .await
            .map_err(Into::into);
    }
    let path = format!("credential-status-index/{status_id}.json");
    if !state.data.exists(&path) {
        return Ok(None);
    }
    state.data.read(path).map(Some).map_err(Into::into)
}

pub(super) async fn read_resource_records(state: &AppState) -> Result<Vec<Value>> {
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .read_namespace("registrar.resource_records")
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .read_namespace("registrar.resource_records")
            .await
            .map_err(Into::into);
    }
    let resource_dir = state.config.paths.data_dir.join("resource-records");
    let mut records = BTreeMap::new();
    let legacy_index_path = resource_dir.join("index.json");
    if legacy_index_path.exists() {
        let legacy: Value = state.data.read("resource-records/index.json")?;
        let legacy = legacy
            .as_array()
            .ok_or_else(|| anyhow!("resource_record_legacy_index_invalid"))?;
        for (index, record) in legacy.iter().enumerate() {
            let key = record
                .get("resourceDid")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("\0legacy-{index:020}"));
            records.insert(key, record.clone());
        }
    }
    match std::fs::read_dir(&resource_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let name = path.file_name().and_then(|value| value.to_str());
                if !path.is_file()
                    || path.extension().and_then(|value| value.to_str()) != Some("json")
                    || name == Some("index.json")
                {
                    continue;
                }
                let record: Value = state.data.read(&path)?;
                let key = record
                    .get("resourceDid")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("\0file-{}", name.unwrap_or_default()));
                records.insert(key, record);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(records.into_values().collect())
}

pub(super) async fn read_resource_record_page(
    state: &AppState,
    cursor: Option<&ResourceRecordPageCursor>,
    requested_limit: u32,
) -> Result<ResourceRecordPage> {
    let requested_limit = requested_limit.clamp(1, REGISTRAR_MAX_PAGE_SIZE) as usize;
    if let Some(sqlite) = &state.sqlite {
        let database_cursor = match cursor {
            Some(ResourceRecordPageCursor::Database(cursor)) => Some(cursor),
            None => None,
            _ => return Err(anyhow!("resource_record_page_cursor_invalid")),
        };
        let page = sqlite
            .read_namespace_page::<Value>(
                "registrar.resource_records",
                database_cursor,
                Some(requested_limit as u32),
                QueryLimits::default(),
            )
            .await?;
        return Ok(ResourceRecordPage {
            items: page.items,
            next_cursor: page.next_cursor.map(ResourceRecordPageCursor::Database),
        });
    }
    if let Some(postgres) = &state.postgres {
        let database_cursor = match cursor {
            Some(ResourceRecordPageCursor::Database(cursor)) => Some(cursor),
            None => None,
            _ => return Err(anyhow!("resource_record_page_cursor_invalid")),
        };
        let page = postgres
            .read_namespace_page::<Value>(
                "registrar.resource_records",
                database_cursor,
                Some(requested_limit as u32),
                QueryLimits::default(),
            )
            .await?;
        return Ok(ResourceRecordPage {
            items: page.items,
            next_cursor: page.next_cursor.map(ResourceRecordPageCursor::Database),
        });
    }

    let resource_dir = state.config.paths.data_dir.join("resource-records");
    let mut names = match std::fs::read_dir(&resource_dir) {
        Ok(entries) => entries
            .map(|entry| entry.map_err(Into::into))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|entry| {
                let path = entry.path();
                let name = path.file_name()?.to_str()?.to_owned();
                (path.is_file()
                    && path.extension().and_then(|value| value.to_str()) == Some("json")
                    && name != "index.json")
                    .then_some(name)
            })
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    names.sort();
    if !names.is_empty() && !matches!(cursor, Some(ResourceRecordPageCursor::LegacyIndex(_))) {
        let after = match cursor {
            Some(ResourceRecordPageCursor::File(name)) => Some(name.as_str()),
            None => None,
            _ => return Err(anyhow!("resource_record_page_cursor_invalid")),
        };
        let selected = names
            .into_iter()
            .filter(|name| after.is_none_or(|after| name.as_str() > after))
            .take(requested_limit + 1)
            .collect::<Vec<_>>();
        let has_more = selected.len() > requested_limit;
        let page_names = &selected[..selected.len().min(requested_limit)];
        let mut items = Vec::with_capacity(page_names.len());
        for name in page_names {
            items.push(
                state
                    .data
                    .read(format!("resource-records/{name}"))
                    .map_err(|error| anyhow!("resource_record_read_failed:{name}:{error}"))?,
            );
        }
        let legacy_index_exists = resource_dir.join("index.json").exists();
        let next_cursor = if has_more {
            page_names
                .last()
                .cloned()
                .map(ResourceRecordPageCursor::File)
        } else if legacy_index_exists {
            Some(ResourceRecordPageCursor::LegacyIndex(0))
        } else {
            None
        };
        return Ok(ResourceRecordPage { items, next_cursor });
    }

    let legacy_index_path = resource_dir.join("index.json");
    if !legacy_index_path.exists() {
        return Ok(ResourceRecordPage {
            items: Vec::new(),
            next_cursor: None,
        });
    }
    let records: Value = state.data.read("resource-records/index.json")?;
    let records = records
        .as_array()
        .ok_or_else(|| anyhow!("resource_record_legacy_index_invalid"))?;
    let offset = match cursor {
        Some(ResourceRecordPageCursor::LegacyIndex(offset)) => *offset,
        None => 0,
        _ => return Err(anyhow!("resource_record_page_cursor_invalid")),
    };
    let mut items = Vec::with_capacity(requested_limit);
    let mut next_offset = offset;
    while next_offset < records.len() && items.len() < requested_limit {
        let record = &records[next_offset];
        next_offset = next_offset.saturating_add(1);
        let has_current_file = record
            .get("resourceDid")
            .and_then(Value::as_str)
            .map(|did| resource_dir.join(did_to_file_name(did)).exists())
            .unwrap_or(false);
        if !has_current_file {
            items.push(record.clone());
        }
    }
    Ok(ResourceRecordPage {
        items,
        next_cursor: (next_offset < records.len())
            .then_some(ResourceRecordPageCursor::LegacyIndex(next_offset)),
    })
}

pub(super) async fn read_resource_record(state: &AppState, did: &str) -> Result<Option<Value>> {
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .read_json("registrar.resource_records", did)
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .read_json("registrar.resource_records", did)
            .await
            .map_err(Into::into);
    }
    let relative_path = format!("resource-records/{}", did_to_file_name(did));
    if state.config.paths.data_dir.join(&relative_path).exists() {
        return Ok(Some(state.data.read(relative_path)?));
    }
    let legacy_index_path = state
        .config
        .paths
        .data_dir
        .join("resource-records/index.json");
    if !legacy_index_path.exists() {
        return Ok(None);
    }
    let records: Value = state.data.read("resource-records/index.json")?;
    let records = records
        .as_array()
        .ok_or_else(|| anyhow!("resource_record_legacy_index_invalid"))?;
    Ok(records
        .iter()
        .find(|record| record.get("resourceDid").and_then(Value::as_str) == Some(did))
        .cloned())
}

pub(super) async fn resource_record_count(state: &AppState) -> Result<usize> {
    if let Some(sqlite) = &state.sqlite {
        return Ok(sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM json_records WHERE namespace = ?",
        )
        .bind("registrar.resource_records")
        .fetch_one(sqlite.pool())
        .await? as usize);
    }
    if let Some(postgres) = &state.postgres {
        return Ok(sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM json_records WHERE namespace = $1",
        )
        .bind("registrar.resource_records")
        .fetch_one(postgres.pool())
        .await? as usize);
    }
    Ok(read_resource_records(state).await?.len())
}

pub(super) async fn api_resources(
    State(state): State<AppState>,
    Query(query): Query<ResourceListQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(REGISTRAR_DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > REGISTRAR_MAX_PAGE_SIZE {
        return Err(ApiError::bad_request("invalid_resource_page_limit"));
    }
    let after_did = query.after_did.as_deref().unwrap_or("");
    let mut items = Vec::new();
    let has_more;
    let mut next_did = None;
    let mut page_bytes = 0_usize;
    if let Some(sqlite) = &state.sqlite {
        let mut rows = sqlx::query(
            "SELECT record_key, value_json FROM json_records
             WHERE namespace = ? AND record_key > ?
             ORDER BY record_key LIMIT ?",
        )
        .bind("registrar.resource_records")
        .bind(after_did)
        .bind(i64::from(limit))
        .fetch(sqlite.pool());
        while let Some(row) = rows.try_next().await.map_err(ApiError::internal)? {
            let did = row.get::<String, _>(0);
            next_did = Some(did);
            let value_json = row.get::<String, _>(1);
            items.push(public_resource_record_projection_from_json(
                &value_json,
                &mut page_bytes,
            )?);
        }
        let probe_after = next_did.as_deref().unwrap_or(after_did);
        has_more = sqlx::query(
            "SELECT 1 FROM json_records
             WHERE namespace = ? AND record_key > ?
             LIMIT 1",
        )
        .bind("registrar.resource_records")
        .bind(probe_after)
        .fetch_optional(sqlite.pool())
        .await
        .map_err(ApiError::internal)?
        .is_some();
    } else if let Some(postgres) = &state.postgres {
        let mut rows = sqlx::query(
            "SELECT record_key, value_json::text FROM json_records
             WHERE namespace = $1 AND record_key > $2
             ORDER BY record_key LIMIT $3",
        )
        .bind("registrar.resource_records")
        .bind(after_did)
        .bind(i64::from(limit))
        .fetch(postgres.pool());
        while let Some(row) = rows.try_next().await.map_err(ApiError::internal)? {
            let did = row.get::<String, _>(0);
            next_did = Some(did);
            let value_json = row.get::<String, _>(1);
            items.push(public_resource_record_projection_from_json(
                &value_json,
                &mut page_bytes,
            )?);
        }
        let probe_after = next_did.as_deref().unwrap_or(after_did);
        has_more = sqlx::query(
            "SELECT 1 FROM json_records
             WHERE namespace = $1 AND record_key > $2
             LIMIT 1",
        )
        .bind("registrar.resource_records")
        .bind(probe_after)
        .fetch_optional(postgres.pool())
        .await
        .map_err(ApiError::internal)?
        .is_some();
    } else {
        let records = read_resource_records(&state)
            .await
            .map_err(ApiError::internal)?;
        let mut records = records
            .iter()
            .filter_map(|record| {
                let did = record.get("resourceDid")?.as_str()?;
                (did > after_did).then_some((did.to_owned(), record))
            })
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.0.cmp(&right.0));
        has_more = records.len() > limit as usize;
        records.truncate(limit as usize);
        for (did, record) in records {
            next_did = Some(did);
            let value_json = serde_json::to_string(record).map_err(ApiError::internal)?;
            items.push(public_resource_record_projection_from_json(
                &value_json,
                &mut page_bytes,
            )?);
        }
    }
    if !has_more {
        next_did = None;
    }
    Ok(Json(json!({
        "items": items,
        "count": items.len(),
        "afterDid": if after_did.is_empty() { Value::Null } else { json!(after_did) },
        "nextDid": next_did,
        "hasMore": has_more
    })))
}

pub(super) fn public_resource_record_projection_from_json(
    value_json: &str,
    page_bytes: &mut usize,
) -> std::result::Result<Value, ApiError> {
    let record_bytes = value_json.len();
    if record_bytes > REGISTRAR_MAX_RECORD_BYTES {
        return Err(ApiError::bad_request("resource_record_too_large"));
    }
    *page_bytes = page_bytes.saturating_add(record_bytes);
    if *page_bytes > REGISTRAR_MAX_PAGE_BYTES {
        return Err(ApiError::bad_request("resource_page_too_large"));
    }
    let record: Value = serde_json::from_str(value_json).map_err(ApiError::internal)?;
    Ok(public_resource_record_projection(&record))
}

pub(super) async fn api_resource_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let record = read_resource_record(&state, &did)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("resource_not_found"))?;
    Ok(Json(json!({
        "resourceDid": did,
        "record": public_resource_record_projection(&record)
    })))
}

pub(super) fn public_resource_record_projection(record: &Value) -> Value {
    let mut projection = serde_json::Map::new();
    for field in [
        "resourceDid",
        "resourceType",
        "packageVersion",
        "didDocumentHash",
        "metadataHash",
        "packageHash",
        "authorizedDomains",
        "submittedAt",
    ] {
        if let Some(value) = record.get(field) {
            projection.insert(field.to_owned(), value.clone());
        }
    }
    if let Some(status) = record
        .get("rootResponse")
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
    {
        projection.insert("rootStatus".to_owned(), json!(status));
    }
    Value::Object(projection)
}
