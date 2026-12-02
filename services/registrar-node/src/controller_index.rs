// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn controller_index_key(controller_did: &str, verification_method: &str) -> String {
    format!(
        "{}--{}",
        did_to_file_name(controller_did),
        did_to_file_name(verification_method)
    )
}

pub(super) async fn read_controller_index(
    state: &AppState,
    controller_did: &str,
    verification_method: &str,
) -> Result<Option<Value>> {
    let key = controller_index_key(controller_did, verification_method);
    if let Some(sqlite) = &state.sqlite {
        return sqlite
            .read_json("registrar.controller_index", &key)
            .await
            .map_err(Into::into);
    }
    if let Some(postgres) = &state.postgres {
        return postgres
            .read_json("registrar.controller_index", &key)
            .await
            .map_err(Into::into);
    }
    Ok(state.data.read(format!("controller-index/{key}.json")).ok())
}

pub(super) async fn write_controller_index(state: &AppState, projection: &Value) -> Result<()> {
    let controller_did = projection
        .get("controllerDid")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("controller_did_missing"))?;
    let verification_method = projection
        .get("verificationMethod")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("controller_verification_method_missing"))?;
    let key = controller_index_key(controller_did, verification_method);
    if let Some(sqlite) = &state.sqlite {
        sqlite
            .upsert_json("registrar.controller_index", &key, projection)
            .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        postgres
            .upsert_json("registrar.controller_index", &key, projection)
            .await?;
        return Ok(());
    }
    state
        .data
        .write(format!("controller-index/{key}.json"), projection)?;
    Ok(())
}

pub(super) async fn upsert_controller_index_from_document(
    state: &AppState,
    document: &DidDocument,
) -> Result<()> {
    let controller_did = match document.controller.as_ref() {
        Some(oan_core::DidController::Did(did)) if did == &document.id => did.as_str(),
        Some(oan_core::DidController::Dids(dids))
            if dids.len() == 1 && dids.first() == Some(&document.id) =>
        {
            document.id.as_str()
        }
        _ => return Err(anyhow!("controller_self_ownership_missing")),
    };
    let method = document
        .verification_method
        .iter()
        .find(|method| method.id == format!("{controller_did}#key-1"))
        .or_else(|| document.verification_method.first())
        .ok_or_else(|| anyhow!("controller_verification_method_missing"))?;
    let projection = json!({
        "controllerDid": controller_did,
        "verificationMethod": method.id,
        "publicKeyJwk": method.public_key_jwk,
        "methodHash": hash_json_with_suite(CryptoSuite::Ed25519Sha256, method)?,
        "routingCode": controller_did.split(':').nth(2).unwrap_or_default(),
        "status": "active",
        "updatedAt": Utc::now(),
    });
    write_controller_index(state, &projection).await
}

pub(super) async fn backfill_controller_index(state: &AppState) -> Result<usize> {
    let mut repaired = 0usize;
    let mut scanned = 0usize;
    let mut cursor = state
        .data
        .read(CONTROLLER_INDEX_BACKFILL_STATE_FILE)
        .ok()
        .and_then(|value| serde_json::from_value::<ControllerBackfillState>(value).ok())
        .map(|value| NamespacePageCursor {
            updated_at: value.updated_at,
            record_key: value.record_key,
        });
    loop {
        if scanned >= CONTROLLER_INDEX_BACKFILL_MAX_RECORDS {
            break;
        }
        let remaining = CONTROLLER_INDEX_BACKFILL_MAX_RECORDS - scanned;
        let requested_limit = u32::try_from(remaining)
            .unwrap_or(CONTROLLER_INDEX_BACKFILL_PAGE_SIZE)
            .min(CONTROLLER_INDEX_BACKFILL_PAGE_SIZE);
        let page = if let Some(sqlite) = &state.sqlite {
            sqlite
                .read_namespace_page::<Value>(
                    "registrar.resource_records",
                    cursor.as_ref(),
                    Some(requested_limit),
                    QueryLimits::default(),
                )
                .await?
        } else if let Some(postgres) = &state.postgres {
            postgres
                .read_namespace_page::<Value>(
                    "registrar.resource_records",
                    cursor.as_ref(),
                    Some(requested_limit),
                    QueryLimits::default(),
                )
                .await?
        } else {
            break;
        };
        scanned += page.items.len();
        for record in page.items {
            let document_value = record
                .get("didDocument")
                .cloned()
                .or_else(|| record.get("rootResponse")?.get("didDocument").cloned());
            let Some(document_value) = document_value else {
                continue;
            };
            let Ok(document) = serde_json::from_value::<DidDocument>(document_value) else {
                continue;
            };
            let is_self_controller = matches!(
                document.controller.as_ref(),
                Some(oan_core::DidController::Did(did)) if did == &document.id
            ) || matches!(
                document.controller.as_ref(),
                Some(oan_core::DidController::Dids(dids))
                    if dids.len() == 1 && dids.first() == Some(&document.id)
            );
            if !is_self_controller {
                continue;
            }
            if upsert_controller_index_from_document(state, &document)
                .await
                .is_ok()
            {
                repaired += 1;
            }
        }
        if !page.has_more {
            let _ = std::fs::remove_file(state.data.resolve(CONTROLLER_INDEX_BACKFILL_STATE_FILE));
            break;
        }
        cursor = page.next_cursor;
        if let Some(next) = cursor.as_ref() {
            state.data.write(
                CONTROLLER_INDEX_BACKFILL_STATE_FILE,
                &json!(ControllerBackfillState {
                    updated_at: next.updated_at.clone(),
                    record_key: next.record_key.clone(),
                }),
            )?;
        }
    }
    Ok(repaired)
}

pub(super) async fn validate_controller_index(
    state: &AppState,
    controller_document: &DidDocument,
    verification_method: &str,
) -> std::result::Result<(), String> {
    let controller_did = controller_document.id.as_str();
    if validate_resource_routing_code(controller_did, &state.did).is_err() {
        return Err("controller_routing_code_mismatch".to_owned());
    }
    let projection = read_controller_index(state, controller_did, verification_method)
        .await
        .map_err(|_| "controller_index_not_ready".to_owned())?
        .ok_or_else(|| "controller_not_registered".to_owned())?;
    if projection.get("status").and_then(Value::as_str) != Some("active") {
        return Err("controller_not_registered".to_owned());
    }
    let method = controller_document
        .verification_method
        .iter()
        .find(|method| method.id == verification_method)
        .ok_or_else(|| "controller_authorization_method_missing".to_owned())?;
    let method_hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, method)
        .map_err(|_| "controller_verification_method_mismatch".to_owned())?;
    if projection.get("methodHash").and_then(Value::as_str) != Some(method_hash.as_str()) {
        return Err("controller_verification_method_mismatch".to_owned());
    }
    Ok(())
}

