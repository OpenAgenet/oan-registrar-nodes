// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn validate_stats_report_config(config: &StatsReportConfig) -> Result<()> {
    if !config.enabled {
        return Ok(());
    }
    if config
        .node_id
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(anyhow!("stats_report.node_id is required when enabled"));
    }
    if config
        .endpoint
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(anyhow!("stats_report.endpoint is required when enabled"));
    }
    if config
        .token
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(anyhow!("stats_report.token is required when enabled"));
    }
    if config.interval_seconds == 0 {
        return Err(anyhow!(
            "stats_report.interval_seconds must be greater than 0"
        ));
    }
    Ok(())
}

pub(super) async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        node_type: "registrar".to_owned(),
        did: Some(state.did),
    })
}

pub(super) async fn ready(State(state): State<AppState>) -> Response {
    let mode = state
        .config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()
        .unwrap_or(AdmissionMode::Required);
    let admission_ready = readiness(mode, &state.infrastructure_admission);
    let issuer_ready = match &state.credential_issuer {
        Some(runtime) => runtime.acquire(Utc::now().timestamp_millis()).await.is_ok(),
        None => true,
    };
    let ready = admission_ready && issuer_ready;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if ready { "ready" } else { "not_ready" },
            "admissionMode": state.config.security.infrastructure_admission.mode,
            "rootAdmissionReady": admission_ready,
            "credentialIssuerReady": issuer_ready,
        })),
    )
        .into_response()
}

pub(super) async fn acquire_credential_issuer_lease(
    state: &AppState,
) -> Result<Option<CredentialIssuerLease>> {
    match &state.credential_issuer {
        Some(runtime) => runtime
            .acquire(Utc::now().timestamp_millis())
            .await
            .map(Some)
            .map_err(Into::into),
        None => Ok(None),
    }
}

pub(super) async fn assert_credential_issuer_lease(
    state: &AppState,
    lease: Option<&CredentialIssuerLease>,
) -> Result<()> {
    match (&state.credential_issuer, lease) {
        (Some(runtime), Some(lease)) => runtime
            .assert_current(lease, Utc::now().timestamp_millis())
            .await
            .map_err(Into::into),
        (None, None) => Ok(()),
        _ => Err(anyhow!("credential_issuer_lease_missing")),
    }
}

pub(super) async fn registrar_did_document(
    State(state): State<AppState>,
) -> ApiResult<DidDocument> {
    state
        .data
        .read("did-document.json")
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn api_status(State(state): State<AppState>) -> ApiResult<Value> {
    let resource_count = resource_record_count(&state)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "registrarDid": state.did,
        "rootEndpoint": state.config.upstream.root_endpoint,
        "resourceRecordCount": resource_count,
        "protocolVersion": OAN_RESOURCE_PROTOCOL_VERSION
    })))
}

pub(super) async fn api_stats(State(state): State<AppState>) -> ApiResult<Value> {
    registrar_stats_body(&state)
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn registrar_stats_body(state: &AppState) -> Result<Value> {
    // Serialize cache misses so the HTTP endpoint and reporter share one scan.
    let mut cache = state.stats_cache.lock().await;
    if let Some((captured, body)) = cache.as_ref() {
        if captured.elapsed() < std::time::Duration::from_secs(60) {
            return Ok(body.clone());
        }
    }
    let body = compute_registrar_stats_body(state).await?;
    *cache = Some((Instant::now(), body.clone()));
    Ok(body)
}

pub(super) async fn compute_registrar_stats_body(state: &AppState) -> Result<Value> {
    let generated_at = Utc::now();
    let today = generated_at.date_naive();
    let week_start = today - chrono::Duration::days(today.weekday().num_days_from_monday() as i64);
    let month_start = today.with_day(1).unwrap_or(today);
    let today_text = today.to_string();
    let week_start_text = week_start.to_string();
    let month_start_text = month_start.to_string();
    let (
        resource_record_count,
        controller_count,
        type_counts,
        today_count,
        week_count,
        month_count,
    ) = if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(
                "SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN json_extract(value_json, '$.resourceType') = 'agent_service' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN json_extract(value_json, '$.resourceType') = 'skill' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN json_extract(value_json, '$.resourceType') = 'mcp_server' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN json_extract(value_json, '$.resourceType') = 'tool_api' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN json_extract(value_json, '$.resourceType') = 'controller' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN substr(json_extract(value_json, '$.submittedAt'), 1, 10) = ? THEN 1 ELSE 0 END),
                    SUM(CASE WHEN substr(json_extract(value_json, '$.submittedAt'), 1, 10) >= ? THEN 1 ELSE 0 END),
                    SUM(CASE WHEN substr(json_extract(value_json, '$.submittedAt'), 1, 10) >= ? THEN 1 ELSE 0 END)
                 FROM json_records
                 WHERE namespace = ?",
            )
            .bind(&today_text)
            .bind(&week_start_text)
            .bind(&month_start_text)
            .bind("registrar.resource_records")
            .fetch_one(sqlite.pool())
            .await?;
        (
            row.get::<i64, _>(0) as usize,
            row.get::<Option<i64>, _>(5).unwrap_or(0),
            [
                row.get::<Option<i64>, _>(1).unwrap_or(0),
                row.get::<Option<i64>, _>(2).unwrap_or(0),
                row.get::<Option<i64>, _>(3).unwrap_or(0),
                row.get::<Option<i64>, _>(4).unwrap_or(0),
            ],
            row.get::<Option<i64>, _>(6).unwrap_or(0),
            row.get::<Option<i64>, _>(7).unwrap_or(0),
            row.get::<Option<i64>, _>(8).unwrap_or(0),
        )
    } else if let Some(postgres) = &state.postgres {
        let row = sqlx::query(
            "SELECT
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE value_json::jsonb ->> 'resourceType' = 'agent_service'),
                    COUNT(*) FILTER (WHERE value_json::jsonb ->> 'resourceType' = 'skill'),
                    COUNT(*) FILTER (WHERE value_json::jsonb ->> 'resourceType' = 'mcp_server'),
                    COUNT(*) FILTER (WHERE value_json::jsonb ->> 'resourceType' = 'tool_api'),
                    COUNT(*) FILTER (WHERE value_json::jsonb ->> 'resourceType' = 'controller'),
                    COUNT(*) FILTER (WHERE LEFT(value_json::jsonb ->> 'submittedAt', 10) = $1),
                    COUNT(*) FILTER (WHERE LEFT(value_json::jsonb ->> 'submittedAt', 10) >= $2),
                    COUNT(*) FILTER (WHERE LEFT(value_json::jsonb ->> 'submittedAt', 10) >= $3)
                 FROM json_records
                 WHERE namespace = $4",
        )
        .bind(&today_text)
        .bind(&week_start_text)
        .bind(&month_start_text)
        .bind("registrar.resource_records")
        .fetch_one(postgres.pool())
        .await?;
        (
            row.get::<i64, _>(0) as usize,
            row.get::<i64, _>(5),
            [
                row.get::<i64, _>(1),
                row.get::<i64, _>(2),
                row.get::<i64, _>(3),
                row.get::<i64, _>(4),
            ],
            row.get::<i64, _>(6),
            row.get::<i64, _>(7),
            row.get::<i64, _>(8),
        )
    } else {
        let records = read_resource_records(state).await?;
        let mut type_counts = [0_i64; 5];
        let mut today_count = 0_i64;
        let mut week_count = 0_i64;
        let mut month_count = 0_i64;
        for record in &records {
            accumulate_registrar_stats(
                record,
                &mut type_counts,
                &mut today_count,
                &mut week_count,
                &mut month_count,
                (today, week_start, month_start),
            );
        }
        (
            records.len(),
            type_counts[4],
            [
                type_counts[0],
                type_counts[1],
                type_counts[2],
                type_counts[3],
            ],
            today_count,
            week_count,
            month_count,
        )
    };
    Ok(json!({
        "registrarDid": state.did,
        "generatedAt": generated_at.to_rfc3339(),
        "windowTimezone": "UTC",
        "resourceRecordCount": resource_record_count,
        "controllerCount": controller_count,
        "agentServiceCount": type_counts[0],
        "skillCount": type_counts[1],
        "mcpServerCount": type_counts[2],
        "toolApiCount": type_counts[3],
        "todayRegistrationCount": today_count,
        "weekRegistrationCount": week_count,
        "monthRegistrationCount": month_count,
    }))
}

pub(super) fn accumulate_registrar_stats(
    record: &Value,
    type_counts: &mut [i64; 5],
    today_count: &mut i64,
    week_count: &mut i64,
    month_count: &mut i64,
    (today, week_start, month_start): (chrono::NaiveDate, chrono::NaiveDate, chrono::NaiveDate),
) {
    match record.get("resourceType").and_then(Value::as_str) {
        Some("agent_service") => type_counts[0] += 1,
        Some("skill") => type_counts[1] += 1,
        Some("mcp_server") => type_counts[2] += 1,
        Some("tool_api") => type_counts[3] += 1,
        Some("controller") => type_counts[4] += 1,
        _ => {}
    }
    let Some(submitted_at) = record.get("submittedAt").and_then(Value::as_str) else {
        return;
    };
    let Ok(submitted_at) = DateTime::parse_from_rfc3339(submitted_at) else {
        return;
    };
    let submitted_day = submitted_at.with_timezone(&Utc).date_naive();
    if submitted_day == today {
        *today_count += 1;
    }
    if submitted_day >= week_start {
        *week_count += 1;
    }
    if submitted_day >= month_start {
        *month_count += 1;
    }
}

pub(super) async fn registrar_stats_report_loop(state: AppState) {
    loop {
        if let Err(err) = report_registrar_stats_once(&state).await {
            eprintln!("registrar stats report failed: {err}");
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(
            state.config.stats_report.interval_seconds,
        ))
        .await;
    }
}

pub(super) async fn report_registrar_stats_once(state: &AppState) -> Result<()> {
    let config = &state.config.stats_report;
    let stats = registrar_stats_body(state).await?;
    let endpoint = config
        .endpoint
        .as_deref()
        .ok_or_else(|| anyhow!("stats_report.endpoint is required"))?;
    let token = config
        .token
        .as_deref()
        .ok_or_else(|| anyhow!("stats_report.token is required"))?;
    let payload = json!({
        "nodeId": config
            .node_id
            .as_deref()
            .ok_or_else(|| anyhow!("stats_report.node_id is required"))?,
        "role": "registrar",
        "status": "online",
        "generatedAt": stats["generatedAt"],
        "resourceTotals": {
            "registeredResources": stats["resourceRecordCount"].as_u64().unwrap_or(0)
                .saturating_sub(stats["controllerCount"].as_u64().unwrap_or(0)),
            "totalControllers": stats["controllerCount"]
        },
        "resourcesByType": {
            "agentService": stats["agentServiceCount"],
            "skill": stats["skillCount"],
            "mcpServer": stats["mcpServerCount"],
            "toolApi": stats["toolApiCount"]
        },
        "registrationWindows": {
            "today": stats["todayRegistrationCount"],
            "thisWeek": stats["weekRegistrationCount"],
            "thisMonth": stats["monthRegistrationCount"]
        }
    });
    let response = state
        .client
        .post(endpoint)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(anyhow!("homepage returned {status}: {body}"));
    }
    Ok(())
}

pub(super) async fn api_root_authorization(State(state): State<AppState>) -> ApiResult<Value> {
    let response = state
        .client
        .get(format!(
            "{}/root/registrars/{}",
            state.config.upstream.root_endpoint.trim_end_matches('/'),
            state.did
        ))
        .send()
        .await;
    match response {
        Ok(response) if response.status().is_success() => {
            let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
            Ok(Json(json!({
                "registrarDid": state.did,
                "rootEndpoint": state.config.upstream.root_endpoint,
                "rootReachable": true,
                "authorization": body
            })))
        }
        Ok(response) => Ok(Json(json!({
            "registrarDid": state.did,
            "rootEndpoint": state.config.upstream.root_endpoint,
            "rootReachable": true,
            "status": "unknown",
            "rootStatusCode": response.status().as_u16()
        }))),
        Err(err) => Ok(Json(json!({
            "registrarDid": state.did,
            "rootEndpoint": state.config.upstream.root_endpoint,
            "rootReachable": false,
            "error": err.to_string()
        }))),
    }
}
