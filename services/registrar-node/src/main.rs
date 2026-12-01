// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod admission;
mod config;
mod runtime_config;
use admission::{readiness, spawn_worker, AdmissionMode, AdmissionState, WorkerInput};
use config::*;

use anyhow::{anyhow, Result};
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Datelike, Duration, Utc};
use futures::TryStreamExt;
use oan_core::{CapabilityTagTree, CryptoSuite, DataIntegrityProof, DidDocument, ResourceType};
use oan_credentials::{
    ed25519_public_key_multibase, sign_eddsa_jcs_credential, validate_current_credential_structure,
    validate_resource_registration_credential, CredentialGenerationRecord,
    CredentialGenerationStatus, CredentialIssuanceIntent, CredentialIssuanceIntentStatus,
    CredentialIssuanceLedger, CredentialProof, CredentialSchemaReference,
    CredentialStatusReference, ExternalIdentifierReference, OanIdentity,
    OanResourceRegistrationCredential, ResourceRegistrationCredentialSubject, OAN_VC_CONTEXTS,
    VC_RESOURCE_REGISTRATION,
};
use oan_crypto::{
    hash_json_with_suite, signing_key_from_private_key_jwk,
    verify_did_document_proof_compatible_value_isolated, verify_payload_with_proof,
    verifying_key_from_method, SigningKey, VerifiedWireDidDocument,
};
use oan_protocol::CredentialIssueOperation;
use oan_protocol::{
    validate_resource_routing_code, CredentialIssueControl, CredentialRevocationDeliveryStatus,
    CredentialRevocationOutboxRecord, CredentialRevocationPublishMode,
    CredentialRevocationPublishPayload, CredentialRevocationPublishRequest,
    CredentialRevocationPublishResultStatus, HealthResponse, RegistrationCredentialQueryRequest,
    ResourceRegistrationSubmission, ResourceVerifyAndPublishRequest, OAN_RESOURCE_PROTOCOL_VERSION,
    PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH, PATH_ROOT_RESOURCES_VERIFY_AND_PUBLISH,
    PROTOCOL_REGISTRATION_CREDENTIAL_QUERY_V1, PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION,
    PURPOSE_CREDENTIAL_REVOCATION_PUBLISH, PURPOSE_REGISTRATION_CREDENTIAL_ISSUE,
    PURPOSE_REGISTRATION_CREDENTIAL_QUERY, PURPOSE_VERIFY_AND_PUBLISH,
};
use oan_semantic_recommender::{
    normalize_capability_tags, RegistrationSuggestionContext, RegistrationSuggestionInput,
    SemanticRecommender,
};
use oan_service_security::{
    create_signed_request_envelope, find_relationship_method, request_id, request_nonce,
    verify_and_store_nonce, verify_controller_authorization_proof_with_document,
    verify_subject_control_proof_with_clock_skew, ControllerAuthorizationVerificationContext,
    DidControlVerificationContext, SignedRequestEnvelopeInput, VerificationRelationship,
};
use oan_storage::{
    did_to_file_name, CredentialIssuerLease, CredentialIssuerWriter, DatabaseBackend,
    DatabaseConfig, JsonStore, NamespacePageCursor, PostgresJsonStore, QueryLimits,
    SqliteJsonStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
    time::Instant,
};
use tokio::sync::Notify;
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};

#[derive(Clone)]
struct AppState {
    data: JsonStore,
    config: Config,
    did: String,
    signing_key: SigningKey,
    sqlite: Option<SqliteJsonStore>,
    postgres: Option<PostgresJsonStore>,
    client: reqwest::Client,
    recommender: Arc<SemanticRecommender>,
    stats_cache: Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>,
    infrastructure_admission: AdmissionState,
    credential_issuance_lock: Arc<tokio::sync::Mutex<()>>,
    credential_issuer: Option<CredentialIssuerWriter>,
    revocation_notify: Arc<Notify>,
    revocation_pending: Arc<tokio::sync::Mutex<BTreeSet<String>>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ResourceListQuery {
    #[serde(rename = "afterDid")]
    after_did: Option<String>,
    limit: Option<u32>,
}

const REGISTRAR_DEFAULT_PAGE_SIZE: u32 = 100;
const REGISTRAR_MAX_PAGE_SIZE: u32 = 500;
const REGISTRAR_MAX_RECORD_BYTES: usize = 1024 * 1024;
const REGISTRAR_MAX_PAGE_BYTES: usize = 8 * 1024 * 1024;
const CONTROLLER_INDEX_BACKFILL_PAGE_SIZE: u32 = 100;
const CONTROLLER_INDEX_BACKFILL_MAX_RECORDS: usize = 500;
const CONTROLLER_INDEX_BACKFILL_STATE_FILE: &str = "controller-index/backfill-state.json";
const CREDENTIAL_REVOCATION_RECOVERY_PAGE_SIZE: u32 = 100;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ControllerBackfillState {
    updated_at: String,
    record_key: String,
}

#[derive(Clone, Debug)]
enum ResourceRecordPageCursor {
    Database(NamespacePageCursor),
    File(String),
    LegacyIndex(usize),
}

#[derive(Debug)]
struct ResourceRecordPage {
    items: Vec<Value>,
    next_cursor: Option<ResourceRecordPageCursor>,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn internal(error: impl Into<anyhow::Error>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: error.into().to_string(),
        }
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

const REGISTRATION_CREDENTIAL_QUERY_MAX_CLOCK_SKEW_SECONDS: i64 = 300;
const REGISTRATION_CREDENTIAL_QUERY_NONCE_TTL_SECONDS: i64 = 600;
const REGISTRATION_CREDENTIAL_ISSUE_MAX_CLOCK_SKEW_SECONDS: i64 = 300;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistrationCredentialIssueChallenge {
    resource_did: String,
    controller_did: String,
    verification_method: String,
    purpose: String,
    audience: String,
    control: CredentialIssueControl,
    nonce: String,
    created: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistrationCredentialIssueRequest {
    challenge: RegistrationCredentialIssueChallenge,
    controller_did_document: DidDocument,
    proof: DataIntegrityProof,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistrationCredentialIssuanceState {
    #[serde(flatten)]
    ledger: CredentialIssuanceLedger,
    #[serde(default)]
    responses: BTreeMap<String, Value>,
    #[serde(default)]
    revocation_outbox: BTreeMap<String, CredentialRevocationOutboxRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialRevokeChallenge {
    credential_id: String,
    controller_did: String,
    verification_method: String,
    purpose: String,
    audience: String,
    reason_code: String,
    idempotency_key: String,
    nonce: String,
    created: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialRevokeRequest {
    challenge: CredentialRevokeChallenge,
    controller_did_document: DidDocument,
    proof: DataIntegrityProof,
}

fn main() -> Result<()> {
    let cli = oan_config::NodeCli::parse();
    if matches!(
        cli.command,
        Some(
            oan_config::NodeCommand::SemanticRebuild(_)
                | oan_config::NodeCommand::SemanticBackfillSkipped(_)
                | oan_config::NodeCommand::SemanticEvaluate(_)
                | oan_config::NodeCommand::SemanticRebuildEvaluate(_)
        )
    ) {
        return Err(anyhow!(
            "semantic commands are supported only by discovery-node"
        ));
    }
    if cli.legacy_config.is_some() {
        eprintln!("deprecated positional configuration path; use --config");
    }
    let path = cli.path("services/registrar-node/config.example.toml")?;
    let (config, sources) = load_config_details(path.to_string_lossy().into_owned())?;
    if cli.inspect(&config, &sources)? {
        return Ok(());
    }
    let runtime = config.runtime.build()?;
    oan_crypto::initialize_did_verification_executor(config.runtime.did_verification)
        .map_err(|e| anyhow!(e))?;
    runtime.block_on(async { tokio::spawn(async_main(config)).await? })
}

async fn async_main(config: Config) -> Result<()> {
    validate_stats_report_config(&config.stats_report)?;
    let identity: OanIdentity = JsonStore::new(".").read(&config.paths.identity_file)?;
    identity
        .validate_data_integrity()
        .await
        .map_err(|err| anyhow!("invalid OAN Identity: {err}"))?;
    let did_doc: DidDocument = identity.did_document.clone();
    did_doc
        .validate_infrastructure_profile(ResourceType::RegistrarNode)
        .map_err(|error| anyhow!("invalid registrar DID document profile: {error}"))?;
    let signing_key =
        signing_key_from_private_key_jwk(CryptoSuite::Ed25519Sha256, &identity.private_key_jwk)?;
    // Public projection used by existing registration paths; identity.json remains authoritative.
    JsonStore::new(&config.paths.data_dir).write("did-document.json", &did_doc)?;
    let (sqlite, postgres) = match config.paths.database_url.as_deref() {
        Some(url) if !url.is_empty() => {
            let database = DatabaseConfig::parse(url)?;
            match database.backend() {
                DatabaseBackend::Sqlite => {
                    let sqlite = SqliteJsonStore::connect_with_pool(
                        url,
                        &runtime_config::pool_options(&config.database.pool, url)?,
                    )
                    .await?;
                    (Some(sqlite), None)
                }
                DatabaseBackend::Postgres => {
                    let postgres = PostgresJsonStore::connect_with_pool(
                        url,
                        &runtime_config::pool_options(&config.database.pool, url)?,
                    )
                    .await?;
                    (None, Some(postgres))
                }
            }
        }
        _ => (None, None),
    };
    let credential_issuer = CredentialIssuerWriter::from_environment(
        sqlite.as_ref(),
        postgres.as_ref(),
        "registrar-registration-vc",
    )
    .await?;
    let state = AppState {
        data: JsonStore::new(&config.paths.data_dir),
        config: config.clone(),
        did: identity.did,
        signing_key,
        sqlite,
        postgres,
        client: reqwest::Client::new(),
        recommender: Arc::new(SemanticRecommender::new()?),
        stats_cache: Arc::new(tokio::sync::Mutex::new(None)),
        infrastructure_admission: AdmissionState::default(),
        credential_issuance_lock: Arc::new(tokio::sync::Mutex::new(())),
        credential_issuer,
        revocation_notify: Arc::new(Notify::new()),
        revocation_pending: Arc::new(tokio::sync::Mutex::new(BTreeSet::new())),
    };
    let admission_mode = config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()
        .map_err(|error| anyhow!(error))?;
    if admission_mode != AdmissionMode::Disabled
        && config
            .security
            .infrastructure_admission
            .runtime_endpoint
            .is_some()
    {
        let endpoint =
            config.server.endpoint.clone().ok_or_else(|| {
                anyhow!("server.endpoint is required for infrastructure admission")
            })?;
        let did_document: DidDocument = state.data.read("did-document.json")?;
        let did_document_hash = format!(
            "sha256:{}",
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, &did_document)?
        );
        spawn_worker(WorkerInput {
            config: config.security.infrastructure_admission.clone(),
            root_endpoint: config.upstream.root_endpoint.clone(),
            root_did: config.security.upstream.root_did.clone(),
            subject_did: state.did.clone(),
            endpoint,
            did_document_hash,
            signing_key: state.signing_key.clone(),
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(15))
                .build()?,
            state: state.infrastructure_admission.clone(),
        });
    }
    let app = Router::new()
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
        .layer(build_cors_layer(&config.cors)?)
        .with_state(state.clone());

    spawn_credential_revocation_worker(state.clone());

    let backfill_state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = backfill_controller_index(&backfill_state).await {
            eprintln!("controller index backfill failed: {error}");
        }
    });

    if state.config.stats_report.enabled {
        let report_state = state.clone();
        tokio::spawn(async move {
            registrar_stats_report_loop(report_state).await;
        });
    }

    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port).parse()?;
    println!("registrar-node listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn validate_stats_report_config(config: &StatsReportConfig) -> Result<()> {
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

fn build_cors_layer(config: &CorsConfig) -> Result<CorsLayer> {
    let origins: Vec<HeaderValue> = config
        .allowed_origins
        .iter()
        .map(|origin| HeaderValue::from_str(origin))
        .collect::<std::result::Result<_, _>>()?;
    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers(AllowHeaders::any()))
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        node_type: "registrar".to_owned(),
        did: Some(state.did),
    })
}

async fn ready(State(state): State<AppState>) -> Response {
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

async fn acquire_credential_issuer_lease(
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

async fn assert_credential_issuer_lease(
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

async fn registrar_did_document(State(state): State<AppState>) -> ApiResult<DidDocument> {
    state
        .data
        .read("did-document.json")
        .map(Json)
        .map_err(ApiError::internal)
}

async fn register_resource_raw(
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


async fn register_resource_with_raw_document(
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
            status_id,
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

async fn verify_subject_control_for_submission(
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

async fn verify_registration_did_document_for_wire(
    raw_did_document: Value,
) -> std::result::Result<VerifiedWireDidDocument, ApiError> {
    verify_did_document_proof_compatible_value_isolated(raw_did_document)
        .await
        .map_err(|error| ApiError::bad_request(error.to_string()))
}

async fn verify_controller_authorization_for_submission(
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

fn validate_root_acceptance_response(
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

async fn read_registered_resource_document(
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

async fn build_registration_credential_access(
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

fn controller_index_key(controller_did: &str, verification_method: &str) -> String {
    format!(
        "{}--{}",
        did_to_file_name(controller_did),
        did_to_file_name(verification_method)
    )
}

async fn read_controller_index(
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

async fn write_controller_index(state: &AppState, projection: &Value) -> Result<()> {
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

async fn upsert_controller_index_from_document(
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

async fn backfill_controller_index(state: &AppState) -> Result<usize> {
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

async fn validate_controller_index(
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

fn validate_resource_authorized_domains_for_registrar(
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

fn validate_authorized_domain_list(domains: &[String]) -> std::result::Result<(), String> {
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

fn authorized_domain_covers(granted: &str, requested: &str) -> bool {
    granted == requested
        || requested
            .strip_prefix(granted)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

fn authorized_domains_cover(granted: &[String], requested: &[String]) -> bool {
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

fn validate_resource_authorized_domains(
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

fn build_resource_verify_and_publish_request_with_raw(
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


fn issue_resource_registration_credential(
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

fn credential_signing_method(state: &AppState) -> std::result::Result<String, ApiError> {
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

fn sign_resource_registration_credential(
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
            id: format!(
                "{}/credentials/{}/status",
                state
                    .config
                    .server
                    .endpoint
                    .as_deref()
                    .unwrap_or("http://127.0.0.1:8000")
                    .trim_end_matches('/'),
                status_id
            ),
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
    credential.proof =
        sign_eddsa_jcs_credential(&unsigned, key_id.to_owned(), issued_at, &state.signing_key)
            .map_err(ApiError::internal)?;
    validate_resource_registration_credential(&credential).map_err(ApiError::internal)?;
    serde_json::to_value(credential).map_err(ApiError::internal)
}

fn issue_resource_registration_credential_from_record(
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

fn required_record_string(record: &Value, field: &str) -> std::result::Result<String, ApiError> {
    record
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ApiError::bad_request(format!("resource_{field}_missing")))
}

fn issuance_state_from_record(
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

fn credential_fact_digest(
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

fn validate_registration_credential_issue_eligibility(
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

fn random_uuid_v4() -> String {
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

fn random_opaque_status_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|value| format!("{value:02x}")).collect()
}

async fn write_resource_record(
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

async fn read_resource_records(state: &AppState) -> Result<Vec<Value>> {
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

async fn read_resource_record_page(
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
            .filter(|name| after.map_or(true, |after| name.as_str() > after))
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

async fn read_resource_record(state: &AppState, did: &str) -> Result<Option<Value>> {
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

async fn resource_record_count(state: &AppState) -> Result<usize> {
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

async fn api_status(State(state): State<AppState>) -> ApiResult<Value> {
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

async fn api_stats(State(state): State<AppState>) -> ApiResult<Value> {
    registrar_stats_body(&state)
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

async fn registrar_stats_body(state: &AppState) -> Result<Value> {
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

async fn compute_registrar_stats_body(state: &AppState) -> Result<Value> {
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

fn accumulate_registrar_stats(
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

async fn registrar_stats_report_loop(state: AppState) {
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

async fn report_registrar_stats_once(state: &AppState) -> Result<()> {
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

async fn api_root_authorization(State(state): State<AppState>) -> ApiResult<Value> {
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

async fn api_resources(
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

fn public_resource_record_projection_from_json(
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

async fn api_resource_detail(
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

async fn api_registration_credential_status(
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

async fn api_registration_credential_status_by_id(
    State(state): State<AppState>,
    AxumPath(status_id): AxumPath<String>,
) -> ApiResult<Value> {
    if status_id.len() != 32 || !status_id.bytes().all(|value| value.is_ascii_hexdigit()) {
        return Err(ApiError::not_found("credential_status_not_found"));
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
            let Some(issuance) = record.get("registrationCredentialIssuance") else {
                continue;
            };
            let issuance_state: RegistrationCredentialIssuanceState =
                serde_json::from_value(issuance.clone()).map_err(ApiError::internal)?;
            if let Some(generation) = issuance_state
                .ledger
                .credentials
                .values()
                .find(|generation| generation.status_id == status_id)
            {
                let updated_at = generation.status_updated_at.unwrap_or(generation.issued_at);
                return Ok(Json(json!({
                    "issuerDid": state.did,
                    "credentialId": generation.credential_id,
                    "subjectDid": record.get("resourceDid"),
                    "state": generation.status,
                    "reasonCode": generation.reason,
                    "replacementCredentialId": generation.replacement_credential_id,
                    "updatedAt": updated_at,
                    "nextUpdate": Utc::now() + Duration::seconds(30),
                })));
            }
        }
        let Some(next_cursor) = page.next_cursor else {
            break;
        };
        cursor = Some(next_cursor);
    }
    Err(ApiError::not_found("credential_status_not_found"))
}

async fn api_revoke_registration_credential(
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
        return Ok(Json(json!({
            "status": "revoked",
            "credentialId": credential_id,
            "requestId": request_id,
            "deliveryStatus": "ready",
        })));
    }
}

async fn find_resource_record_by_credential_id(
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

fn verify_credential_revoke_request(
    state: &AppState,
    record: &Value,
    request: &CredentialRevokeRequest,
) -> std::result::Result<(), ApiError> {
    let challenge = &request.challenge;
    if challenge.purpose != "credential-revocation"
        || challenge.audience != state.did
        || challenge.nonce.len() < 16
        || !(16..=256).contains(&challenge.idempotency_key.len())
        || !matches!(
            challenge.reason_code.as_str(),
            "controller_request"
                | "key_compromise"
                | "policy_violation"
                | "operator_action"
                | "subject_decommissioned"
                | "issuance_error"
        )
        || challenge.created > Utc::now() + Duration::seconds(300)
        || Utc::now() > challenge.created + Duration::seconds(300)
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

fn parse_revocation_publish_mode(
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

fn new_credential_revocation_outbox(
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

fn spawn_credential_revocation_worker(state: AppState) {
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

async fn recover_credential_revocation_pending(state: &AppState) -> Result<usize> {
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

async fn process_credential_revocation(state: &AppState, resource_did: &str) -> Result<()> {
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

async fn prepare_credential_revocation_attempt(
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

async fn publish_credential_revocation(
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

async fn publish_credential_revocation_direct(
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

async fn publish_credential_revocation_via_root(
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

async fn query_root_credential_revocation(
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

async fn decode_credential_revocation_publish_response(
    response: reqwest::Response,
) -> Result<oan_protocol::CredentialRevocationPublishResponse> {
    if !response.status().is_success() {
        return Err(anyhow!("credential_revocation_publisher_rejected"));
    }
    Ok(response.json().await?)
}

async fn update_credential_revocation_failure(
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

async fn api_issue_registration_credential(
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
                    if !issuance.revocation_outbox.contains_key(&outbox_key) {
                        issuance.revocation_outbox.insert(
                            outbox_key,
                            new_credential_revocation_outbox(
                                &state,
                                &previous_id,
                                "superseded",
                                completed_at,
                            )?,
                        );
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

async fn verify_registration_credential_issue_request(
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

fn public_resource_record_projection(record: &Value) -> Value {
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

async fn api_registration_credential(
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

fn verify_registration_credential_query(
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

fn registration_credential_query_path(resource_did: &str) -> String {
    format!(
        "/resources/{}/registration-credential",
        percent_encode_path_segment(resource_did)
    )
}

fn controller_method_hash(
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

fn percent_encode_path_segment(value: &str) -> String {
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

async fn api_capability_tree() -> ApiResult<Value> {
    let tree = CapabilityTagTree::load_from_path("../../docs/capability-tree-v1.json").unwrap_or(
        CapabilityTagTree {
            version: 1,
            tags: vec![],
            tree: vec![],
        },
    );
    Ok(Json(json!(tree)))
}

async fn api_suggest_tags(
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

async fn api_normalize_tags(Json(payload): Json<Value>) -> ApiResult<Value> {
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

async fn api_registration_domain_catalog(State(state): State<AppState>) -> ApiResult<Value> {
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

async fn api_registration_suggestions(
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

fn registration_suggestion_context(
    state: &AppState,
) -> std::result::Result<RegistrationSuggestionContext, ApiError> {
    Ok(RegistrationSuggestionContext {
        registrar_did: state.did.clone(),
        allowed_domains: registrar_authorized_domains(state)?,
        max_authorized_domain_candidates: 8,
        max_capability_tag_candidates: 12,
    })
}

fn registrar_authorized_domains(state: &AppState) -> std::result::Result<Vec<String>, ApiError> {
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

fn domain_covered_by_scope(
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

