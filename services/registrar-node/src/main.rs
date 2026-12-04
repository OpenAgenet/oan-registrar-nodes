// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod admission;
mod app;
mod catalog;
mod config;
mod controller_index;
mod credentials;
mod error;
mod registration;
mod runtime_config;
mod status;
use admission::{readiness, spawn_worker, AdmissionMode, AdmissionState, WorkerInput};
use catalog::*;
use config::*;
use controller_index::*;
use credentials::*;
use error::{ApiError, ApiResult};
use registration::*;
use status::*;

use anyhow::{anyhow, Result};
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Datelike, Duration, Utc};
use futures::TryStreamExt;
use oan_core::{CapabilityTagTree, CryptoSuite, DataIntegrityProof, DidDocument, ResourceType};
use oan_credentials::{
    ed25519_public_key_multibase, sign_eddsa_jcs_credential, sign_mldsa44_jcs_credential,
    validate_current_credential_structure, validate_resource_registration_credential,
    CredentialGenerationRecord, CredentialGenerationStatus, CredentialIssuanceIntent,
    CredentialIssuanceIntentStatus, CredentialIssuanceLedger, CredentialProof,
    CredentialSchemaReference, CredentialStatusReference, ExternalIdentifierReference, OanIdentity,
    OanResourceRegistrationCredential, ResourceRegistrationCredentialSubject, OAN_VC_CONTEXTS,
    VC_RESOURCE_REGISTRATION,
};
use oan_crypto::mldsa44::MlDsa44KeyPair;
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
    RegistrationCredentialRevokeRequest as CredentialRevokeRequest, ResourceRegistrationSubmission,
    ResourceVerifyAndPublishRequest, OAN_RESOURCE_PROTOCOL_VERSION,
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
    credential_signing_key: CredentialSigningKey,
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

#[derive(Clone)]
enum CredentialSigningKey {
    Ed25519,
    MlDsa44(Arc<MlDsa44KeyPair>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MlDsa44CredentialSigningKeyFile {
    algorithm: String,
    #[serde(rename = "verificationMethodId")]
    verification_method_id: String,
    seed: String,
    #[serde(rename = "publicKeyMultibase")]
    public_key_multibase: String,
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
const CREDENTIAL_STATUS_INDEX_NAMESPACE: &str = "registrar.credential_status_index";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialStatusIndexRecord {
    resource_did: String,
}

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
    let credential_signing_key = load_credential_signing_key(&config, &did_doc)?;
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
        credential_signing_key,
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
    let app = app::build_router(&state)?;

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

fn load_credential_signing_key(
    config: &Config,
    did_document: &DidDocument,
) -> Result<CredentialSigningKey> {
    if config.security.credential_issuance.cryptosuite == "eddsa-jcs-2022" {
        return Ok(CredentialSigningKey::Ed25519);
    }
    let path = config
        .paths
        .credential_signing_key_file
        .as_ref()
        .ok_or_else(|| anyhow!("credential signing key file is required"))?;
    let key_file: MlDsa44CredentialSigningKeyFile =
        serde_json::from_str(&std::fs::read_to_string(path)?)?;
    if key_file.algorithm != "ML-DSA-44" {
        return Err(anyhow!("invalid ML-DSA-44 credential signing key"));
    }
    let seed = URL_SAFE_NO_PAD
        .decode(key_file.seed)
        .map_err(|_| anyhow!("invalid ML-DSA-44 credential signing seed"))?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-44 credential signing seed length"))?;
    let probe = MlDsa44KeyPair::from_seed("", seed);
    let public_key_multibase = probe
        .public_key_multibase()
        .map_err(|error| anyhow!(error))?;
    if key_file.public_key_multibase != public_key_multibase {
        return Err(anyhow!("registrar ML-DSA-44 public key mismatch"));
    }
    let verification_method = did_document
        .verification_method
        .iter()
        .find(|method| {
            method.method_type == "Multikey"
                && method.controller == did_document.id
                && method.public_key_multibase.as_deref() == Some(public_key_multibase.as_str())
                && did_document
                    .assertion_method
                    .iter()
                    .any(|method_id| method_id == &method.id)
        })
        .ok_or_else(|| anyhow!("registrar ML-DSA-44 assertion method missing"))?;
    if key_file.verification_method_id != verification_method.id {
        return Err(anyhow!("registrar ML-DSA-44 verification method mismatch"));
    }
    Ok(CredentialSigningKey::MlDsa44(Arc::new(
        MlDsa44KeyPair::from_seed(verification_method.id.clone(), seed),
    )))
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

