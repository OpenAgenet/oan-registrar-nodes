// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use axum::{routing::post, Router};
use chrono::{Duration, Utc};
use oan_core::{
    OanMetadata, ProtocolBinding, ResourceDescription, ResourceType, ServiceEndpoint, SubjectType,
    VerificationMethod,
};
use oan_crypto::{
    build_data_integrity_proof, generate_ed25519_keypair, private_key_jwk, public_key_multibase,
    sign_oan_data_integrity, VerifyingKey,
};
use oan_protocol::{
    ControllerAuthorizationChallenge, ControllerAuthorizationProofBundle, DidControlChallenge,
    RegistrationCredentialQueryChallenge, SubjectControlProofBundle,
};
use std::sync::{Mutex, OnceLock};
use tempfile::tempdir;
use tokio::sync::Mutex as TokioMutex;

static TEST_DID_SIGNING_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TEST_REGISTER_RESOURCE_LOCK: OnceLock<TokioMutex<()>> = OnceLock::new();




fn test_ed25519_key(label: &str) -> ed25519_dalek::SigningKey {
    let mut seed = [0u8; 32];
    for (index, byte) in label.as_bytes().iter().enumerate() {
        let slot = index % seed.len();
        seed[slot] = seed[slot]
            .wrapping_add(*byte)
            .wrapping_add((index as u8).wrapping_mul(31));
    }
    ed25519_dalek::SigningKey::from_bytes(&seed)
}



fn app_state(dir: &std::path::Path) -> AppState {
    let key = generate_ed25519_keypair();
    let did = "did:oan:P9aBc:6HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned();
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let mut did_document = sample_document(&did);
    did_document.verification_method[0].public_key_multibase =
        Some(public_key_multibase(&verifying_key));
    did_document.verification_method[0].public_key_jwk = Some(public_key_jwk(&verifying_key));
    let multikey_id = format!("{did}#key-multikey");
    did_document.verification_method.push(VerificationMethod {
        id: multikey_id.clone(),
        method_type: "Multikey".to_owned(),
        controller: did.clone(),
        crypto_suite: Some(CryptoSuite::Ed25519Sha256),
        public_key_format: Some("multibase".to_owned()),
        public_key_multibase: Some(ed25519_public_key_multibase(&verifying_key).unwrap()),
        public_key_jwk: None,
    });
    did_document.authentication.push(multikey_id.clone());
    did_document.assertion_method.push(multikey_id);
    sign_test_did_document(&mut did_document, key.clone());
    JsonStore::new(dir)
        .write("did-document.json", &did_document)
        .unwrap();
    AppState {
        data: JsonStore::new(dir),
        config: Config {
            runtime: Default::default(),
            database: Default::default(),
            server: ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 8002,
                endpoint: Some("http://127.0.0.1:8002".to_owned()),
                credential_status_base_url: None,
            },
            cors: CorsConfig::default(),
            security: SecurityConfig {
                upstream: UpstreamSecurityConfig {
                    root_did: "did:oan:QwErT:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned(),
                },
                infrastructure_admission: InfrastructureAdmissionConfig::default(),
                credential_revocation: CredentialRevocationConfig::default(),
                credential_issuance: CredentialIssuanceConfig::default(),
            },
            stats_report: StatsReportConfig::default(),
            upstream: UpstreamConfig {
                root_endpoint: "http://127.0.0.1:8001".to_owned(),
            },
            paths: PathConfig {
                data_dir: dir.to_path_buf(),
                records_dir: dir.join("records"),
                identity_file: dir.join("identity.json"),
                credential_signing_key_file: None,
                controller_authorization_nonce_file: dir
                    .join("controller-authorization-nonces.json"),
                registration_credential_query_nonce_file: dir
                    .join("registration-credential-query-nonces.json"),
                credential_revocation_nonce_file: dir.join("credential-revocation-nonces.json"),
                database_url: None,
            },
        },
        did,
        signing_key: SigningKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key,
        },
        credential_signing_key: CredentialSigningKey::Ed25519,
        sqlite: None,
        postgres: None,
        client: reqwest::Client::new(),
        recommender: Arc::new(SemanticRecommender::new().unwrap()),
        stats_cache: Arc::new(tokio::sync::Mutex::new(None)),
        infrastructure_admission: AdmissionState::default(),
        credential_issuance_lock: Arc::new(tokio::sync::Mutex::new(())),
        credential_issuer: None,
        revocation_notify: Arc::new(Notify::new()),
        revocation_pending: Arc::new(tokio::sync::Mutex::new(BTreeSet::new())),
        stats_computations: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    }
}






async fn call_register_resource(
    state: AppState,
    submission: ResourceRegistrationSubmission,
) -> ApiResult<Value> {
    let _guard = TEST_REGISTER_RESOURCE_LOCK
        .get_or_init(|| TokioMutex::new(()))
        .lock()
        .await;
    register_resource(State(state), Json(submission)).await
}

fn sign_test_did_document(document: &mut DidDocument, key: ed25519_dalek::SigningKey) {
    let _guard = TEST_DID_SIGNING_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap();
    for _ in 0..16 {
        document.proof = None;
        let did = document.id.clone();
        let signing_key = SigningKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key: key.clone(),
        };
        let private_jwk = private_key_jwk(&signing_key);
        let unsigned = document.clone();
        let signed = std::thread::Builder::new()
            .name("registrar-test-did-signer".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                futures::executor::block_on(sign_oan_data_integrity(
                    serde_json::to_value(&unsigned).unwrap(),
                    &did,
                    private_jwk,
                ))
            })
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        let signed_document: DidDocument = serde_json::from_value(signed).unwrap();
        let round_tripped = serde_json::to_value(&signed_document).unwrap();
        if verify_did_document_proof_standard_value_blocking(round_tripped).is_ok() {
            *document = signed_document;
            return;
        }
    }
    panic!("failed to build a stable signed DID Document test fixture");
}

fn sample_document(did: &str) -> DidDocument {
    let key = test_ed25519_key(did);
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let mut document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.to_owned(),
        controller: Some(oan_core::DidController::Did(did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: format!("{did}#key-1"),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: did.to_owned(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: Some("multibase".to_owned()),
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![format!("{did}#key-1")],
        assertion_method: vec![format!("{did}#key-1")],
        capability_invocation: vec![format!("{did}#key-1")],
        service: vec![ServiceEndpoint {
            id: format!("{did}#download"),
            service_type: "SkillPackageDownload".to_owned(),
            service_endpoint: "https://example.org/skill.json".to_owned(),
            version: Some("1".to_owned()),
            protocol: Some("https".to_owned()),
            server_type: None,
            port: None,
        }],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: SubjectType::Skill,
            resource_type: ResourceType::Skill,
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: None,
            issuer_did: None,
            ttl: None,
            resource_description: Some(ResourceDescription {
                name: Some("Contract Skill".to_owned()),
                description: Some("Review contracts".to_owned()),
                capability_tags: vec!["legal.contract.review".to_owned()],
                ..Default::default()
            }),
            agent_description: None,
            capability_tags: vec!["legal.contract.review".to_owned()],
            authorized_domains: vec!["legal".to_owned()],
            protocol_bindings: vec![ProtocolBinding {
                id: format!("{did}#binding-https"),
                protocol: "https".to_owned(),
                version: None,
                transport: Some("http".to_owned()),
                service_ref: Some(format!("{did}#download")),
                schema_ref: None,
                extra: Default::default(),
            }],
            implementation_links: vec![],
            credential_requirements: vec![],
            package_info: Some(oan_core::PackageInfo {
                manifest_url: Some("https://example.org/skill.json".to_owned()),
                download_url: None,
                package_hash: Some("sha256:placeholder-package".to_owned()),
                metadata_hash: Some("sha256:placeholder-metadata".to_owned()),
                root_proof_ref: None,
                version: Some("1".to_owned()),
                version_scheme: None,
                previous_version: None,
                release_notes_url: None,
                created_at: None,
                updated_at: None,
                expires_at: None,
            }),
            service_policy: None,
            network_scope: None,
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    sign_test_did_document(&mut document, key);
    document
}

fn sample_submission() -> ResourceRegistrationSubmission {
    let did = "did:oan:6HkPq:7HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu";
    let document = sample_document(did);
    let did_document_hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, &document).unwrap();
    let mut submission = ResourceRegistrationSubmission {
        resource_did: did.to_owned(),
        resource_type: ResourceType::Skill,
        did_document: document,
        did_document_hash: format!("sha256:{did_document_hash}"),
        metadata: json!({"name": "Contract Skill", "description": "Review contracts"}),
        package_version: "1".to_owned(),
        package_hash: "sha256:placeholder-package".to_owned(),
        metadata_hash: "sha256:placeholder-metadata".to_owned(),
        hash_algorithm: "sha256".to_owned(),
        registration_credential: json!({"status": "active"}),
        subject_control_proof: SubjectControlProofBundle {
            challenge: DidControlChallenge {
                challenge_id: "challenge-1".to_owned(),
                draft_id: "resource-draft-1".to_owned(),
                subject_did: did.to_owned(),
                did_document_hash: format!("sha256:{did_document_hash}"),
                registrar_did: "did:oan:P9aBc:6HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned(),
                purpose: "resource-registration".to_owned(),
                verification_method: format!("{did}#key-1"),
                nonce: "nonce-1".to_owned(),
                issued_at: Utc::now(),
                expires_at: Utc::now() + Duration::seconds(300),
            },
            proof: oan_core::DataIntegrityProof {
                context: None,
                proof_type: "DataIntegrityProof".to_owned(),
                creator: format!("{did}#key-1"),
                created: Utc::now(),
                proof_purpose: "assertionMethod".to_owned(),
                proof_value: "placeholder".to_owned(),
                crypto_suite: Some(CryptoSuite::Ed25519Sha256),
                hash_algorithm: Some("sha256".to_owned()),
                verification_method: Some(format!("{did}#key-1")),
            },
            verified_at: Some(Utc::now()),
            verified_verification_method: Some(format!("{did}#key-1")),
            proof_hash: Some("proof-hash".to_owned()),
        },
        controller_authorization_proof: None,
    };
    sign_subject_control_proof(&mut submission);
    submission
}

fn sample_submission_with_external_identifiers(
    external_identifiers: Vec<ExternalIdentifier>,
) -> ResourceRegistrationSubmission {
    let did = "did:oan:6HkPq:7HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu";
    let key = test_ed25519_key(did);
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let mut document = sample_document(did);
    document.proof = None;
    document.verification_method[0].public_key_multibase =
        Some(public_key_multibase(&verifying_key));
    document.verification_method[0].public_key_jwk = Some(public_key_jwk(&verifying_key));
    document.oan_metadata.as_mut().unwrap().external_identifiers = external_identifiers;
    sign_test_did_document(&mut document, key);
    let did_document_hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, &document).unwrap();
    let mut submission = ResourceRegistrationSubmission {
        resource_did: did.to_owned(),
        resource_type: ResourceType::Skill,
        did_document: document,
        did_document_hash: format!("sha256:{did_document_hash}"),
        metadata: json!({"name": "Contract Skill", "description": "Review contracts"}),
        package_version: "1".to_owned(),
        package_hash: "sha256:placeholder-package".to_owned(),
        metadata_hash: "sha256:placeholder-metadata".to_owned(),
        hash_algorithm: "sha256".to_owned(),
        registration_credential: json!({"status": "active"}),
        subject_control_proof: SubjectControlProofBundle {
            challenge: DidControlChallenge {
                challenge_id: "challenge-1".to_owned(),
                draft_id: "resource-draft-1".to_owned(),
                subject_did: did.to_owned(),
                did_document_hash: format!("sha256:{did_document_hash}"),
                registrar_did: "did:oan:P9aBc:6HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned(),
                purpose: "resource-registration".to_owned(),
                verification_method: format!("{did}#key-1"),
                nonce: "nonce-1".to_owned(),
                issued_at: Utc::now(),
                expires_at: Utc::now() + Duration::seconds(300),
            },
            proof: oan_core::DataIntegrityProof {
                context: None,
                proof_type: "DataIntegrityProof".to_owned(),
                creator: format!("{did}#key-1"),
                created: Utc::now(),
                proof_purpose: "assertionMethod".to_owned(),
                proof_value: "placeholder".to_owned(),
                crypto_suite: Some(CryptoSuite::Ed25519Sha256),
                hash_algorithm: Some("sha256".to_owned()),
                verification_method: Some(format!("{did}#key-1")),
            },
            verified_at: Some(Utc::now()),
            verified_verification_method: Some(format!("{did}#key-1")),
            proof_hash: Some("proof-hash".to_owned()),
        },
        controller_authorization_proof: None,
    };
    sign_subject_control_proof(&mut submission);
    submission
}

fn sign_subject_control_proof(submission: &mut ResourceRegistrationSubmission) {
    let key = test_ed25519_key(&submission.resource_did);
    sign_subject_control_proof_with_key(submission, key);
}

fn sign_subject_control_proof_with_key(
    submission: &mut ResourceRegistrationSubmission,
    key: ed25519_dalek::SigningKey,
) {
    submission.subject_control_proof.challenge.subject_did = submission.resource_did.clone();
    submission.subject_control_proof.challenge.did_document_hash =
        submission.did_document_hash.clone();
    let verification_method = format!("{}#key-1", submission.resource_did);
    submission
        .subject_control_proof
        .challenge
        .verification_method = verification_method.clone();
    let signing_key = SigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key,
    };
    submission.subject_control_proof.proof = build_data_integrity_proof(
        &submission.subject_control_proof.challenge,
        submission.resource_did.clone(),
        verification_method.clone(),
        &signing_key,
    )
    .unwrap();
    submission.subject_control_proof.verified_at = Some(Utc::now());
    submission
        .subject_control_proof
        .verified_verification_method = Some(verification_method);
    submission.subject_control_proof.proof_hash = None;
}

fn attach_external_controller_proof(
    submission: &mut ResourceRegistrationSubmission,
    controller_did: &str,
) {
    attach_controller_transition_proof(submission, controller_did, controller_did);
}

fn attach_controller_transition_proof(
    submission: &mut ResourceRegistrationSubmission,
    next_controller_did: &str,
    authorizer_did: &str,
) {
    let resource_key = test_ed25519_key(&submission.resource_did);
    let controller_key = test_ed25519_key(authorizer_did);
    let controller_method = format!("{authorizer_did}#key-1");
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: controller_key.verifying_key(),
    };
    let mut controller_document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: authorizer_did.to_owned(),
        controller: Some(oan_core::DidController::Did(authorizer_did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: controller_method.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: authorizer_did.to_owned(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: Some("multibase".to_owned()),
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![controller_method.clone()],
        assertion_method: vec![controller_method.clone()],
        capability_invocation: vec![controller_method.clone()],
        service: vec![],
        proof: None,
        oan_metadata: None,
    };
    sign_test_did_document(&mut controller_document, controller_key.clone());
    let metadata = submission.did_document.oan_metadata.as_mut().unwrap();
    submission.did_document.controller =
        Some(oan_core::DidController::Did(next_controller_did.to_owned()));
    metadata.controller_did = Some(next_controller_did.to_owned());
    metadata.publisher_did = Some(next_controller_did.to_owned());
    let resource_method = format!("{}#key-1", submission.resource_did);
    let resource_verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: resource_key.verifying_key(),
    };
    let method = submission
        .did_document
        .verification_method
        .first_mut()
        .unwrap();
    method.id = resource_method.clone();
    method.controller = submission.resource_did.clone();
    method.public_key_multibase = Some(public_key_multibase(&resource_verifying_key));
    method.public_key_jwk = Some(public_key_jwk(&resource_verifying_key));
    submission.did_document.authentication = vec![resource_method.clone()];
    submission.did_document.assertion_method = vec![resource_method.clone()];
    submission.did_document.capability_invocation = vec![resource_method.clone()];
    sign_test_did_document(&mut submission.did_document, resource_key);
    let did_document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &submission.did_document).unwrap();
    submission.did_document_hash = format!("sha256:{did_document_hash}");
    submission.subject_control_proof.challenge.did_document_hash =
        submission.did_document_hash.clone();
    sign_subject_control_proof(submission);
    let challenge = ControllerAuthorizationChallenge {
        challenge_id: "controller-auth-test".to_owned(),
        resource_did: submission.resource_did.clone(),
        controller_did: authorizer_did.to_owned(),
        publisher_did: Some(next_controller_did.to_owned()),
        did_document_hash: submission.did_document_hash.clone(),
        metadata_hash: submission.metadata_hash.clone(),
        registrar_did: "did:oan:P9aBc:6HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned(),
        purpose: PURPOSE_CONTROLLER_AUTHORIZATION_REGISTRATION.to_owned(),
        verification_method: controller_method.clone(),
        nonce: "controller-auth-nonce".to_owned(),
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::seconds(300),
    };
    let signing_key = SigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: controller_key,
    };
    let proof = oan_crypto::build_data_integrity_proof(
        &challenge,
        authorizer_did.to_owned(),
        controller_method,
        &signing_key,
    )
    .unwrap();
    submission.controller_authorization_proof = Some(ControllerAuthorizationProofBundle {
        challenge,
        controller_did_document: controller_document,
        proof,
    });
}

fn controller_query_request(
    state: &AppState,
    resource_did: &str,
    controller_did: &str,
    nonce: &str,
) -> RegistrationCredentialQueryRequest {
    let controller_key = generate_ed25519_keypair();
    let controller_method = format!("{controller_did}#key-1");
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: controller_key.verifying_key(),
    };
    let controller_document = DidDocument {
        context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
        id: controller_did.to_owned(),
        controller: Some(oan_core::DidController::Did(controller_did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: controller_method.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: controller_did.to_owned(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: Some("multibase".to_owned()),
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: None,
        }],
        authentication: vec![controller_method.clone()],
        assertion_method: vec![controller_method.clone()],
        capability_invocation: vec![controller_method.clone()],
        service: vec![],
        proof: None,
        oan_metadata: None,
    };
    let challenge = RegistrationCredentialQueryChallenge {
        method: "POST".to_owned(),
        path: registration_credential_query_path(resource_did),
        resource_did: resource_did.to_owned(),
        controller_did: controller_did.to_owned(),
        verification_method: controller_method.clone(),
        purpose: PURPOSE_REGISTRATION_CREDENTIAL_QUERY.to_owned(),
        request_timestamp: Utc::now(),
        request_nonce: nonce.to_owned(),
        aud: state.did.clone(),
        protocol_version: PROTOCOL_REGISTRATION_CREDENTIAL_QUERY_V1.to_owned(),
        body_hash: None,
    };
    let signing_key = SigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: controller_key,
    };
    let proof = oan_crypto::build_data_integrity_proof(
        &challenge,
        controller_did.to_owned(),
        controller_method,
        &signing_key,
    )
    .unwrap();
    RegistrationCredentialQueryRequest {
        challenge,
        controller_did_document: controller_document,
        proof,
    }
}

fn credential_issue_request(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
    operation: CredentialIssueOperation,
    current_credential_id: Option<String>,
    idempotency_key: &str,
    nonce: &str,
) -> RegistrationCredentialIssueRequest {
    let controller_did = submission.resource_did.clone();
    let verification_method = format!("{controller_did}#key-1");
    let challenge = RegistrationCredentialIssueChallenge {
        resource_did: submission.resource_did.clone(),
        controller_did: controller_did.clone(),
        verification_method: verification_method.clone(),
        purpose: PURPOSE_REGISTRATION_CREDENTIAL_ISSUE.to_owned(),
        audience: state.did.clone(),
        control: CredentialIssueControl {
            operation,
            current_credential_id,
            idempotency_key: idempotency_key.to_owned(),
        },
        nonce: nonce.to_owned(),
        created: Utc::now(),
    };
    let signing_key = SigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: test_ed25519_key(&controller_did),
    };
    let mut proof = build_data_integrity_proof(
        &challenge,
        verification_method.clone(),
        verification_method,
        &signing_key,
    )
    .unwrap();
    proof.proof_purpose = "capabilityInvocation".to_owned();
    RegistrationCredentialIssueRequest {
        challenge,
        controller_did_document: submission.did_document.clone(),
        proof,
    }
}

fn credential_revoke_request(
    state: &AppState,
    submission: &ResourceRegistrationSubmission,
    credential_id: &str,
    reason_code: &str,
    idempotency_key: &str,
    nonce: &str,
) -> CredentialRevokeRequest {
    let controller_did = submission.resource_did.clone();
    let verification_method = format!("{controller_did}#key-1");
    let challenge = CredentialRevokeChallenge {
        credential_id: credential_id.to_owned(),
        controller_did: controller_did.clone(),
        verification_method: verification_method.clone(),
        purpose: "credential-revocation".to_owned(),
        audience: state.did.clone(),
        reason_code: reason_code.to_owned(),
        idempotency_key: idempotency_key.to_owned(),
        nonce: nonce.to_owned(),
        created: Utc::now(),
    };
    let signing_key = SigningKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: test_ed25519_key(&controller_did),
    };
    let mut proof = build_data_integrity_proof(
        &challenge,
        verification_method.clone(),
        verification_method,
        &signing_key,
    )
    .unwrap();
    proof.proof_purpose = "capabilityInvocation".to_owned();
    CredentialRevokeRequest {
        challenge,
        controller_did_document: submission.did_document.clone(),
        proof,
    }
}

fn credential_access_marker(
    state: &AppState,
    request: &RegistrationCredentialQueryRequest,
) -> Value {
    let method = request
        .controller_did_document
        .verification_method
        .iter()
        .find(|method| method.id == request.challenge.verification_method)
        .unwrap();
    json!({
        "enabled": true,
        "controllerDid": request.challenge.controller_did,
        "verifiedVerificationMethod": request.challenge.verification_method,
        "verifiedControllerMethodHash": hash_json_with_suite(state.signing_key.crypto_suite(), method).unwrap(),
        "verifiedAt": Utc::now().to_rfc3339(),
        "policyVersion": "registration-credential-access-v1"
    })
}

fn write_registrar_document(state: &AppState, domains: Vec<String>) {
    let mut document: DidDocument = state.data.read("did-document.json").unwrap();
    document.oan_metadata.as_mut().unwrap().authorized_domains = domains;
    let SigningKey::Ed25519 { key, .. } = &state.signing_key else {
        panic!("test registrar requires Ed25519 signing key");
    };
    sign_test_did_document(&mut document, key.clone());
    state.data.write("did-document.json", &document).unwrap();
}

fn set_submission_domains(submission: &mut ResourceRegistrationSubmission, domains: Vec<String>) {
    submission
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap()
        .authorized_domains = domains;
    let key = test_ed25519_key(&submission.resource_did);
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let method_id = format!("{}#key-1", submission.resource_did);
    let method = submission
        .did_document
        .verification_method
        .first_mut()
        .unwrap();
    method.id = method_id.clone();
    method.controller = submission.resource_did.clone();
    method.public_key_multibase = Some(public_key_multibase(&verifying_key));
    method.public_key_jwk = Some(public_key_jwk(&verifying_key));
    submission.did_document.authentication = vec![method_id.clone()];
    submission.did_document.assertion_method = vec![method_id.clone()];
    submission.did_document.capability_invocation = vec![method_id.clone()];
    sign_test_did_document(&mut submission.did_document, key);
    let hash = hash_json_with_suite(CryptoSuite::Ed25519Sha256, &submission.did_document).unwrap();
    submission.did_document_hash = format!("sha256:{hash}");
    submission.subject_control_proof.challenge.did_document_hash =
        submission.did_document_hash.clone();
    sign_subject_control_proof(submission);
}























fn root_acceptance_response(request: &ResourceVerifyAndPublishRequest) -> Value {
    json!({
        "status": "resource-verified-and-queued",
        "resourceDid": request.submission.resource_did,
        "packageVersion": request.submission.package_version,
        "didDocumentHash": request.submission.did_document_hash,
        "metadataHash": request.submission.metadata_hash,
        "packageHash": request.submission.package_hash
    })
}

async fn write_resource_document_record_for_test(state: &AppState, document: &DidDocument) {
    write_resource_record(
        state,
        &json!({
            "resourceDid": document.id,
            "resourceType": "skill",
            "packageVersion": "1",
            "didDocument": document
        }),
    )
    .await
    .unwrap();
}































async fn write_revocation_recovery_record(state: &AppState, index: usize, pending: bool) {
    let resource_did = format!("did:oan:test:revocation-recovery-{index:03}");
    let mut issuance = RegistrationCredentialIssuanceState::default();
    if pending {
        let outbox = new_credential_revocation_outbox(
            state,
            &format!("urn:uuid:credential-{index:03}"),
            "controller_request",
            Utc::now(),
        )
        .unwrap();
        issuance
            .revocation_outbox
            .insert(format!("revocation-recovery-{index:03}"), outbox);
    }
    write_resource_record(
        state,
        &json!({
            "resourceDid": resource_did,
            "registrationCredentialIssuance": issuance,
        }),
    )
    .await
    .unwrap();
}











