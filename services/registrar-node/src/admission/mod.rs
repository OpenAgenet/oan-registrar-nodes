// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::Utc;
use oan_core::CryptoSuite;
use oan_crypto::{canonical_json_value, hash_json_with_suite, sign_bytes_multibase, SigningKey};
use oan_protocol::infrastructure_admission::{
    InfrastructureAdmissionBinding, InfrastructureAdmissionGrant, InfrastructureNodeRole,
    InfrastructureOperation, INFRASTRUCTURE_ADMISSION_BINDING_PROFILE,
};
use oan_protocol::SignedRequestEnvelope;
use serde_json::json;
use std::{
    str::FromStr,
    sync::{Arc, RwLock},
};

mod worker;
pub(crate) use worker::{spawn as spawn_worker, WorkerInput};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum AdmissionMode {
    #[default]
    Disabled,
    Observe,
    Optional,
    Required,
}

impl FromStr for AdmissionMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "disabled" => Ok(Self::Disabled),
            "observe" => Ok(Self::Observe),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            _ => Err("invalid_infrastructure_admission_mode".to_owned()),
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct AdmissionState {
    session: Arc<RwLock<Option<InfrastructureAdmissionGrant>>>,
}

impl AdmissionState {
    pub fn install(&self, grant: InfrastructureAdmissionGrant) {
        *self.session.write().expect("admission state poisoned") = Some(grant);
    }

    pub fn binding(
        &self,
        mode: AdmissionMode,
        subject_did: &str,
        envelope: &SignedRequestEnvelope,
        signing_key: &SigningKey,
        optional_legacy_allowed: bool,
    ) -> Result<Option<InfrastructureAdmissionBinding>, String> {
        if mode == AdmissionMode::Disabled {
            return Ok(None);
        }
        let grant = self
            .session
            .read()
            .map_err(|_| "admission_state_unavailable".to_owned())?
            .clone();
        let Some(grant) = grant else {
            return if mode == AdmissionMode::Required
                || (mode == AdmissionMode::Optional && !optional_legacy_allowed)
            {
                Err("admission_required".to_owned())
            } else {
                Ok(None)
            };
        };
        if grant.subject_did != subject_did
            || grant.role != InfrastructureNodeRole::Registrar
            || !grant
                .allowed_operations
                .contains(&InfrastructureOperation::RootResourcesVerifyAndPublish)
            || chrono::DateTime::parse_from_rfc3339(&grant.expires_at)
                .map(|value| value.with_timezone(&Utc) <= Utc::now())
                .unwrap_or(true)
        {
            return if mode == AdmissionMode::Observe {
                Ok(None)
            } else {
                Err("admission_session_expired".to_owned())
            };
        }
        let grant_digest = format!(
            "sha256:{}",
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, &grant)
                .map_err(|error| error.to_string())?
        );
        let upstream_envelope_digest = format!(
            "sha256:{}",
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, envelope)
                .map_err(|error| error.to_string())?
        );
        let verification_method_id = grant.verification_method_id.clone();
        let mut value = json!({
            "profile": INFRASTRUCTURE_ADMISSION_BINDING_PROFILE,
            "sessionId": grant.session_id,
            "grantDigest": grant_digest,
            "upstreamEnvelopeDigest": upstream_envelope_digest,
            "method": "POST",
            "path": "/root/resources/verify-and-publish",
            "signedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "verificationMethodId": verification_method_id,
        });
        let input = canonical_json_value(&json!({
            "profile": "oan-infrastructure-admission-signature-v1",
            "document": value,
        }));
        let proof_value = sign_bytes_multibase(signing_key, input.as_bytes())
            .map_err(|error| error.to_string())?;
        value["proof"] = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": match signing_key.crypto_suite() {
                CryptoSuite::Sm2Sm3 => "oan-sm2-sm3-jcs-2026",
                _ => "oan-eddsa-jcs-2026",
            },
            "verificationMethod": verification_method_id,
            "proofPurpose": "authentication",
            "proofValue": proof_value,
        });
        let binding: InfrastructureAdmissionBinding =
            serde_json::from_value(value).map_err(|_| "admission_binding_invalid".to_owned())?;
        binding.validate_shape(subject_did)?;
        Ok(Some(binding))
    }
}

pub(crate) fn readiness(mode: AdmissionMode, state: &AdmissionState) -> bool {
    mode != AdmissionMode::Required
        || state
            .session
            .read()
            .map(|value| {
                value.as_ref().is_some_and(|grant| {
                    chrono::DateTime::parse_from_rfc3339(&grant.expires_at)
                        .map(|expires| expires.with_timezone(&Utc) > Utc::now())
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false)
}

