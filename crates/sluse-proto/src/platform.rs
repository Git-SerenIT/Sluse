// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 SerenIT ApS and Prompted EV

//! The platform channel's contract, `/v1/` (D-081 point 5, D-082).
//!
//! Gate Core on the host calls the Sluse Platform's API as the signed-in
//! person, at sign-in and at each token refresh, **only when the config names
//! a platform** ([`crate::config::PlatformConfig`]). Nothing calls the box,
//! and the guest calls neither route. The types are here, under Apache-2.0,
//! so the box and the platform compile against one definition: the protocol
//! is public, the platform is not.
//!
//! As in [`crate::wire`], **requests are strict and answers accept fields they
//! do not know**: the platform and the boxes are upgraded apart. No
//! compatibility is promised before a pilot runs.

use crate::audit::{AuditRecord, PostureSnapshot};
use crate::hash::ContentHash;
use crate::ids::BoxId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub mod route {
    pub const CHECKIN: &str = "/v1/checkin";
    pub const RECORDS: &str = "/v1/records";
}

/// `POST /v1/checkin`: what this box runs and how it is, for the fleet view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CheckinRequest {
    pub box_id: BoxId,
    /// The host's computer name.
    pub device: String,
    /// The hash of the authored config Gate Core runs: the deployment's own,
    /// or one the platform issued.
    pub config_version: ContentHash,
    /// Gate Core's version.
    pub gate_version: String,
    /// The preflight checks in force: the box's health.
    pub posture: PostureSnapshot,
}

/// The answer to a check-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum CheckinResponse {
    /// The config the box runs is this person's.
    Unchanged,
    /// This person's authored config, as text. Its bytes' SHA-256 is its
    /// version; Gate Core hashes and loads it as any other (invariant 6).
    Config { config: String },
}

/// `POST /v1/records`: Sluse log records, oldest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecordsRequest {
    pub box_id: BoxId,
    pub records: Vec<SequencedRecord>,
}

/// One record and its place in this box's spool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SequencedRecord {
    /// Counts from 1, per box, without gaps.
    pub seq: u64,
    pub record: AuditRecord,
}

/// The answer to a batch: the highest `seq` the platform has stored for this
/// box, so a resend after a failure starts after it and stores nothing twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordsResponse {
    pub stored: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answers_read_as_the_platform_writes_them() {
        let a: CheckinResponse = serde_json::from_str(r#"{"status":"unchanged"}"#).unwrap();
        assert_eq!(a, CheckinResponse::Unchanged);
        let a: CheckinResponse = serde_json::from_str(r#"{"status":"config","config":"{}","later":1}"#).unwrap();
        assert_eq!(a, CheckinResponse::Config { config: "{}".into() });
        let r: RecordsResponse = serde_json::from_str(r#"{"stored":7,"later":true}"#).unwrap();
        assert_eq!(r.stored, 7);
    }
}
