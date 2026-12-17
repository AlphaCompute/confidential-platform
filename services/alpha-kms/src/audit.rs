use crate::error::ApiError;
use serde_json::{Value, json};
use sqlx::PgExecutor;
use uuid::Uuid;

/// One `audit_log` row; the caller decides the executor, so a row lands in the same
/// transaction as the action it records.
pub(crate) struct Audit<'a> {
    pub actor_kind: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub org_id: Option<Uuid>,
    pub object: Option<String>,
    pub outcome: &'a str,
    pub details: Value,
    pub evidence_sha256: Option<Vec<u8>>,
}

impl<'a> Audit<'a> {
    #[must_use]
    pub(crate) fn new(actor_kind: &'a str, actor: &'a str, action: &'a str) -> Self {
        Self {
            actor_kind,
            actor,
            action,
            org_id: None,
            object: None,
            outcome: "ok",
            details: json!({}),
            evidence_sha256: None,
        }
    }

    pub(crate) async fn insert(self, exec: impl PgExecutor<'_>) -> sqlx::Result<()> {
        sqlx::query!(
            "insert into audit_log (actor_kind, actor, action, org_id, object, outcome, details, evidence_sha256)
             values ($1, $2, $3, $4, $5, $6, $7, $8)",
            self.actor_kind,
            self.actor,
            self.action,
            self.org_id,
            self.object,
            self.outcome,
            self.details,
            self.evidence_sha256,
        )
        .execute(exec)
        .await?;
        Ok(())
    }
}

pub(crate) fn node<'a>(action: &'a str, outcome: &'a str, details: Value) -> Audit<'a> {
    Audit {
        outcome,
        details,
        ..Audit::new("node", "node", action)
    }
}

#[must_use]
pub(crate) fn outcome_of<T>(result: &Result<T, ApiError>) -> (&'static str, Value) {
    match result {
        Ok(_) => ("ok", json!({})),
        Err(e) => (e.outcome(), e.details()),
    }
}
