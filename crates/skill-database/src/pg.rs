//! PostgreSQL executor (sqlx, rustls). Enabled with the `postgres` feature.
//!
//! Every statement is a constant string with bound parameters, except the two
//! `ALTER ROLE` statements, which interpolate a role name that has already
//! passed [`crate::valid_role_name`] and is double-quoted.

use core_guardrails::SkillError;
use sqlx::PgPool;

use crate::{DbExecutor, DbSession, valid_role_name};

/// Executor backed by a connection pool.
#[derive(Debug, Clone)]
pub struct PgExecutor {
    pool: PgPool,
}

impl PgExecutor {
    /// Wrap an existing pool. Use a dedicated least-privilege role for it.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[allow(clippy::needless_pass_by_value)] // used as `map_err(be)`
fn be(e: sqlx::Error) -> SkillError {
    SkillError::Backend(format!("postgres: {e}"))
}

type Row = (
    i32,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
);

fn to_session(r: Row) -> DbSession {
    DbSession {
        pid: r.0,
        role: r.1.unwrap_or_default(),
        client_addr: r.2,
        duration_ms: u64::try_from(r.3.unwrap_or(0)).unwrap_or(0),
        query: r.4.unwrap_or_default(),
    }
}

const SELECT_BASE: &str = "SELECT pid, usename::text, client_addr::text, \
     (EXTRACT(EPOCH FROM (now() - query_start)) * 1000)::bigint, query \
     FROM pg_stat_activity WHERE pid <> pg_backend_pid()";

impl DbExecutor for PgExecutor {
    async fn active_sessions(
        &self,
        min_duration_ms: u64,
        limit: u32,
    ) -> Result<Vec<DbSession>, SkillError> {
        let sql = format!(
            "{SELECT_BASE} AND state = 'active' \
             AND (EXTRACT(EPOCH FROM (now() - query_start)) * 1000) >= $1 \
             ORDER BY query_start ASC LIMIT $2"
        );
        let rows: Vec<Row> = sqlx::query_as(&sql)
            .bind(i64::try_from(min_duration_ms).unwrap_or(i64::MAX))
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        Ok(rows.into_iter().map(to_session).collect())
    }

    async fn session(&self, pid: i32) -> Result<Option<DbSession>, SkillError> {
        let sql = format!("{SELECT_BASE} AND pid = $1");
        let row: Option<Row> = sqlx::query_as(&sql)
            .bind(pid)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?;
        Ok(row.map(to_session))
    }

    async fn cancel(&self, pid: i32) -> Result<bool, SkillError> {
        let (ok,): (bool,) = sqlx::query_as("SELECT pg_cancel_backend($1)")
            .bind(pid)
            .fetch_one(&self.pool)
            .await
            .map_err(be)?;
        Ok(ok)
    }

    async fn terminate(&self, pid: i32) -> Result<bool, SkillError> {
        let (ok,): (bool,) = sqlx::query_as("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&self.pool)
            .await
            .map_err(be)?;
        Ok(ok)
    }

    async fn set_readonly(&self, role: &str) -> Result<(), SkillError> {
        if !valid_role_name(role) {
            return Err(SkillError::InvalidInput("bad role name".into()));
        }
        sqlx::query(&format!(
            "ALTER ROLE \"{role}\" SET default_transaction_read_only = on"
        ))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }

    async fn reset_readonly(&self, role: &str) -> Result<(), SkillError> {
        if !valid_role_name(role) {
            return Err(SkillError::InvalidInput("bad role name".into()));
        }
        sqlx::query(&format!(
            "ALTER ROLE \"{role}\" RESET default_transaction_read_only"
        ))
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(())
    }
}
