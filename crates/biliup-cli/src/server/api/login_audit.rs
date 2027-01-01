//! 登录审计与登录 IP 黑名单管理（`user.manage`，挂在访问控制层之内）。
//!
//! - `GET    /v1/login-audit`：分页查登录尝试记录（成功 / 失败 / 被黑名单拦截）
//! - `GET    /v1/login-ip-bans`：当前生效的 IP 黑名单
//! - `POST   /v1/login-ip-bans`：新增一条 IP 封禁（只能永久封禁）
//! - `DELETE /v1/login-ip-bans/{ip}`：解除封禁

use crate::server::infrastructure::users::AuthSession;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::net::IpAddr;

/// 一次最多返回多少条审计记录 / 黑名单条目。
const MAX_AUDIT_LIMIT: i64 = 500;

pub fn admin_router() -> Router<()> {
    Router::new()
        .route("/v1/login-audit", get(list_audit))
        .route("/v1/login-ip-bans", get(list_bans).post(create_ban))
        .route("/v1/login-ip-bans/{ip}", delete(delete_ban))
}

fn message(status: StatusCode, text: &str) -> Response {
    (status, Json(json!({ "message": text }))).into_response()
}

fn internal(error: impl std::fmt::Debug) -> Response {
    tracing::error!(error = ?error, "login audit request failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    outcome: Option<String>,
    ip: Option<String>,
}

async fn list_audit(auth_session: AuthSession, Query(query): Query<AuditQuery>) -> Response {
    let limit = query.limit.unwrap_or(100).clamp(1, MAX_AUDIT_LIMIT);
    let offset = query.offset.unwrap_or(0).max(0);
    let outcome = match query.outcome.as_deref() {
        None | Some("") => None,
        Some(value @ ("success" | "failure" | "blocked")) => Some(value),
        Some(_) => return message(StatusCode::BAD_REQUEST, "outcome 参数无效"),
    };
    let ip_filter = query.ip.as_deref().map(str::trim).filter(|value| !value.is_empty());
    match auth_session
        .backend
        .list_login_audit(limit, offset, outcome, ip_filter)
        .await
    {
        Ok((items, total)) => Json(json!({ "items": items, "total": total })).into_response(),
        Err(error) => internal(error),
    }
}

async fn list_bans(auth_session: AuthSession) -> Response {
    match auth_session.backend.list_login_ip_bans().await {
        Ok(bans) => Json(bans).into_response(),
        Err(error) => internal(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BanRequest {
    ip: String,
}

async fn create_ban(auth_session: AuthSession, Json(body): Json<BanRequest>) -> Response {
    let ip = match body.ip.trim().parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => return message(StatusCode::BAD_REQUEST, "IP 地址格式不正确"),
    };
    let created_by = auth_session
        .user
        .as_ref()
        .map(|user| user.username.clone())
        .unwrap_or_default();
    match auth_session
        .backend
        .ban_login_ip(ip, &created_by)
        .await
    {
        Ok(ban) => (StatusCode::CREATED, Json(ban)).into_response(),
        Err(error) => internal(error),
    }
}

async fn delete_ban(auth_session: AuthSession, Path(ip): Path<String>) -> Response {
    let Ok(ip) = ip.trim().parse::<IpAddr>() else {
        return message(StatusCode::BAD_REQUEST, "IP 地址格式不正确");
    };
    match auth_session.backend.unban_login_ip(ip).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => internal(error),
    }
}
