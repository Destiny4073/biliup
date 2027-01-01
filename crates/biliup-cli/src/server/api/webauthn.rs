//! 通行密钥（WebAuthn）：登录页的免密登录，以及登录后管理自己的通行密钥、删除密码。
//!
//! 协议校验在 [`crate::server::infrastructure::webauthn`]，这里只负责发挑战、落库、会话与状态码。
//! 登录相关的两条路由对未登录开放（与密码登录接口同级，挂在访问控制层之外）；
//! 其余的只要求登录，不看权限点（与 `/v1/me/password` 一样）。
//!
//! 改凭据一律要重新证明身份，光有登录态不够（会话被盗时，不能让他植入自己的通行密钥、
//! 或者给没有密码的账号设一个密码再把原主的通行密钥删掉）：
//! - 添加 / 删除通行密钥、删除密码：输入当前密码；
//! - 没有密码的账号设置密码：先刷一次自己的通行密钥（`/v1/me/reauth`），当前会话随后几分钟内有效。

use crate::server::infrastructure::users::{
    AuthSession, Backend, ChallengePurpose, CredentialCheck, PasskeyChallenge, PasskeyLoginBlocked,
    PasskeySummary, UpdateUserError, validate_passkey_name,
};
use crate::server::infrastructure::webauthn::{self, RelyingParty};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use axum::{Extension, Json, Router};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use tracing::log::info;

/// 给浏览器的超时提示；服务端的挑战有效期更长（`PASSKEY_CHALLENGE_TTL`），两者不必一致。
const BROWSER_TIMEOUT_MILLIS: u64 = 120_000;
/// 客户端没给名字时用这个。
const DEFAULT_PASSKEY_NAME: &str = "通行密钥";

/// 登录页用：对未登录开放。
pub fn login_router() -> Router<()> {
    Router::new()
        .route("/v1/webauthn/login/options", post(login_options))
        .route("/v1/webauthn/login", post(login_with_passkey))
}

/// 登录后管理自己的通行密钥与密码：只要求登录。
pub fn me_router() -> Router<()> {
    Router::new()
        .route("/v1/me/passkey/options", post(register_options))
        .route(
            "/v1/me/passkey",
            post(register_passkey).delete(delete_own_passkey),
        )
        .route("/v1/me/reauth/options", post(reauth_options))
        .route("/v1/me/reauth", post(reauthenticate))
        .route("/v1/me/password", delete(delete_own_password))
}

fn message(status: StatusCode, text: impl Into<String>) -> Response {
    (status, Json(json!({ "message": text.into() }))).into_response()
}

fn internal(error: impl std::fmt::Debug) -> Response {
    tracing::error!(error = ?error, "Passkey operation failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

fn busy() -> Response {
    super::auth::login_rate_limited_response()
}

fn bad_request(text: &str) -> Response {
    message(StatusCode::BAD_REQUEST, text)
}

/// 发挑战：把调用方已按请求头确定好的信赖方与用途记进挑战，返回 (挑战 ID, 挑战原文) 的 base64url。
/// 挑战绑定当前会话 ID；未登录且还没有会话 Cookie 时先写入标记并落盘建立会话，
/// 确保会话 ID 一定存在（`tower-sessions` 对空会话是延迟分配 ID 的）。
async fn issue_challenge(
    auth_session: &AuthSession,
    rp: RelyingParty,
    purpose: ChallengePurpose,
) -> Result<(String, String), Response> {
    if auth_session.session.id().is_none() {
        if auth_session
            .session
            .insert("passkey_challenge_session", true)
            .await
            .is_err()
            || auth_session.session.save().await.is_err()
        {
            return Err(internal("failed to persist session for passkey challenge"));
        }
    }
    let session_id = auth_session.session.id().map(|id| id.to_string());
    let (id, challenge) = auth_session
        .backend
        .issue_passkey_challenge(rp, purpose, session_id);
    Ok((B64.encode(id), B64.encode(&challenge)))
}

/// 取回并作废挑战：客户端原样带回的 ID 不对、已用过、已过期或不属于当前会话。
/// 用途由调用方自己核对。
fn take_challenge(auth_session: &AuthSession, id: &str) -> Result<PasskeyChallenge, Response> {
    let id = B64
        .decode(id)
        .map_err(|_| bad_request("请求无效，请重试"))?;
    let session_id = auth_session.session.id().map(|id| id.to_string());
    auth_session
        .backend
        .take_passkey_challenge(&id, session_id.as_deref())
        .ok_or_else(|| bad_request("请求已过期，请重试"))
}

fn passkey_error(error: UpdateUserError) -> Response {
    match error {
        UpdateUserError::Invalid(reason) => bad_request(reason),
        UpdateUserError::NotFound => message(StatusCode::NOT_FOUND, "用户不存在"),
        UpdateUserError::NoPasskey => message(StatusCode::NOT_FOUND, "该账号没有通行密钥"),
        UpdateUserError::PasskeyExists => {
            message(StatusCode::CONFLICT, "该账号已有通行密钥，请先删除再添加")
        }
        UpdateUserError::LastLoginMethod => message(
            StatusCode::CONFLICT,
            "没有密码的账号不能删除通行密钥，请先设置密码",
        ),
        UpdateUserError::ReauthenticationRequired => {
            message(StatusCode::FORBIDDEN, "请先用通行密钥验证身份")
        }
        UpdateUserError::IpBanned => super::auth::login_rate_limited_response(),
        error => internal(error),
    }
}

fn client_ip(
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: &HeaderMap,
) -> Option<IpAddr> {
    super::auth::real_client_ip(peer, headers)
}

/// 改凭据前核对当前密码。通过返回 `None`；不对或锁定中返回对应的响应。
async fn confirm_password(
    auth_session: &AuthSession,
    user: &crate::server::infrastructure::users::User,
    password: String,
    client_ip: Option<IpAddr>,
) -> Option<Response> {
    match auth_session
        .backend
        .check_password_from_ip(user, password, client_ip)
        .await
    {
        Ok(CredentialCheck::Ok) => None,
        Ok(CredentialCheck::Wrong) => Some(bad_request("密码不正确")),
        Ok(CredentialCheck::RateLimited { .. }) | Ok(CredentialCheck::IpBanned) => {
            Some(super::auth::login_rate_limited_response())
        }
        Err(error) => Some(internal(error)),
    }
}

fn current_session_id(auth_session: &AuthSession) -> String {
    auth_session
        .session
        .id()
        .map(|id| id.to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// 登录
// ---------------------------------------------------------------------------------------------

async fn login_options(
    auth_session: AuthSession,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    let client_ip = client_ip(peer, &headers);
    if let Some(response) = super::auth::reject_banned_ip(
        &auth_session.backend,
        client_ip,
        "",
        super::auth::LOGIN_METHOD_PASSKEY,
    )
    .await
    {
        return response;
    }
    // 先校验来源/信赖方：格式不对的请求不消耗失败次数（与密码登录参数非法不记账一致）
    let rp = match RelyingParty::from_headers(&headers) {
        Ok(rp) => rp,
        Err(text) => return bad_request(text),
    };
    let Some(_permit) = auth_session.backend.try_acquire_login_slot() else {
        auth_session
            .backend
            .audit_login(
                client_ip,
                "",
                super::auth::LOGIN_METHOD_PASSKEY,
                super::auth::LOGIN_OUTCOME_FAILURE,
                "busy",
            )
            .await;
        return busy();
    };
    // 与密码登录同一套 IP 限流：一次尝试从签发挑战就开始，先按失败记账、登录成功再回清
    // （见 `login_with_passkey`）。记在这里而不是 `/login`：这是公开且会写会话的入口，
    // 不记的话只刷 options、从不提交 `/login` 就永远不计入失败次数，可以把会话表与挑战池刷爆。
    match auth_session.backend.begin_passkey_login_attempt(client_ip).await {
        Ok(()) => {}
        Err(PasskeyLoginBlocked::RateLimited { .. }) => {
            return super::auth::login_rate_limited_response();
        }
        Err(PasskeyLoginBlocked::IpBanned) => {
            auth_session
                .backend
                .audit_login(
                    client_ip,
                    "",
                    super::auth::LOGIN_METHOD_PASSKEY,
                    super::auth::LOGIN_OUTCOME_BLOCKED,
                    "ip_banned",
                )
                .await;
            return super::auth::login_rate_limited_response();
        }
    }
    let (id, challenge) = match issue_challenge(
        &auth_session,
        rp.clone(),
        ChallengePurpose::Login,
    )
    .await
    {
        Ok(issued) => issued,
        Err(response) => return response,
    };
    Json(json!({
        "id": id,
        "publicKey": {
            "challenge": challenge,
            "rpId": rp.rp_id,
            // 不限定凭据：让浏览器列出本站所有可发现凭据，由凭据本身确定是谁
            "userVerification": "required",
            "timeout": BROWSER_TIMEOUT_MILLIS,
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyLogin {
    id: String,
    credential: Value,
}

async fn login_with_passkey(
    mut auth_session: AuthSession,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<PasskeyLogin>,
) -> Response {
    let client_ip = client_ip(peer, &headers);
    if let Some(response) = super::auth::reject_banned_ip(
        &auth_session.backend,
        client_ip,
        "",
        super::auth::LOGIN_METHOD_PASSKEY,
    )
    .await
    {
        return response;
    }
    let Some(_permit) = auth_session.backend.try_acquire_login_slot() else {
        auth_session
            .backend
            .audit_login(
                client_ip,
                "",
                super::auth::LOGIN_METHOD_PASSKEY,
                super::auth::LOGIN_OUTCOME_FAILURE,
                "busy",
            )
            .await;
        return busy();
    };
    // 本次尝试在 `login/options` 签发挑战时已经先记过一笔失败（与密码登录「先记账、成功回清」
    // 一致），这里不再重复记账；也不在这里重查锁定：把计数顶到上限的那次尝试仍应能完成校验，
    // 只有下一次尝试的 options 会拿到 429。失败的尝试已经留在账上，成功由下面回清。
    match attempt_passkey_login(&mut auth_session, client_ip, &body).await {
        Ok(()) => {
            auth_session.backend.record_passkey_login_success(client_ip);
            StatusCode::OK.into_response()
        }
        Err(response) => response,
    }
}

async fn attempt_passkey_login(
    auth_session: &mut AuthSession,
    client_ip: Option<IpAddr>,
    body: &PasskeyLogin,
) -> Result<(), Response> {
    let state = match take_challenge(auth_session, &body.id) {
        Ok(state) => state,
        Err(response) => {
            auth_session
                .backend
                .audit_login(
                    client_ip,
                    "",
                    super::auth::LOGIN_METHOD_PASSKEY,
                    super::auth::LOGIN_OUTCOME_FAILURE,
                    "invalid_challenge",
                )
                .await;
            return Err(response);
        }
    };
    if state.purpose != ChallengePurpose::Login {
        auth_session
            .backend
            .audit_login(
                client_ip,
                "",
                super::auth::LOGIN_METHOD_PASSKEY,
                super::auth::LOGIN_OUTCOME_FAILURE,
                "invalid_challenge",
            )
            .await;
        return Err(bad_request("请求无效，请重试"));
    }
    info!("Web passkey login attempt");
    finish_login(auth_session, client_ip, &state, &body.credential).await
}

async fn record_passkey_failure(
    backend: &Backend,
    client_ip: Option<IpAddr>,
    username: &str,
    reason: &str,
) {
    backend
        .audit_login(
            client_ip,
            username,
            super::auth::LOGIN_METHOD_PASSKEY,
            super::auth::LOGIN_OUTCOME_FAILURE,
            reason,
        )
        .await;
}

async fn finish_login(
    auth_session: &mut AuthSession,
    client_ip: Option<IpAddr>,
    state: &PasskeyChallenge,
    credential: &Value,
) -> Result<(), Response> {
    let backend = auth_session.backend.clone();
    let raw_id = match webauthn::credential_id(credential) {
        Ok(raw_id) => raw_id,
        Err(_) => {
            record_passkey_failure(&backend, client_ip, "", "invalid_credential").await;
            return Err(bad_request("浏览器返回的通行密钥数据无效"));
        }
    };
    let Some(passkey) = backend
        .passkey_by_credential_id(&raw_id)
        .await
        .map_err(internal)?
    else {
        record_passkey_failure(&backend, client_ip, "", "unknown_credential").await;
        info!("Passkey login with an unknown credential");
        return Err(message(StatusCode::UNAUTHORIZED, "通行密钥无效或已被移除"));
    };
    // 失败审计里带上这条凭据所属的账号（查不到就空着，不影响登录流程）
    let passkey_owner = backend
        .find_by_id(passkey.user_id)
        .await
        .ok()
        .flatten()
        .map(|user| user.username)
        .unwrap_or_default();
    let assertion = match webauthn::verify_assertion(
        &state.rp,
        &state.challenge,
        &passkey.credential_id,
        &passkey.public_key,
        credential,
    ) {
        Ok(assertion) => assertion,
        Err(error) => {
            record_passkey_failure(&backend, client_ip, &passkey_owner, "assertion_rejected").await;
            info!("Passkey assertion rejected: {error}");
            return Err(message(
                StatusCode::UNAUTHORIZED,
                "通行密钥校验失败，请重试",
            ));
        }
    };
    // 凭据里带着用户 ID 时必须就是登记时的那个用户（有的认证器不带）
    let user_id = passkey.user_id.to_be_bytes();
    if let Some(handle) = &assertion.user_handle
        && handle.as_slice() != user_id.as_slice()
    {
        record_passkey_failure(&backend, client_ip, &passkey_owner, "user_mismatch").await;
        info!("Passkey user handle does not match its owner");
        return Err(message(
            StatusCode::UNAUTHORIZED,
            "通行密钥校验失败，请重试",
        ));
    }
    let user = match backend.find_by_id(passkey.user_id).await {
        Ok(Some(user)) if !user.disabled => user,
        Ok(Some(user)) => {
            record_passkey_failure(&backend, client_ip, &user.username, "account_disabled").await;
            return Err(message(StatusCode::UNAUTHORIZED, "通行密钥无效或已被移除"));
        }
        Ok(None) => {
            record_passkey_failure(&backend, client_ip, "", "unknown_credential").await;
            return Err(message(StatusCode::UNAUTHORIZED, "通行密钥无效或已被移除"));
        }
        Err(error) => {
            record_passkey_failure(&backend, client_ip, &passkey_owner, "error").await;
            return Err(internal(error));
        }
    };
    // 计数器只增不减（同步型通行密钥在多台设备间可能回退）；没往前走时记一笔，但照样放行
    if i64::from(assertion.sign_count) <= passkey.sign_count && passkey.sign_count > 0 {
        tracing::warn!(
            user = %user.username,
            ip = ?client_ip,
            "passkey sign counter did not advance; the authenticator may be cloned"
        );
    }
    if let Err(error) = backend
        .record_passkey_use(user.id, assertion.sign_count)
        .await
    {
        tracing::warn!(error = ?error, "failed to record passkey use");
    }
    if let Err(error) = backend.record_login(user.id).await {
        record_passkey_failure(&backend, client_ip, &user.username, "error").await;
        return Err(internal(error));
    }
    if auth_session.login(&user).await.is_err() {
        record_passkey_failure(&backend, client_ip, &user.username, "session_error").await;
        return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    backend
        .audit_login(
            client_ip,
            &user.username,
            super::auth::LOGIN_METHOD_PASSKEY,
            super::auth::LOGIN_OUTCOME_SUCCESS,
            "",
        )
        .await;
    info!("Successfully logged in as {} with a passkey", user.username);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// 登记与管理（登录后，只管自己的）
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RegisterOptions {
    name: Option<String>,
    /// 当前密码：添加通行密钥要先证明身份，光有登录态不够
    password: String,
}

async fn register_options(
    auth_session: AuthSession,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<RegisterOptions>,
) -> Response {
    let Some(user) = auth_session.user.clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match auth_session.backend.passkey(user.id).await {
        Ok(Some(_)) => {
            return message(StatusCode::CONFLICT, "该账号已有通行密钥，请先删除再添加");
        }
        Err(error) => return internal(error),
        Ok(None) => {}
    }
    if let Some(response) = confirm_password(
        &auth_session,
        &user,
        body.password,
        client_ip(peer, &headers),
    )
    .await
    {
        return response;
    }
    let name = match body.name.as_deref() {
        None => DEFAULT_PASSKEY_NAME.to_owned(),
        Some(name) => match validate_passkey_name(name) {
            Ok(()) => name.to_owned(),
            Err(reason) => return bad_request(reason),
        },
    };
    // 名字记在挑战里：校验那一步只需要带回凭据，不必（也不能）再改名
    let rp = match RelyingParty::from_headers(&headers) {
        Ok(rp) => rp,
        Err(text) => return bad_request(text),
    };
    let (id, challenge) = match issue_challenge(
        &auth_session,
        rp.clone(),
        ChallengePurpose::Register {
            user_id: user.id,
            name: name.clone(),
        },
    )
    .await
    {
        Ok(issued) => issued,
        Err(response) => return response,
    };
    Json(json!({
        "id": id,
        "publicKey": {
            "challenge": challenge,
            "rp": { "id": rp.rp_id, "name": "biliup" },
            // 用户 ID 用数据库主键：登录时浏览器把它带回来，据此核对是谁
            "user": {
                "id": B64.encode(user.id.to_be_bytes()),
                "name": user.username,
                "displayName": user.username,
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -257 },
                { "type": "public-key", "alg": -8 }
            ],
            "timeout": BROWSER_TIMEOUT_MILLIS,
            // 不关心认证器型号，不要它为此生成（可能带隐私信息的）证明
            "attestation": "none",
            // 必须是可发现凭据：登录页不输用户名，靠凭据里记着的用户 ID 认人
            "residentKey": "required",
            "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
        },
        "name": name,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyRegistration {
    id: String,
    credential: Value,
}

async fn register_passkey(
    auth_session: AuthSession,
    Json(body): Json<PasskeyRegistration>,
) -> Response {
    let Some(user) = auth_session.user.clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let state = match take_challenge(&auth_session, &body.id) {
        Ok(state) => state,
        Err(response) => return response,
    };
    // 挑战必须是这个用户刚才为自己的账号要的；名字在发挑战时就定了
    let name = match state.purpose {
        ChallengePurpose::Register { user_id, ref name } if user_id == user.id => name.clone(),
        _ => return bad_request("请求无效，请重试"),
    };
    let credential =
        match webauthn::verify_registration(&state.rp, &state.challenge, &body.credential) {
            Ok(credential) => credential,
            Err(webauthn::WebauthnError::Unsupported) => {
                return bad_request("浏览器返回的通行密钥类型不受支持");
            }
            Err(error) => {
                info!("Passkey registration rejected: {error}");
                return bad_request("通行密钥校验失败，请重新添加");
            }
        };
    if let Err(error) = auth_session
        .backend
        .add_passkey(
            user.id,
            credential.credential_id,
            credential.public_key,
            name,
        )
        .await
    {
        return passkey_error(error);
    }
    let summary = auth_session
        .backend
        .passkey(user.id)
        .await
        .map(|passkey| passkey.as_ref().map(PasskeySummary::from));
    match summary {
        Ok(summary) => (StatusCode::CREATED, Json(summary)).into_response(),
        Err(error) => internal(error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordOnly {
    password: String,
}

async fn delete_own_passkey(
    auth_session: AuthSession,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<PasswordOnly>,
) -> Response {
    let Some(user) = auth_session.user.clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // 没有密码的账号本来就不能删（删了就没有登录方式了）；先说清楚，别让人白输一遍密码
    if !user.has_password() {
        return message(
            StatusCode::CONFLICT,
            "没有密码的账号不能删除通行密钥，请先设置密码",
        );
    }
    if let Some(response) = confirm_password(
        &auth_session,
        &user,
        body.password,
        client_ip(peer, &headers),
    )
    .await
    {
        return response;
    }
    match auth_session.backend.delete_passkey(user.id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => passkey_error(error),
    }
}

/// 已登录状态下再刷一次自己的通行密钥，给「没有密码的账号设置密码」证明本人。
async fn reauth_options(auth_session: AuthSession, headers: HeaderMap) -> Response {
    let Some(user) = auth_session.user.clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let passkey = match auth_session.backend.passkey(user.id).await {
        Ok(Some(passkey)) => passkey,
        Ok(None) => {
            return message(
                StatusCode::CONFLICT,
                "该账号没有通行密钥，直接输入当前密码即可",
            );
        }
        Err(error) => return internal(error),
    };
    let rp = match RelyingParty::from_headers(&headers) {
        Ok(rp) => rp,
        Err(text) => return bad_request(text),
    };
    let (id, challenge) = match issue_challenge(
        &auth_session,
        rp.clone(),
        ChallengePurpose::Reauthenticate { user_id: user.id },
    )
    .await
    {
        Ok(issued) => issued,
        Err(response) => return response,
    };
    Json(json!({
        "id": id,
        "publicKey": {
            "challenge": challenge,
            "rpId": rp.rp_id,
            // 只认他自己的那一把
            "allowCredentials": [{ "type": "public-key", "id": B64.encode(passkey.credential_id) }],
            "userVerification": "required",
            "timeout": BROWSER_TIMEOUT_MILLIS,
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyAssertion {
    id: String,
    credential: Value,
}

async fn reauthenticate(auth_session: AuthSession, Json(body): Json<PasskeyAssertion>) -> Response {
    let Some(user) = auth_session.user.clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let state = match take_challenge(&auth_session, &body.id) {
        Ok(state) => state,
        Err(response) => return response,
    };
    if state.purpose != (ChallengePurpose::Reauthenticate { user_id: user.id }) {
        return bad_request("请求无效，请重试");
    }
    let passkey = match auth_session.backend.passkey(user.id).await {
        Ok(Some(passkey)) => passkey,
        Ok(None) => return message(StatusCode::NOT_FOUND, "该账号没有通行密钥"),
        Err(error) => return internal(error),
    };
    let assertion = match webauthn::verify_assertion(
        &state.rp,
        &state.challenge,
        &passkey.credential_id,
        &passkey.public_key,
        &body.credential,
    ) {
        Ok(assertion) => assertion,
        Err(error) => {
            info!("Passkey re-authentication rejected: {error}");
            return message(StatusCode::UNAUTHORIZED, "通行密钥校验失败，请重试");
        }
    };
    if let Err(error) = auth_session
        .backend
        .record_passkey_use(user.id, assertion.sign_count)
        .await
    {
        tracing::warn!(error = ?error, "failed to record passkey use");
    }
    // 标记记在这个会话上：别处拿着同一个账号的会话，不算验证过
    auth_session
        .backend
        .mark_reauthenticated(&current_session_id(&auth_session));
    StatusCode::NO_CONTENT.into_response()
}

/// 删除自己的密码（须已有通行密钥，并输入当前密码确认）。成功后其它会话全部失效，
/// 当前这个浏览器用新的校验值重新登录。
async fn delete_own_password(
    mut auth_session: AuthSession,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<PasswordOnly>,
) -> Response {
    let Some(user) = auth_session.user.clone() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !user.has_password() {
        return bad_request("该账号没有设置密码");
    }
    if let Some(response) = confirm_password(
        &auth_session,
        &user,
        body.password,
        client_ip(peer, &headers),
    )
    .await
    {
        return response;
    }
    let updated = match auth_session.backend.remove_own_password(&user).await {
        Ok(Some(updated)) => updated,
        // 期间被改密、强制下线或禁用了
        Ok(None) => return bad_request("账号状态已变化，请刷新后重试"),
        Err(UpdateUserError::NoPasskey) => {
            return message(StatusCode::CONFLICT, "没有通行密钥的账号不能删除密码");
        }
        Err(UpdateUserError::Invalid(reason)) => return bad_request(reason),
        Err(error) => return internal(error),
    };
    if auth_session.login(&updated).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::infrastructure::connection_pool::ConnectionManager;
    use crate::server::infrastructure::users::Backend;
    use crate::server::infrastructure::webauthn::test_support::FakeAuthenticator;
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use axum::middleware::from_fn;
    use axum_login::AuthManagerLayerBuilder;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tower_sessions::SessionManagerLayer;
    use tower_sessions_sqlx_store::SqliteStore;

    const ORIGIN: &str = "http://localhost:19159";

    fn relying_party() -> RelyingParty {
        RelyingParty {
            rp_id: "localhost".into(),
            origin: ORIGIN.into(),
        }
    }

    async fn app() -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        let session_store = SqliteStore::new(pool.clone());
        session_store.migrate().await.unwrap();
        let backend = Backend::new(pool);
        let auth_layer = AuthManagerLayerBuilder::new(
            backend,
            SessionManagerLayer::new(session_store).with_secure(false),
        )
        .build();
        let app = super::login_router()
            .merge(super::me_router())
            .merge(crate::server::api::web_users::me_router())
            .merge(crate::server::api::auth::router())
            .merge(
                crate::server::api::web_users::admin_router()
                    .route_layer(from_fn(crate::server::api::access::require_permission)),
            )
            .layer(auth_layer);
        (dir, app)
    }

    /// 所有请求都带 `Origin`：通行密钥的信赖方就是从它来的。
    async fn call(
        app: &Router,
        cookie: Option<&str>,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Option<String>, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ORIGIN, ORIGIN);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response.headers().get(header::SET_COOKIE).map(|value| {
            value
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        });
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, cookie, json)
    }

    async fn register_admin(app: &Router) -> String {
        let (status, cookie, _) = call(
            app,
            None,
            "POST",
            "/v1/users/register",
            Some(json!({ "username": "boss", "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        cookie.unwrap()
    }

    /// 走一遍登记：输入当前密码发挑战、用「认证器」签出凭据、交给服务端。
    async fn enroll_passkey(
        app: &Router,
        cookie: &str,
        authenticator: &FakeAuthenticator,
        password: &str,
    ) -> Value {
        let (status, _, options) = call(
            app,
            Some(cookie),
            "POST",
            "/v1/me/passkey/options",
            Some(json!({ "name": "Chrome · Windows", "password": password })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{options}");
        let challenge = B64
            .decode(options["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let credential = authenticator.registration(&relying_party(), &challenge);
        let (status, _, created) = call(
            app,
            Some(cookie),
            "POST",
            "/v1/me/passkey",
            Some(json!({ "id": options["id"], "credential": credential })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        options
    }

    /// 走一遍通行密钥登录：发挑战、用「认证器」签出断言、交给服务端。
    async fn passkey_login(
        app: &Router,
        authenticator: &FakeAuthenticator,
    ) -> (StatusCode, Option<String>) {
        let (status, session_cookie, options) =
            call(app, None, "POST", "/v1/webauthn/login/options", None).await;
        assert_eq!(status, StatusCode::OK, "{options}");
        let session_cookie = session_cookie.expect("登录发挑战必须建立并下发会话 Cookie");
        let challenge = B64
            .decode(options["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let (status, cookie, _) = call(
            app,
            Some(&session_cookie),
            "POST",
            "/v1/webauthn/login",
            Some(json!({
                "id": options["id"],
                "credential": authenticator.assertion(&relying_party(), &challenge, 1),
            })),
        )
        .await;
        (status, cookie)
    }

    /// 已登录状态下刷一次通行密钥（`/v1/me/reauth`）。返回校验那一步的状态码。
    async fn reauthenticate(
        app: &Router,
        cookie: &str,
        authenticator: &FakeAuthenticator,
    ) -> StatusCode {
        let (status, _, options) =
            call(app, Some(cookie), "POST", "/v1/me/reauth/options", None).await;
        assert_eq!(status, StatusCode::OK, "{options}");
        assert_eq!(
            options["publicKey"]["allowCredentials"]
                .as_array()
                .map(Vec::len),
            Some(1),
            "只认自己的那一把"
        );
        let challenge = B64
            .decode(options["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let (status, _, _) = call(
            app,
            Some(cookie),
            "POST",
            "/v1/me/reauth",
            Some(json!({
                "id": options["id"],
                "credential": authenticator.assertion(&relying_party(), &challenge, 1),
            })),
        )
        .await;
        status
    }

    #[tokio::test]
    async fn passkey_login_and_self_service_follow_the_rules() {
        let (_dir, app) = app().await;
        let admin = register_admin(&app).await;

        // 没登录不能管理通行密钥
        let (status, _, _) = call(
            &app,
            None,
            "POST",
            "/v1/me/passkey/options",
            Some(json!({ "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // 添加通行密钥要先证明身份：光有登录态不够，密码不对也不行
        let authenticator = FakeAuthenticator::new(&[7u8; 16]);
        let (status, _, body) = call(
            &app,
            Some(&admin),
            "POST",
            "/v1/me/passkey/options",
            Some(json!({ "name": "Chrome · Windows" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["message"], json!("密码不正确"));
        let (status, _, _) = call(
            &app,
            Some(&admin),
            "POST",
            "/v1/me/passkey/options",
            Some(json!({ "name": "Chrome · Windows", "password": "wrong" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let options = enroll_passkey(&app, &admin, &authenticator, "admin-password").await;
        let public_key = &options["publicKey"];
        assert_eq!(public_key["rp"]["id"], json!("localhost"));
        assert_eq!(public_key["user"]["name"], json!("boss"));
        assert_eq!(public_key["residentKey"], json!("required"));
        assert_eq!(public_key["attestation"], json!("none"));
        assert_eq!(options["name"], json!("Chrome · Windows"));

        // 每人只能有一把；挑战用过就作废
        let (status, _, _) = call(
            &app,
            Some(&admin),
            "POST",
            "/v1/me/passkey/options",
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _, _) = call(
            &app,
            Some(&admin),
            "POST",
            "/v1/me/passkey",
            Some(json!({ "id": options["id"], "credential": authenticator.registration(&relying_party(), b"whatever") })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (_, _, me) = call(&app, Some(&admin), "GET", "/v1/me", None).await;
        assert_eq!(me["has_password"], json!(true));
        assert_eq!(me["passkey"]["name"], json!("Chrome · Windows"));

        // 删除通行密钥也要当前密码；密码不对不会删
        let (status, _, _) = call(
            &app,
            Some(&admin),
            "DELETE",
            "/v1/me/passkey",
            Some(json!({ "password": "wrong" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, _, me) = call(&app, Some(&admin), "GET", "/v1/me", None).await;
        assert!(me["passkey"].is_object(), "密码不对不会删");

        // 删密码要输入当前密码
        let (status, _, _) = call(
            &app,
            Some(&admin),
            "DELETE",
            "/v1/me/password",
            Some(json!({ "password": "wrong" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, renewed, _) = call(
            &app,
            Some(&admin),
            "DELETE",
            "/v1/me/password",
            Some(json!({ "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let current = renewed.unwrap_or(admin.clone());
        let (_, _, me) = call(&app, Some(&current), "GET", "/v1/me", None).await;
        assert_eq!(me["has_password"], json!(false));
        assert_eq!(
            me["passkey"]["name"],
            json!("Chrome · Windows"),
            "删密码后当前浏览器仍登录，通行密钥还在"
        );

        // 没有密码：不能删通行密钥（先说清楚，不必输密码）；密码登录关闭
        let (status, _, _) = call(
            &app,
            Some(&current),
            "DELETE",
            "/v1/me/passkey",
            Some(json!({ "password": "whatever" })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _, _) = call(
            &app,
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "boss", "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = call(
            &app,
            Some(&current),
            "DELETE",
            "/v1/me/password",
            Some(json!({ "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "已经没有密码了");

        // 没有密码的账号设置密码：只有会话不够（会话被盗就能借此接管），得先刷一次自己的通行密钥
        let (status, _, body) = call(
            &app,
            Some(&current),
            "PUT",
            "/v1/me/password",
            Some(json!({ "new_password": "admin-password-2" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["message"], json!("请先用通行密钥验证身份"));
        assert_eq!(
            reauthenticate(&app, &current, &FakeAuthenticator::new(&[7u8; 16])).await,
            StatusCode::UNAUTHORIZED,
            "同一凭据 ID、换一把钥匙刷不过"
        );
        assert_eq!(
            reauthenticate(&app, &current, &authenticator).await,
            StatusCode::NO_CONTENT
        );

        // 通行密钥登录：不认识的凭据、同一凭据 ID 换一把钥匙都不行
        let (status, cookie) = passkey_login(&app, &FakeAuthenticator::new(&[9u8; 16])).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(cookie.is_none());
        let (status, _) = passkey_login(&app, &FakeAuthenticator::new(&[7u8; 16])).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, cookie) = passkey_login(&app, &authenticator).await;
        assert_eq!(status, StatusCode::OK);
        let logged_in = cookie.unwrap();
        let (status, _, me) = call(&app, Some(&logged_in), "GET", "/v1/me", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(me["username"], json!("boss"));
        assert!(me["passkey"]["last_used_at"].is_i64());

        // 验证记在会话上：刚登录的另一个会话没刷过，仍然不行；刷过的那个能设置密码
        let (status, _, _) = call(
            &app,
            Some(&logged_in),
            "PUT",
            "/v1/me/password",
            Some(json!({ "new_password": "admin-password-2" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "验证不跟着账号走");
        let (status, renewed, _) = call(
            &app,
            Some(&current),
            "PUT",
            "/v1/me/password",
            Some(json!({ "new_password": "admin-password-2" })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let current = renewed.unwrap_or(current);

        // 有了密码：输入密码就能删通行密钥
        let (status, _, _) = call(
            &app,
            Some(&current),
            "DELETE",
            "/v1/me/passkey",
            Some(json!({ "password": "admin-password-2" })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = passkey_login(&app, &authenticator).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "删了就不能再用它登录");
        let (status, _, _) = call(
            &app,
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "boss", "password": "admin-password-2" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn admins_remove_other_users_passkeys_only_while_they_still_have_a_password() {
        let (_dir, app) = app().await;
        let admin = register_admin(&app).await;
        let (status, _, viewer) = call(
            &app,
            Some(&admin),
            "POST",
            "/v1/web-users",
            Some(json!({ "username": "viewer", "password": "viewer-password", "role": "viewer" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let viewer_id = viewer["id"].as_i64().unwrap();
        let uri = format!("/v1/web-users/{viewer_id}/passkey");

        // 没有通行密钥：404
        let (status, _, _) = call(&app, Some(&admin), "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (_, viewer_cookie, _) = call(
            &app,
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "viewer", "password": "viewer-password" })),
        )
        .await;
        let viewer_cookie = viewer_cookie.unwrap();
        // 非超管不能动别人的通行密钥，也不能在登记挑战里冒充别人
        let (status, _, _) = call(&app, Some(&viewer_cookie), "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        enroll_passkey(
            &app,
            &viewer_cookie,
            &FakeAuthenticator::new(&[3u8; 16]),
            "viewer-password",
        )
        .await;
        let (status, _, list) = call(&app, Some(&admin), "GET", "/v1/web-users", None).await;
        assert_eq!(status, StatusCode::OK);
        let row = list
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["id"] == json!(viewer_id))
            .unwrap();
        assert_eq!(row["has_password"], json!(true));
        assert_eq!(row["passkey"]["name"], json!("Chrome · Windows"));

        // 对方还有密码：可以删
        let (status, _, _) = call(&app, Some(&admin), "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _, _) = call(&app, Some(&admin), "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "已经没有了");

        // 对方删了密码：不能删他的通行密钥，直到他重新有了密码
        enroll_passkey(
            &app,
            &viewer_cookie,
            &FakeAuthenticator::new(&[4u8; 16]),
            "viewer-password",
        )
        .await;
        let (status, renewed, _) = call(
            &app,
            Some(&viewer_cookie),
            "DELETE",
            "/v1/me/password",
            Some(json!({ "password": "viewer-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let _viewer_cookie = renewed.unwrap_or(viewer_cookie);
        let (status, _, _) = call(&app, Some(&admin), "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _, _) = call(
            &app,
            Some(&admin),
            "PUT",
            &format!("/v1/web-users/{viewer_id}"),
            Some(json!({ "password": "viewer-password-2" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "超管重置密码仍可用：这是没有密码的账号找回密码的途径"
        );
        let (status, _, _) = call(&app, Some(&admin), "DELETE", &uri, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn login_options_need_a_web_origin() {
        let (_dir, app) = app().await;
        let request = Request::builder()
            .method("POST")
            .uri("/v1/webauthn/login/options")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // 只有 Host / X-Forwarded-Host 而没有 Origin 同样拒绝
        let request = Request::builder()
            .method("POST")
            .uri("/v1/webauthn/login/options")
            .header(header::HOST, "localhost:19159")
            .header("x-forwarded-host", "evil.example")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// 通行密钥登录与密码登录共用同一套 IP 限流策略：一次尝试从 `login/options` 签发挑战时
    /// 就先按失败记账（成功登录回清）。只刷 options、从不提交 `/login` 也会计入失败次数并锁定。
    #[tokio::test]
    async fn passkey_login_attempts_are_rate_limited_from_the_options_call() {
        let (_dir, app) = app().await;
        let admin = register_admin(&app).await;
        let authenticator = FakeAuthenticator::new(b"rate-limited-passkey");
        enroll_passkey(&app, &admin, &authenticator, "admin-password").await;

        // 正常登录：options 预记的一次被成功登录回清，连续登录不会把正常用户锁死
        for _ in 0..8 {
            let (status, cookie) = passkey_login(&app, &authenticator).await;
            assert_eq!(status, StatusCode::OK);
            assert!(cookie.is_some());
        }

        // 只发 options 后放弃（例如浏览器里取消）：与失败登录一样留账
        for _ in 0..4 {
            let (status, _, _) = call(&app, None, "POST", "/v1/webauthn/login/options", None).await;
            assert_eq!(status, StatusCode::OK);
        }
        // 第 5 次尝试：本次记账后桶已记满，但这一次仍能正常拿到挑战并完成
        let (status, session_cookie, options) =
            call(&app, None, "POST", "/v1/webauthn/login/options", None).await;
        assert_eq!(status, StatusCode::OK, "{options}");

        // 下一次起进入 1 小时锁定：发挑战直接 429，统一提示、不暴露剩余时长，不会再写会话、发挑战
        let request = Request::builder()
            .method("POST")
            .uri("/v1/webauthn/login/options")
            .header(header::ORIGIN, ORIGIN)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            response.headers().get(header::RETRY_AFTER).is_none(),
            "不暴露剩余锁定时长"
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["message"], json!("登录尝试过于频繁，请稍后再试"));

        // 第 5 次尝试仍能用它的挑战完成登录（记账顶到上限的那次不算被拒），成功回清并解锁
        let session_cookie = session_cookie.expect("发挑战应下发会话 Cookie");
        let challenge = B64
            .decode(options["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let (status, _, body) = call(
            &app,
            Some(&session_cookie),
            "POST",
            "/v1/webauthn/login",
            Some(json!({
                "id": options["id"],
                "credential": authenticator.assertion(&relying_party(), &challenge, 1),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // 成功后该 IP 可以继续用通行密钥登录（总桶里只剩之前放弃的 4 次，未到 10 次/天）
        let (status, cookie) = passkey_login(&app, &authenticator).await;
        assert_eq!(status, StatusCode::OK);
        assert!(cookie.is_some());
    }

    #[tokio::test]
    async fn account_challenges_cannot_be_used_from_another_session_of_the_same_user() {
        let (_dir, app) = app().await;
        let cookie_a = register_admin(&app).await;
        let (status, cookie_b, _) = call(
            &app,
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "boss", "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let cookie_b = cookie_b.unwrap();
        assert_ne!(cookie_a, cookie_b);

        let (status, _, options) = call(
            &app,
            Some(&cookie_a),
            "POST",
            "/v1/me/passkey/options",
            Some(json!({ "name": "key", "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let challenge = B64
            .decode(options["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let authenticator = FakeAuthenticator::new(b"session-bound-key");
        let credential = authenticator.registration(&relying_party(), &challenge);

        // 同一账号的会话 B 拿到会话 A 签发的挑战 ID：不能完成登记
        let (status, _, _) = call(
            &app,
            Some(&cookie_b),
            "POST",
            "/v1/me/passkey",
            Some(json!({ "id": options["id"], "credential": credential })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(backend_has_no_passkey_check(&app, &cookie_a).await);
    }

    /// 带指定 TCP 对端（`ConnectInfo`）与可选 `X-Forwarded-For` 的请求，用来模拟 Nginx 反代。
    async fn call_from(
        app: &Router,
        peer: Option<&str>,
        xff: Option<&str>,
        cookie: Option<&str>,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Option<String>, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ORIGIN, ORIGIN);
        if let Some(xff) = xff {
            builder = builder.header("x-forwarded-for", xff);
        }
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let mut request = match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        }
        .unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
        }
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response.headers().get(header::SET_COOKIE).map(|value| {
            value
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        });
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            cookie,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// 模拟浏览器走完整一遍 Passkey 登录（options 的会话 Cookie 带回给 login），可指定反代来源。
    async fn browser_passkey_login(
        app: &Router,
        peer: &str,
        xff: &str,
        authenticator: &FakeAuthenticator,
    ) -> (StatusCode, Option<String>) {
        let (status, session_cookie, options) = call_from(
            app,
            Some(peer),
            Some(xff),
            None,
            "POST",
            "/v1/webauthn/login/options",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{options}");
        let session_cookie = session_cookie.expect("发挑战应下发会话 Cookie");
        let challenge = B64
            .decode(options["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let (status, cookie, body) = call_from(
            app,
            Some(peer),
            Some(xff),
            Some(&session_cookie),
            "POST",
            "/v1/webauthn/login",
            Some(json!({
                "id": options["id"],
                "credential": authenticator.assertion(&relying_party(), &challenge, 1),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (status, cookie)
    }

    #[tokio::test]
    async fn nginx_real_ip_is_used_and_ip_spray_bans_ip_permanently() {
        let (_dir, app) = app().await;
        let admin = register_admin(&app).await;
        let authenticator = FakeAuthenticator::new(b"nginx-passkey");
        enroll_passkey(&app, &admin, &authenticator, "admin-password").await;

        let nginx_peer = Some("127.0.0.1:50000");
        let attacker_client = "198.51.100.10";
        let victim_client = "198.51.100.20";

        // 攻击者经同一台 Nginx 爆破密码：alice 错 5 次（单用户名锁），bob 错 4 次仍只是 401
        for _ in 0..5 {
            let (status, _, _) = call_from(
                &app,
                nginx_peer,
                Some(attacker_client),
                None,
                "POST",
                "/v1/users/login",
                Some(json!({ "username": "alice", "password": "wrong-pass" })),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        for _ in 0..4 {
            let (status, _, _) = call_from(
                &app,
                nginx_peer,
                Some(attacker_client),
                None,
                "POST",
                "/v1/users/login",
                Some(json!({ "username": "bob", "password": "wrong-pass" })),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }

        // 第 10 次跨用户名失败：不再锁 24 小时，直接永久拉黑该 IP；对外统一是 429 通用提示
        let (status, _, body) = call_from(
            &app,
            nginx_peer,
            Some(attacker_client),
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "bob", "password": "wrong-pass" })),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["message"], json!("登录尝试过于频繁，请稍后再试"));

        // 之后该 IP 用正确密码也被黑名单拦下（同样 429 通用提示，不暴露已被封禁）
        let (status, _, body) = call_from(
            &app,
            nginx_peer,
            Some(attacker_client),
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "boss", "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["message"], json!("登录尝试过于频繁，请稍后再试"));

        // 被拉黑的 IP 连通行密钥登录入口也被拒绝（同样 429 通用提示）
        let (status, _, body) = call_from(
            &app,
            nginx_peer,
            Some(attacker_client),
            None,
            "POST",
            "/v1/webauthn/login/options",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["message"], json!("登录尝试过于频繁，请稍后再试"));

        // 单个用户名被密码锁 5 次（未触发 IP 跨用户名 10 次上限）：该 IP 的通行密钥登录仍不受影响
        let password_locked_client = "198.51.100.30";
        for _ in 0..5 {
            let (status, _, _) = call_from(
                &app,
                nginx_peer,
                Some(password_locked_client),
                None,
                "POST",
                "/v1/users/login",
                Some(json!({ "username": "boss", "password": "wrong-pass" })),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, passkey_cookie) =
            browser_passkey_login(&app, "127.0.0.1:50000", password_locked_client, &authenticator)
                .await;
        assert_eq!(status, StatusCode::OK);
        assert!(passkey_cookie.is_some());

        // 同一台 Nginx 后面的正常用户 IP 密码登录也不受攻击者影响（不再共享 127.0.0.1 桶）
        let (status, _, _) = call_from(
            &app,
            nginx_peer,
            Some(victim_client),
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "boss", "password": "admin-password" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // 不可信直连来源伪造 XFF 想嫁祸给别人：XFF 被忽略，失败仍记在直连 IP 自己身上
        let direct_peer = Some("203.0.113.99:12345");
        for _ in 0..5 {
            let _ = call_from(
                &app,
                direct_peer,
                Some(victim_client),
                None,
                "POST",
                "/v1/users/login",
                Some(json!({ "username": "boss", "password": "wrong-pass" })),
            )
            .await;
        }
        // boss 在 203.0.113.99 上已被错 5 次：正确密码在 203.0.113.99 上锁 1 小时，
        // 而正常用户 198.51.100.20 刚才仍能登录（上面已验证）
        let (status, _, _) = call_from(
            &app,
            direct_peer,
            Some(victim_client),
            None,
            "POST",
            "/v1/users/login",
            Some(json!({ "username": "boss", "password": "admin-password" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "不可信来源的 XFF 不能用于洗白自己"
        );
    }

    #[tokio::test]
    async fn login_challenges_are_bound_to_session_and_wrong_session_cannot_burn_them() {
        let (_dir, app) = app().await;
        let admin = register_admin(&app).await;
        let authenticator = FakeAuthenticator::new(b"session-bound-login");
        enroll_passkey(&app, &admin, &authenticator, "admin-password").await;

        // 会话 A 发挑战：必须下发会话 Cookie
        let (status, cookie_a, options_a) =
            call(&app, None, "POST", "/v1/webauthn/login/options", None).await;
        assert_eq!(status, StatusCode::OK);
        let cookie_a = cookie_a.expect("未登录访客发挑战也要拿到会话 Cookie");
        let challenge_a = B64
            .decode(options_a["publicKey"]["challenge"].as_str().unwrap())
            .unwrap();
        let assertion = authenticator.assertion(&relying_party(), &challenge_a, 1);

        // 另一个会话 B 和不带 Cookie 的请求都拿不到会话 A 的挑战，且不会把它销毁
        let (_, cookie_b, _) = call(&app, None, "POST", "/v1/webauthn/login/options", None).await;
        let cookie_b = cookie_b.unwrap();
        assert_ne!(cookie_a, cookie_b);

        for wrong_cookie in [Some(cookie_b.as_str()), None] {
            let (status, _, _) = call(
                &app,
                wrong_cookie,
                "POST",
                "/v1/webauthn/login",
                Some(json!({ "id": options_a["id"], "credential": assertion.clone() })),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        // 原会话 A 仍能正常完成这次挑战，挑战没有被 B 的失败尝试烧掉
        let (status, _, _) = call(
            &app,
            Some(&cookie_a),
            "POST",
            "/v1/webauthn/login",
            Some(json!({ "id": options_a["id"], "credential": assertion })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    async fn backend_has_no_passkey_check(app: &Router, cookie: &str) -> bool {
        let (status, _, me) = call(app, Some(cookie), "GET", "/v1/me", None).await;
        assert_eq!(status, StatusCode::OK);
        me["passkey"].is_null()
    }
}
