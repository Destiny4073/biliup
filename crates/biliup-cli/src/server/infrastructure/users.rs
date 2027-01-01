use crate::server::infrastructure::connection_pool::ConnectionPool;
use crate::server::infrastructure::permissions::Role;
use crate::server::infrastructure::webauthn::RelyingParty;
use axum_login::{AuthUser, AuthnBackend, UserId};
use password_auth::{generate_hash, verify_password};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task;

pub const SETUP_TOKEN_ENV: &str = "BILIUP_SETUP_TOKEN";

const MAX_CONCURRENT_PASSWORD_TASKS: usize = 4;
pub const MAX_CONCURRENT_LOGIN_REQUESTS: usize = 16;
static PASSWORD_TASKS: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub const MIN_PASSWORD_BYTES: usize = 8;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_USERNAME_CHARS: usize = 32;
/// 通行密钥的名字只用于显示（如「Chrome · Windows」）
pub const MAX_PASSKEY_NAME_CHARS: usize = 64;

/// 一次通行密钥登记 / 登录从发出挑战到校验的有效期。
pub const PASSKEY_CHALLENGE_TTL: Duration = Duration::from_secs(300);
/// 在途挑战只在内存里；登录挑战与已登录态的登记/重认证挑战分开存放，避免公开接口挤占敏感操作。
const MAX_TRACKED_PASSKEY_CHALLENGES: usize = 1024;
const MAX_TRACKED_PASSKEY_LOGIN_CHALLENGES: usize = 2048;
/// 用通行密钥重新验证身份后，这么久之内可以设置密码；过了要再刷一次。
pub const REAUTHENTICATION_TTL: Duration = Duration::from_secs(300);
const MAX_TRACKED_REAUTHENTICATIONS: usize = 4096;

/// 同一 `(客户端 IP, 用户名)` 在 1 小时内失败 5 次锁定 1 小时。
const MAX_LOGIN_FAILURES: u32 = 5;
const USER_LOGIN_LOCK: Duration = Duration::from_secs(60 * 60);
const USER_LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(60 * 60);
/// 同一客户端 IP 跨用户名（含通行密钥登录）在 1 天内累计失败 10 次，直接把该 IP 永久加入黑名单
/// （`login_ip_bans`），防横向口令喷洒；不再做 24 小时限流。
const MAX_IP_LOGIN_FAILURES: u32 = 10;
const IP_LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
/// 自动拉黑的 IP 在审计 / 黑名单里记的添加人。
pub(crate) const AUTO_BAN_OPERATOR: &str = "系统自动";
/// 限流表只在内存里；带严格 LRU 上界，任意数量外部 IP 也不能无界增长内存。
const MAX_TRACKED_USERNAMES: usize = 4096;
const MAX_TRACKED_IPS: usize = 4096;

async fn acquire_password_task_permit() -> OwnedSemaphorePermit {
    PASSWORD_TASKS
        .get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PASSWORD_TASKS)))
        .clone()
        .acquire_owned()
        .await
        .expect("the password-task semaphore is never closed")
}

/// Argon2 很慢，放到阻塞线程池里算，并受全局 4 路信号量约束。
pub async fn hash_password(password: String) -> Result<String, task::JoinError> {
    let permit = acquire_password_task_permit().await;
    task::spawn_blocking(move || {
        let _permit = permit;
        generate_hash(password)
    })
    .await
}

async fn password_matches(password: String, hash: String) -> Result<bool, task::JoinError> {
    let permit = acquire_password_task_permit().await;
    task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(password, &hash).is_ok()
    })
    .await
}

/// 用户不存在（或没有密码）时也跑一次同等代价的校验，免得靠响应时间枚举用户名。
/// 用每个进程随机生成、没人知道的“口令”生成哈希：等时校验永远不可能被猜中，
/// 即使某个调用点漏了 `has_password` 判断，也不会退化成用固定字符串就能登录的后门密码。
fn dummy_hash() -> String {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY
        .get_or_init(|| {
            let secret: String = random_32_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            generate_hash(secret)
        })
        .clone()
}

pub fn validate_username(username: &str) -> Result<(), &'static str> {
    if username.is_empty()
        || username.trim() != username
        || username.chars().count() > MAX_USERNAME_CHARS
        || username.chars().any(char::is_control)
    {
        return Err("用户名须为 1 至 32 个字符，且首尾不能有空白");
    }
    Ok(())
}

pub fn validate_new_password(password: &str) -> Result<(), &'static str> {
    if password.len() < MIN_PASSWORD_BYTES || password.len() > MAX_PASSWORD_BYTES {
        return Err("密码须为 8 至 1024 字节");
    }
    Ok(())
}

pub fn validate_passkey_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty()
        || name.trim() != name
        || name.chars().count() > MAX_PASSKEY_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err("通行密钥名称须为 1 至 64 个字符，且首尾不能有空白");
    }
    Ok(())
}

/// 删除了密码的账号，`password_hash` 存的是这个空串：Argon2 校验它必然失败，密码登录随之关闭。
pub const NO_PASSWORD: &str = "";

#[derive(FromRow)]
struct UserRow {
    id: i64,
    username: String,
    password_hash: String,
    role: String,
    disabled: bool,
    session_version: i64,
    created_at: i64,
    last_login_at: Option<i64>,
}

const USER_COLUMNS: &str =
    "id, username, password_hash, role, disabled, session_version, created_at, last_login_at";

const PASSKEY_QUERY: &str =
    "SELECT user_id, credential_id, public_key, sign_count, name, created_at, last_used_at
     FROM web_user_passkeys";

/// Web 用户（`web_users` 表）。
#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    password_hash: String,
    pub role: Role,
    pub disabled: bool,
    session_version: i64,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
    #[serde(skip)]
    auth_hash: Vec<u8>,
}

impl TryFrom<UserRow> for User {
    type Error = sqlx::Error;

    fn try_from(row: UserRow) -> Result<Self, Self::Error> {
        let role = Role::from_str(&row.role)
            .map_err(|_| sqlx::Error::Decode(format!("unknown role {:?}", row.role).into()))?;
        let auth_hash = session_auth_hash(&row.password_hash, row.session_version);
        Ok(User {
            id: row.id,
            username: row.username,
            password_hash: row.password_hash,
            role,
            disabled: row.disabled,
            session_version: row.session_version,
            created_at: row.created_at,
            last_login_at: row.last_login_at,
            auth_hash,
        })
    }
}

/// 会话校验值：密码哈希 ‖ 会话版本。改密、重置、强制下线都会让它变化，从而让旧会话失效。
///
/// 版本为 0 时只用密码哈希 —— 与迁移 6 之前的单管理员一致，升级后已登录的浏览器不掉线。
fn session_auth_hash(password_hash: &str, session_version: i64) -> Vec<u8> {
    if session_version == 0 {
        password_hash.as_bytes().to_vec()
    } else {
        format!("{password_hash}:{session_version}").into_bytes()
    }
}

impl User {
    /// 没有密码（只用通行密钥登录）时为 false。
    pub fn has_password(&self) -> bool {
        self.password_hash != NO_PASSWORD
    }
}

/// 用户登记的通行密钥（`web_user_passkeys` 表，每人最多一把）。
#[derive(Clone, FromRow)]
pub struct Passkey {
    pub user_id: i64,
    pub credential_id: Vec<u8>,
    /// COSE_Key 的 CBOR 原文
    pub public_key: Vec<u8>,
    pub sign_count: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// 接口里返回给前端的通行密钥信息（不含凭据 ID 与公钥）。
#[derive(Debug, Clone, Serialize)]
pub struct PasskeySummary {
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl From<&Passkey> for PasskeySummary {
    fn from(passkey: &Passkey) -> Self {
        PasskeySummary {
            name: passkey.name.clone(),
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
        }
    }
}

// 手动实现 Debug，避免把密码哈希打进日志
impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl AuthUser for User {
    type Id = i64;

    fn id(&self) -> Self::Id {
        self.id
    }

    fn session_auth_hash(&self) -> &[u8] {
        &self.auth_hash
    }
}

/// 接口里返回给前端的用户信息（不含哈希）。
#[derive(Debug, Clone, Serialize)]
pub struct UserSummary {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub disabled: bool,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
    /// false：密码已删除，只能用通行密钥登录
    pub has_password: bool,
    /// 已登记的通行密钥（每人最多一把）
    pub passkey: Option<PasskeySummary>,
}

impl From<&User> for UserSummary {
    fn from(user: &User) -> Self {
        UserSummary {
            id: user.id,
            username: user.username.clone(),
            role: user.role,
            disabled: user.disabled,
            created_at: user.created_at,
            last_login_at: user.last_login_at,
            has_password: user.has_password(),
            passkey: None,
        }
    }
}

// 认证凭据结构，用于从表单中提取认证字段
#[derive(Clone, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    /// 登录后跳转的URL（可选）
    pub next: Option<String>,
}

// 手动实现Debug trait以避免意外记录密码
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("next", &self.next)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish()
    }
}

/// 首次管理员注册请求体（`POST /v1/users/register`）。
#[derive(Clone, Deserialize)]
pub struct RegisterCredentials {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub setup_token: Option<String>,
}

impl std::fmt::Debug for RegisterCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterCredentials")
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("setup_token", &"[redacted]")
            .finish()
    }
}

fn random_32_bytes() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        bytes = rand::random::<[u8; 32]>();
    }
    bytes
}

fn generate_random_setup_token() -> String {
    let bytes = random_32_bytes();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

struct ActiveSetupToken {
    /// 启动阶段用于 `tracing::warn!` 输出或测试断言；一旦首次注册完成整个结构被置为 `None`。
    token: String,
    /// 使用每实例随机密钥 + `ring::hmac::verify` 做常量时间比对，既不泄露令牌内容也不泄露长度。
    verify_key: hmac::Key,
    expected_tag: hmac::Tag,
}

impl ActiveSetupToken {
    fn new(token: String) -> Self {
        let key_bytes = random_32_bytes();
        let verify_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
        let expected_tag = hmac::sign(&verify_key, token.as_bytes());
        Self {
            token,
            verify_key,
            expected_tag,
        }
    }

    fn matches_constant_time(&self, provided: &str) -> bool {
        hmac::verify(
            &self.verify_key,
            provided.as_bytes(),
            self.expected_tag.as_ref(),
        )
        .is_ok()
    }
}

struct SetupTokenInner {
    /// 尚未被首次注册消费前保留在内存中；管理员初始化完成后立即清空。
    active: Option<ActiveSetupToken>,
    /// 是否由非空环境变量 `BILIUP_SETUP_TOKEN` 显式指定。
    explicit: bool,
}

struct SetupTokenState {
    inner: Mutex<SetupTokenInner>,
}

impl SetupTokenState {
    fn from_configured_env(configured: Option<&str>) -> Self {
        let configured = configured.map(str::trim).filter(|value| !value.is_empty());
        let (token, explicit) = match configured {
            Some(token) => (token.to_owned(), true),
            None => (generate_random_setup_token(), false),
        };
        Self {
            inner: Mutex::new(SetupTokenInner {
                active: Some(ActiveSetupToken::new(token)),
                explicit,
            }),
        }
    }

    fn is_explicit(&self) -> bool {
        self.inner.lock().unwrap().explicit
    }

    fn verify(&self, provided: Option<&str>) -> bool {
        let Some(provided) = provided.map(str::trim).filter(|value| !value.is_empty()) else {
            return false;
        };
        let guard = self.inner.lock().unwrap();
        let Some(active) = guard.active.as_ref() else {
            return false;
        };
        active.matches_constant_time(provided)
    }

    fn consume(&self) {
        self.inner.lock().unwrap().active = None;
    }
}

#[derive(Clone)]
struct Attempts {
    failures: u32,
    last_failure: Option<Instant>,
    /// 单用户名 / 通行密钥占位桶的短时锁定截止时间
    locked_until: Option<Instant>,
    /// 单 IP 跨用户名桶：累计失败达到阈值后永久标记，等待 / 已经写入黑名单
    banned: bool,
}

impl Default for Attempts {
    fn default() -> Self {
        Self {
            failures: 0,
            last_failure: None,
            locked_until: None,
            banned: false,
        }
    }
}

impl Attempts {
    fn is_expired(&self, now: Instant, window: Duration) -> bool {
        if self.banned {
            return false;
        }
        match self.locked_until {
            Some(until) => until <= now,
            None => self
                .last_failure
                .is_none_or(|last| now.saturating_duration_since(last) > window),
        }
    }
}

/// 固定容量的 LRU 表：先淘汰已过期的记录，仍满时淘汰最久未触碰的记录，保证内存严格有界。
struct BoundedLru<K, V> {
    capacity: usize,
    next_seq: u64,
    entries: HashMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
}

impl<K: Clone + Eq + std::hash::Hash, V> BoundedLru<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 0,
            entries: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn touch_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if !self.entries.contains_key(key) {
            return None;
        }
        let seq = self.touch_seq();
        let entry = self.entries.get_mut(key).expect("checked above");
        let old_seq = std::mem::replace(&mut entry.1, seq);
        self.order.remove(&old_seq);
        self.order.insert(seq, key.clone());
        Some(&mut entry.0)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let (value, seq) = self.entries.remove(key)?;
        self.order.remove(&seq);
        Some(value)
    }

    /// 新增或覆盖一条；满时先淘汰已过期的记录，仍满时淘汰最久未触碰的记录。
    fn insert(&mut self, key: K, value: V, is_expired: impl Fn(&V) -> bool) {
        if let Some(old_seq) = self.entries.get(&key).map(|(_, seq)| *seq) {
            self.order.remove(&old_seq);
        } else if self.entries.len() >= self.capacity {
            self.make_room(&is_expired);
        }
        let seq = self.touch_seq();
        self.order.insert(seq, key.clone());
        self.entries.insert(key, (value, seq));
    }

    fn get_or_insert_default(&mut self, key: K, is_expired: impl Fn(&V) -> bool) -> &mut V
    where
        V: Default,
    {
        if self.entries.contains_key(&key) {
            return self.get_mut(&key).expect("checked above");
        }
        if self.entries.len() >= self.capacity {
            self.make_room(&is_expired);
        }
        let seq = self.touch_seq();
        self.order.insert(seq, key.clone());
        &mut self
            .entries
            .entry(key)
            .or_insert_with(|| (V::default(), seq))
            .0
    }

    /// 淘汰到容量以下：先淘汰已过期的记录，仍满时淘汰最久未触碰的记录。
    fn make_room(&mut self, is_expired: &dyn Fn(&V) -> bool) {
        let expired_seqs: Vec<u64> = self
            .entries
            .iter()
            .filter_map(|(_, (v, seq))| is_expired(v).then_some(*seq))
            .collect();
        for seq in expired_seqs {
            if let Some(old_key) = self.order.remove(&seq) {
                self.entries.remove(&old_key);
            }
        }
        while self.entries.len() >= self.capacity {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
    }
}

struct LoginLimiterInner {
    by_ip_user: BoundedLru<(IpAddr, String), Attempts>,
    by_ip: BoundedLru<IpAddr, Attempts>,
}

/// 双维度限流器，密码（`Backend::limiter`）与通行密钥登录（`Backend::passkey_limiter`）
/// 各持有一份互不相通的实例：密码爆破不会连坐免密 Passkey 的计数。
/// - 同一 IP 对同一用户名 1 小时内失败 5 次锁 1 小时；
/// - 同一 IP 跨用户名 1 天内累计失败 10 次：标记该 IP 待拉黑，由调用方写入永久黑名单
///   （`login_ip_bans`），不再做 24 小时限流；
/// - 两张表均采用有界 LRU，任意海量随机 IP 或用户名也不会无界撑大内存。
struct LoginLimiter {
    inner: Mutex<LoginLimiterInner>,
}

/// 一次登录尝试在限流器里的判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptGate {
    /// 放行；本次尝试已按失败预记账，成功由 [`LoginLimiter::record_success`] 回清。
    Allowed,
    /// 同一 IP 对该用户名（或通行密钥占位桶）失败过多，短时锁定。
    Locked(Duration),
    /// 同一 IP 跨用户名累计失败达到阈值：应立即把该 IP 永久加入黑名单。
    BanIp,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self {
            inner: Mutex::new(LoginLimiterInner {
                by_ip_user: BoundedLru::new(MAX_TRACKED_USERNAMES),
                by_ip: BoundedLru::new(MAX_TRACKED_IPS),
            }),
        }
    }
}

impl LoginLimiter {
    fn canonical_ip(client_ip: Option<IpAddr>) -> IpAddr {
        client_ip
            .map(|ip| ip.to_canonical())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    fn key(client_ip: Option<IpAddr>, username: &str) -> (IpAddr, String) {
        (Self::canonical_ip(client_ip), username.to_lowercase())
    }

    #[cfg(test)]
    fn is_locked(&self, client_ip: Option<IpAddr>, username: &str, now: Instant) -> bool {
        self.retry_after(client_ip, username, now).is_some()
    }

    #[cfg(test)]
    fn record_failure(&self, client_ip: Option<IpAddr>, username: &str, now: Instant) -> bool {
        let mut guard = self.inner.lock().unwrap();
        let ip = Self::canonical_ip(client_ip);
        let key = Self::key(client_ip, username);
        Self::count(
            &mut guard.by_ip_user,
            key,
            MAX_LOGIN_FAILURES,
            USER_LOGIN_FAILURE_WINDOW,
            USER_LOGIN_LOCK,
            now,
        );
        Self::count_ip_failure(
            &mut guard.by_ip,
            ip,
            MAX_IP_LOGIN_FAILURES,
            IP_LOGIN_FAILURE_WINDOW,
            now,
        )
    }

    /// 只查单用户名短时锁定剩余时间（跨用户名失败达到上限走 [`AttemptGate::BanIp`]）。
    fn retry_after(
        &self,
        client_ip: Option<IpAddr>,
        username: &str,
        now: Instant,
    ) -> Option<Duration> {
        let mut guard = self.inner.lock().unwrap();
        let key = Self::key(client_ip, username);
        Self::locked_remaining(&mut guard.by_ip_user, &key, now, USER_LOGIN_FAILURE_WINDOW)
    }

    /// 开始一次登录尝试：单用户名锁定中返回 [`AttemptGate::Locked`]；该 IP 已触发跨用户名
    /// 失败上限则返回 [`AttemptGate::BanIp`]。否则先把这次尝试按失败记账再放行，
    /// 成功由 [`Self::record_success`] 清零。检查与记账在同一把锁里：还在校验密码的尝试也算数，
    /// 并发涌来的一批猜测里只有前 [`MAX_LOGIN_FAILURES`] 个能真正去校验，限流不会被并发绕过。
    fn begin_attempt(
        &self,
        client_ip: Option<IpAddr>,
        username: &str,
        now: Instant,
    ) -> AttemptGate {
        let mut guard = self.inner.lock().unwrap();
        let ip = Self::canonical_ip(client_ip);
        let key = Self::key(client_ip, username);
        if guard.by_ip.get_mut(&ip).is_some_and(|entry| entry.banned) {
            return AttemptGate::BanIp;
        }
        if let Some(wait) =
            Self::locked_remaining(&mut guard.by_ip_user, &key, now, USER_LOGIN_FAILURE_WINDOW)
        {
            return AttemptGate::Locked(wait);
        }
        Self::count(
            &mut guard.by_ip_user,
            key,
            MAX_LOGIN_FAILURES,
            USER_LOGIN_FAILURE_WINDOW,
            USER_LOGIN_LOCK,
            now,
        );
        if Self::count_ip_failure(
            &mut guard.by_ip,
            ip,
            MAX_IP_LOGIN_FAILURES,
            IP_LOGIN_FAILURE_WINDOW,
            now,
        ) {
            AttemptGate::BanIp
        } else {
            AttemptGate::Allowed
        }
    }

    fn locked_remaining<K: Clone + Eq + std::hash::Hash>(
        map: &mut BoundedLru<K, Attempts>,
        key: &K,
        now: Instant,
        window: Duration,
    ) -> Option<Duration> {
        let entry = map.get_mut(key)?;
        match entry.locked_until {
            Some(until) if until > now => Some(until.duration_since(now)),
            Some(_) => {
                *entry = Attempts::default();
                None
            }
            None => {
                if entry
                    .last_failure
                    .is_some_and(|last| now.saturating_duration_since(last) > window)
                {
                    *entry = Attempts::default();
                }
                None
            }
        }
    }

    fn count<K: Clone + Eq + std::hash::Hash>(
        map: &mut BoundedLru<K, Attempts>,
        key: K,
        threshold: u32,
        window: Duration,
        lock: Duration,
        now: Instant,
    ) {
        let entry = map.get_or_insert_default(key, |item| item.is_expired(now, window));
        if entry.locked_until.is_none()
            && entry
                .last_failure
                .is_some_and(|last| now.saturating_duration_since(last) > window)
        {
            *entry = Attempts::default();
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = Some(now);
        if entry.failures >= threshold {
            entry.locked_until = Some(now + lock);
        }
    }

    /// 记一次单 IP 跨用户名失败；达到阈值时把该 IP 标成 `banned` 并返回 `true`（之后一直保持，
    /// 直到管理员解封想重新计数或该条被 LRU 淘汰；持久黑名单由调用方写入数据库）。
    fn count_ip_failure(
        map: &mut BoundedLru<IpAddr, Attempts>,
        ip: IpAddr,
        threshold: u32,
        window: Duration,
        now: Instant,
    ) -> bool {
        let entry = map.get_or_insert_default(ip, |item| item.is_expired(now, window));
        if entry.banned {
            return true;
        }
        if entry
            .last_failure
            .is_some_and(|last| now.saturating_duration_since(last) > window)
        {
            *entry = Attempts::default();
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = Some(now);
        if entry.failures >= threshold {
            entry.banned = true;
        }
        entry.banned
    }

    fn record_success(&self, client_ip: Option<IpAddr>, username: &str) {
        let mut guard = self.inner.lock().unwrap();
        let ip = Self::canonical_ip(client_ip);
        let key = Self::key(client_ip, username);
        guard.by_ip_user.remove(&key);
        if let Some(ip_entry) = guard.by_ip.get_mut(&ip)
            && !ip_entry.banned
        {
            ip_entry.failures = ip_entry.failures.saturating_sub(1);
            if ip_entry.failures == 0 {
                guard.by_ip.remove(&ip);
            }
        }
    }

    /// 管理员解封某个 IP 后清掉内存里该 IP 的跨用户名失败计数、拉黑标记，以及它在各用户名桶里
    /// 的短时锁定，让它能重新尝试登录。
    fn clear_ip(&self, client_ip: IpAddr) {
        let ip = client_ip.to_canonical();
        let mut guard = self.inner.lock().unwrap();
        guard.by_ip.remove(&ip);
        let stale: Vec<(IpAddr, String)> = guard
            .by_ip_user
            .entries
            .keys()
            .filter(|(addr, _)| *addr == ip)
            .cloned()
            .collect();
        for key in stale {
            guard.by_ip_user.remove(&key);
        }
    }
}

/// 登录认证结果（供 HTTP 登录接口区分密码错误、防爆破限流与 IP 拉黑）。
#[derive(Debug)]
pub enum AuthOutcome {
    Authenticated(User),
    InvalidCredentials,
    RateLimited { retry_after: Duration },
    /// 单 IP 跨用户名失败达到上限，该 IP 已被永久拉黑
    IpBanned,
}

/// 已登录状态下核对密码的结果。同样走登录限流：会话被盗的人不能借这些接口无限次猜密码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialCheck {
    Ok,
    Wrong,
    RateLimited { retry_after: Duration },
    /// 单 IP 跨用户名失败达到上限，该 IP 已被永久拉黑
    IpBanned,
}

/// 通行密钥登录入口被拦截的原因。
#[derive(Debug)]
pub enum PasskeyLoginBlocked {
    RateLimited { retry_after: Duration },
    /// 单 IP 跨用户名失败达到上限，该 IP 已被永久拉黑
    IpBanned,
}

/// 一次在途的通行密钥登记 / 登录：挑战与信赖方只记在服务端内存里，[`PASSKEY_CHALLENGE_TTL`] 内有效、用一次即作废。
#[derive(Clone)]
pub(crate) struct PasskeyChallenge {
    pub(crate) rp: RelyingParty,
    pub(crate) challenge: Vec<u8>,
    pub(crate) purpose: ChallengePurpose,
    session_id: Option<String>,
    created_at: Instant,
}

/// Passkey 免密登录请求里没有用户名：在 Passkey 专用限流器的 `(IP, 用户名)` 表里用空字符串
/// 占位桶，其失败计入 Passkey 专用限流器的单 IP 1 天 10 次总桶，不碰密码限流器。
const PASSKEY_LIMITER_USERNAME: &str = "";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChallengePurpose {
    /// 登记到 `user_id` 名下、保存为 `name`；校验时必须还是这个用户在请求
    Register { user_id: i64, name: String },
    /// 登录
    Login,
    /// 已登录的用户再刷一次自己的通行密钥，为设置密码等敏感操作证明本人
    Reauthenticate { user_id: i64 },
}

impl PasskeyChallenge {
    fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= PASSKEY_CHALLENGE_TTL
    }
}

/// 登录审计只保留最近这么多行，写入时顺手清理更早的记录。
const LOGIN_AUDIT_MAX_ROWS: i64 = 10_000;

/// 一次登录尝试的审计记录（`login_audit` 表）。
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct LoginAuditEntry {
    pub id: i64,
    /// Unix 秒
    pub at: i64,
    pub ip: String,
    pub username: String,
    /// `password` | `passkey`
    pub method: String,
    /// `success` | `failure` | `blocked`
    pub outcome: String,
    pub reason: String,
}

/// 登录 IP 黑名单记录（`login_ip_bans` 表）。只能永久封禁，解封即删行。
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct LoginIpBan {
    pub ip: String,
    /// Unix 秒
    pub created_at: i64,
    pub created_by: String,
}

/// 认证后端
#[derive(Clone)]
pub struct Backend {
    db: ConnectionPool,
    /// 密码登录与密码确认专用限流（与 Passkey 登录互不干扰）
    limiter: Arc<LoginLimiter>,
    /// 通行密钥登录专用限流：同样是激进参数，但不被密码失败连坐
    passkey_limiter: Arc<LoginLimiter>,
    login_slots: Arc<Semaphore>,
    setup_token: Arc<SetupTokenState>,
    bootstrap_lock: Arc<AsyncMutex<()>>,
    passkey_login_challenges: Arc<Mutex<BoundedLru<[u8; 32], PasskeyChallenge>>>,
    passkey_account_challenges: Arc<Mutex<BoundedLru<[u8; 32], PasskeyChallenge>>>,
    /// 最近用通行密钥重新验证过身份的会话（会话 ID → 过期时刻）
    reauthenticated: Arc<Mutex<BoundedLru<String, Instant>>>,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend").finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CreateUserError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("setup token is required or invalid")]
    InvalidSetupToken,
    #[error("the username is already taken or the administrator has already been initialized")]
    AlreadyExists,
    #[error("database error")]
    Database(#[source] sqlx::Error),
    #[error("password hashing task failed")]
    HashingTask(#[source] task::JoinError),
}

impl From<sqlx::Error> for CreateUserError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                CreateUserError::AlreadyExists
            }
            error => CreateUserError::Database(error),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateUserError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("user not found")]
    NotFound,
    #[error("the last enabled administrator cannot be removed, disabled or demoted")]
    LastAdmin,
    #[error("the account has no passkey")]
    NoPasskey,
    #[error("the account already has a passkey")]
    PasskeyExists,
    #[error("removing this would leave the account without a way to log in")]
    LastLoginMethod,
    #[error("the session has not re-authenticated with a passkey")]
    ReauthenticationRequired,
    #[error("too many failed attempts, try again later")]
    RateLimited { retry_after: Duration },
    #[error("this IP address has been banned from logging in")]
    IpBanned,
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("password hashing task failed")]
    HashingTask(#[from] task::JoinError),
}

/// 认证相关的错误类型
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error(transparent)]
    TaskJoin(#[from] task::JoinError),
}

/// `PUT /v1/web-users/{id}` 的可选改动；缺省字段保持原值。
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserChanges {
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    pub password: Option<String>,
}

impl Backend {
    pub fn new(db: ConnectionPool) -> Self {
        let configured = std::env::var(SETUP_TOKEN_ENV).ok();
        Self::with_setup_token_env(db, configured.as_deref())
    }

    pub fn with_setup_token_env(db: ConnectionPool, configured_token: Option<&str>) -> Self {
        Self {
            db,
            limiter: Arc::new(LoginLimiter::default()),
            passkey_limiter: Arc::new(LoginLimiter::default()),
            login_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_LOGIN_REQUESTS)),
            setup_token: Arc::new(SetupTokenState::from_configured_env(configured_token)),
            bootstrap_lock: Arc::new(AsyncMutex::new(())),
            passkey_login_challenges: Arc::new(Mutex::new(BoundedLru::new(
                MAX_TRACKED_PASSKEY_LOGIN_CHALLENGES,
            ))),
            passkey_account_challenges: Arc::new(Mutex::new(BoundedLru::new(
                MAX_TRACKED_PASSKEY_CHALLENGES,
            ))),
            reauthenticated: Arc::new(Mutex::new(BoundedLru::new(MAX_TRACKED_REAUTHENTICATIONS))),
        }
    }

    /// 发一个通行密钥挑战，返回 (挑战 ID, 挑战原文)。ID 交给客户端原样带回，用它取回挑战。
    /// 登录挑战放入独立池子，不会挤掉登记或重认证的挑战；`session_id` 用来绑定签发时的会话。
    pub(crate) fn issue_passkey_challenge(
        &self,
        rp: RelyingParty,
        purpose: ChallengePurpose,
        session_id: Option<String>,
    ) -> ([u8; 32], Vec<u8>) {
        let pool = if matches!(purpose, ChallengePurpose::Login) {
            &self.passkey_login_challenges
        } else {
            &self.passkey_account_challenges
        };
        let (id, challenge) = (random_32_bytes(), random_32_bytes().to_vec());
        let entry = PasskeyChallenge {
            rp,
            challenge: challenge.clone(),
            purpose,
            session_id,
            created_at: Instant::now(),
        };
        pool.lock()
            .unwrap()
            .insert(id, entry, PasskeyChallenge::is_expired);
        (id, challenge)
    }

    /// 取回并作废一个挑战；ID 不对、已用过、已过期或会话不匹配都返回 `None`。
    /// 会话不匹配时不销毁原挑战，原会话仍可正常完成；用过或过期才真正移除。
    pub(crate) fn take_passkey_challenge(
        &self,
        id: &[u8],
        session_id: Option<&str>,
    ) -> Option<PasskeyChallenge> {
        let id: [u8; 32] = id.try_into().ok()?;
        for pool in [
            &self.passkey_login_challenges,
            &self.passkey_account_challenges,
        ] {
            let mut guard = pool.lock().unwrap();
            match guard.get_mut(&id) {
                Some(entry) if entry.is_expired() => {
                    guard.remove(&id);
                }
                Some(entry) if entry.session_id.as_deref() == session_id => {
                    return guard.remove(&id);
                }
                _ => {}
            }
        }
        None
    }

    /// 开始一次通行密钥登录尝试：走 Passkey 专用限流桶（同 IP 1 小时 5 次锁 1 小时；同 IP 1 天
    /// 累计失败 10 次则把该 IP 永久加入黑名单），与密码限流完全隔离。由签发挑战的
    /// `/v1/webauthn/login/options` 调用——一次登录尝试从发挑战开始就算数，只刷 options 不提交
    /// `/login` 也会被锁定；未锁定则先记账再放行，防并发绕过；成功由
    /// [`Self::record_passkey_login_success`] 回清本次记账。
    pub(crate) async fn begin_passkey_login_attempt(
        &self,
        client_ip: Option<IpAddr>,
    ) -> Result<(), PasskeyLoginBlocked> {
        match self.passkey_limiter.begin_attempt(
            client_ip,
            PASSKEY_LIMITER_USERNAME,
            Instant::now(),
        ) {
            AttemptGate::Allowed => Ok(()),
            AttemptGate::Locked(retry_after) => {
                Err(PasskeyLoginBlocked::RateLimited { retry_after })
            }
            AttemptGate::BanIp => {
                self.auto_ban_ip(client_ip).await;
                Err(PasskeyLoginBlocked::IpBanned)
            }
        }
    }

    /// 一次通行密钥登录成功：清掉 Passkey 占位桶失败计数（等价于密码登录成功后的单用户名重置），
    /// 并在 Passkey 单 IP 桶里减去本次预记的一次。
    pub(crate) fn record_passkey_login_success(&self, client_ip: Option<IpAddr>) {
        self.passkey_limiter
            .record_success(client_ip, PASSKEY_LIMITER_USERNAME);
    }

    /// 单 IP 跨用户名失败达到上限：把该 IP 永久写入黑名单（`login_ip_bans`）。
    /// 写库失败只打告警：内存里的拉黑标记还在，后续尝试会再次触发写库。
    async fn auto_ban_ip(&self, client_ip: Option<IpAddr>) {
        let Some(ip) = client_ip else { return };
        if let Err(error) = self.ban_login_ip(ip, AUTO_BAN_OPERATOR).await {
            tracing::warn!(error = ?error, "failed to auto-ban login IP");
        }
    }

    /// 这个会话刚用通行密钥验证过身份：[`REAUTHENTICATION_TTL`] 之内允许设置密码等敏感操作。
    pub(crate) fn mark_reauthenticated(&self, session_id: &str) {
        self.reauthenticated.lock().unwrap().insert(
            session_id.to_owned(),
            Instant::now() + REAUTHENTICATION_TTL,
            |expires_at| *expires_at <= Instant::now(),
        );
    }

    pub(crate) fn recently_reauthenticated(&self, session_id: &str) -> bool {
        let mut guard = self.reauthenticated.lock().unwrap();
        let Some(expires_at) = guard.get_mut(&session_id.to_owned()) else {
            return false;
        };
        if *expires_at > Instant::now() {
            return true;
        }
        guard.remove(&session_id.to_owned());
        false
    }

    /// 已登录状态下核对密码（改凭据前的确认）。和登录一样走限流、一样在用户没有密码时
    /// 照常跑一次同等代价的校验：会话被盗的人既不能借它无限次猜密码，也看不出账号有没有密码。
    pub(crate) async fn check_password_from_ip(
        &self,
        user: &User,
        password: String,
        client_ip: Option<IpAddr>,
    ) -> Result<CredentialCheck, UpdateUserError> {
        let client_ip = client_ip.map(|ip| ip.to_canonical());
        let now = Instant::now();
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Ok(
                match self.limiter.retry_after(client_ip, &user.username, now) {
                    Some(retry_after) => CredentialCheck::RateLimited { retry_after },
                    None => CredentialCheck::Wrong,
                },
            );
        }
        match self.limiter.begin_attempt(client_ip, &user.username, now) {
            AttemptGate::Allowed => {}
            AttemptGate::Locked(retry_after) => {
                return Ok(CredentialCheck::RateLimited { retry_after });
            }
            AttemptGate::BanIp => {
                self.auto_ban_ip(client_ip).await;
                return Ok(CredentialCheck::IpBanned);
            }
        }
        let hash = if user.has_password() {
            user.password_hash.clone()
        } else {
            dummy_hash()
        };
        let matches = password_matches(password, hash).await?;
        // 没有密码的账号永远核对不过：上面的 dummy 校验只为等时，不构成登录凭据
        if !user.has_password() || !matches {
            // 失败在 begin_attempt 里已经记过账
            return Ok(CredentialCheck::Wrong);
        }
        self.limiter.record_success(client_ip, &user.username);
        Ok(CredentialCheck::Ok)
    }

    /// 获取单次 HTTP 登录在途并发槽位；满载时立即拒绝，避免洪泛请求在 Argon2/SQLite 前堆积。
    pub fn try_acquire_login_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.login_slots.clone().try_acquire_owned().ok()
    }

    pub fn pool(&self) -> &ConnectionPool {
        &self.db
    }

    /// 是否通过非空 `BILIUP_SETUP_TOKEN` 环境变量显式强制要求首次注册安装令牌。
    pub fn setup_token_explicitly_configured(&self) -> bool {
        self.setup_token.is_explicit()
    }

    #[cfg(test)]
    pub(crate) fn current_setup_token(&self) -> Option<String> {
        self.setup_token
            .inner
            .lock()
            .unwrap()
            .active
            .as_ref()
            .map(|active| active.token.clone())
    }

    /// 启动阶段（`--auth`）若尚未创建任何管理员，则在日志中输出一次性安装令牌提示；
    /// 若管理员已存在，则立即清除内存中的初始令牌。
    pub async fn announce_setup_token_if_uninitialized(&self) -> Result<(), sqlx::Error> {
        if self.exists().await? {
            self.setup_token.consume();
            return Ok(());
        }
        let (token, explicit) = {
            let guard = self.setup_token.inner.lock().unwrap();
            (
                guard.active.as_ref().map(|active| active.token.clone()),
                guard.explicit,
            )
        };
        if let Some(token) = token {
            if explicit {
                tracing::warn!(
                    "尚未创建 Web 管理员账户；首次注册须提供环境变量 {SETUP_TOKEN_ENV} 配置的一次性安装令牌 (Setup Token)"
                );
            } else {
                tracing::warn!(
                    setup_token = %token,
                    "尚未创建 Web 管理员账户；非本机环回或反向代理访问首次注册须提供一次性安装令牌 (Setup Token): {token}"
                );
            }
        }
        Ok(())
    }

    /// 是否已有任何 Web 用户（`GET /v1/users/biliup` 据此决定登录页进不进注册模式）。
    pub async fn exists(&self) -> Result<bool, sqlx::Error> {
        let exists: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM web_users)")
            .fetch_one(&self.db)
            .await?;
        Ok(exists != 0)
    }

    /// 首次注册（进程内本地调用入口）：仅在显式配置了 `BILIUP_SETUP_TOKEN` 时要求安装令牌。
    pub async fn bootstrap_admin(&self, creds: Credentials) -> Result<User, CreateUserError> {
        self.register_admin(
            RegisterCredentials {
                username: creds.username,
                password: creds.password,
                setup_token: None,
            },
            self.setup_token_explicitly_configured(),
        )
        .await
    }

    /// 首次注册：只在没有任何 Web 用户时可用，创建的是超管。
    /// 当 `require_setup_token` 为真时，必须提供与一次性 Setup Token 常量时间匹配的值，
    /// 并在管理员成功落库后原子销毁该一次性令牌。
    pub async fn register_admin(
        &self,
        creds: RegisterCredentials,
        require_setup_token: bool,
    ) -> Result<User, CreateUserError> {
        // 公开接口：已初始化时直接拒绝，不白白消耗 Argon2 的 CPU。
        if self.exists().await? {
            self.setup_token.consume();
            return Err(CreateUserError::AlreadyExists);
        }
        if require_setup_token && !self.setup_token.verify(creds.setup_token.as_deref()) {
            return Err(CreateUserError::InvalidSetupToken);
        }

        validate_username(&creds.username).map_err(CreateUserError::Invalid)?;
        validate_new_password(&creds.password).map_err(CreateUserError::Invalid)?;

        let _bootstrap_guard = self.bootstrap_lock.lock().await;
        if self.exists().await? {
            self.setup_token.consume();
            return Err(CreateUserError::AlreadyExists);
        }
        if require_setup_token && !self.setup_token.verify(creds.setup_token.as_deref()) {
            return Err(CreateUserError::InvalidSetupToken);
        }

        let permit = acquire_password_task_permit().await;
        let password = creds.password;
        let (password_hash, _permit) =
            task::spawn_blocking(move || (generate_hash(password), permit))
                .await
                .map_err(CreateUserError::HashingTask)?;
        // 条件插入是并发首次注册的最终裁决：同一时刻只有一条能插进去。
        let row: Option<UserRow> = sqlx::query_as(&format!(
            "INSERT INTO web_users (username, password_hash, role)
             SELECT ?, ?, 'admin' WHERE NOT EXISTS (SELECT 1 FROM web_users)
             RETURNING {USER_COLUMNS}"
        ))
        .bind(&creds.username)
        .bind(&password_hash)
        .fetch_optional(&self.db)
        .await?;
        self.setup_token.consume();
        row.ok_or(CreateUserError::AlreadyExists)?
            .try_into()
            .map_err(CreateUserError::Database)
    }

    pub async fn list_users(&self) -> Result<Vec<User>, sqlx::Error> {
        let rows: Vec<UserRow> =
            sqlx::query_as(&format!("SELECT {USER_COLUMNS} FROM web_users ORDER BY id"))
                .fetch_all(&self.db)
                .await?;
        rows.into_iter().map(User::try_from).collect()
    }

    pub async fn find_by_id(&self, id: i64) -> Result<Option<User>, sqlx::Error> {
        let row: Option<UserRow> = sqlx::query_as(&format!(
            "SELECT {USER_COLUMNS} FROM web_users WHERE id = ?"
        ))
        .bind(id)
        .fetch_optional(&self.db)
        .await?;
        row.map(User::try_from).transpose()
    }

    pub async fn find_by_username(&self, username: &str) -> Result<Option<User>, sqlx::Error> {
        let row: Option<UserRow> = sqlx::query_as(&format!(
            "SELECT {USER_COLUMNS} FROM web_users WHERE username = ?"
        ))
        .bind(username)
        .fetch_optional(&self.db)
        .await?;
        row.map(User::try_from).transpose()
    }

    pub async fn create_user(
        &self,
        username: &str,
        password: String,
        role: Role,
    ) -> Result<User, CreateUserError> {
        validate_username(username).map_err(CreateUserError::Invalid)?;
        validate_new_password(&password).map_err(CreateUserError::Invalid)?;
        let password_hash = hash_password(password)
            .await
            .map_err(CreateUserError::HashingTask)?;
        let row: UserRow = sqlx::query_as(&format!(
            "INSERT INTO web_users (username, password_hash, role) VALUES (?, ?, ?)
             RETURNING {USER_COLUMNS}"
        ))
        .bind(username)
        .bind(&password_hash)
        .bind(role.as_str())
        .fetch_one(&self.db)
        .await?;
        row.try_into().map_err(CreateUserError::Database)
    }

    /// 改角色 / 禁用 / 重置密码。重置密码会让该用户的所有会话失效。
    ///
    /// 「至少保留一个启用中的超管」写在同一条 UPDATE 的条件里，并发请求也绕不过去。
    pub async fn update_user(
        &self,
        id: i64,
        changes: UserChanges,
    ) -> Result<User, UpdateUserError> {
        let password_hash = match changes.password {
            Some(password) => {
                validate_new_password(&password).map_err(UpdateUserError::Invalid)?;
                Some(hash_password(password).await?)
            }
            None => None,
        };
        let result = sqlx::query(
            "UPDATE web_users SET
                role = COALESCE(?2, role),
                disabled = COALESCE(?3, disabled),
                password_hash = COALESCE(?4, password_hash),
                session_version = session_version + (?4 IS NOT NULL OR (COALESCE(?3, 0) = 1 AND disabled = 0)),
                updated_at = unixepoch()
             WHERE id = ?1
               AND (
                    (COALESCE(?2, role) = 'admin' AND COALESCE(?3, disabled) = 0)
                    OR role != 'admin' OR disabled = 1
                    OR EXISTS (SELECT 1 FROM web_users o
                               WHERE o.role = 'admin' AND o.disabled = 0 AND o.id != ?1)
               )",
        )
        .bind(id)
        .bind(changes.role.map(Role::as_str))
        .bind(changes.disabled)
        .bind(password_hash)
        .execute(&self.db)
        .await?;
        if result.rows_affected() == 0 {
            return Err(match self.find_by_id(id).await? {
                Some(_) => UpdateUserError::LastAdmin,
                None => UpdateUserError::NotFound,
            });
        }
        self.find_by_id(id).await?.ok_or(UpdateUserError::NotFound)
    }

    pub async fn delete_user(&self, id: i64) -> Result<(), UpdateUserError> {
        let result = sqlx::query(
            "DELETE FROM web_users
             WHERE id = ?1
               AND (role != 'admin' OR disabled = 1
                    OR EXISTS (SELECT 1 FROM web_users o
                               WHERE o.role = 'admin' AND o.disabled = 0 AND o.id != ?1))",
        )
        .bind(id)
        .execute(&self.db)
        .await?;
        if result.rows_affected() == 0 {
            return Err(match self.find_by_id(id).await? {
                Some(_) => UpdateUserError::LastAdmin,
                None => UpdateUserError::NotFound,
            });
        }
        Ok(())
    }

    /// 强制下线：递增会话版本，该用户所有已签发的会话在下一个请求时失效。
    pub async fn logout_everywhere(&self, id: i64) -> Result<(), UpdateUserError> {
        let result = sqlx::query(
            "UPDATE web_users SET session_version = session_version + 1, updated_at = unixepoch()
             WHERE id = ?",
        )
        .bind(id)
        .execute(&self.db)
        .await?;
        if result.rows_affected() == 0 {
            return Err(UpdateUserError::NotFound);
        }
        Ok(())
    }

    /// 用户自己改密：按客户端 IP 走密码限流核对旧密码，成功后递增会话版本并返回新的用户
    /// （调用方据此重新登录当前会话）。触发限流时返回 [`UpdateUserError::RateLimited`]，
    /// 调用方应回 429 而不是「密码不正确」。
    /// 只用通行密钥的账号没有旧密码，要走 [`Self::set_own_password`]。
    pub async fn change_own_password(
        &self,
        id: i64,
        old_password: String,
        new_password: String,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<User>, UpdateUserError> {
        validate_new_password(&new_password).map_err(UpdateUserError::Invalid)?;
        let Some(user) = self.find_by_id(id).await? else {
            return Err(UpdateUserError::NotFound);
        };
        if !user.has_password() {
            return Err(UpdateUserError::ReauthenticationRequired);
        }
        match self
            .check_password_from_ip(&user, old_password, client_ip)
            .await?
        {
            CredentialCheck::Ok => {}
            CredentialCheck::Wrong => return Ok(None),
            CredentialCheck::RateLimited { retry_after } => {
                return Err(UpdateUserError::RateLimited { retry_after });
            }
            CredentialCheck::IpBanned => return Err(UpdateUserError::IpBanned),
        }
        let password_hash = hash_password(new_password).await?;
        self.set_own_password_if_current(&user, &password_hash)
            .await
    }

    /// 只用通行密钥的账号设置密码。证明的是「持有通行密钥」而不是「持有会话」：会话被盗的人
    /// 不能借此设一个自己的密码、再把原主的通行密钥删掉。没有旧密码可核对，所以要求这个会话
    /// 刚用通行密钥重新验证过（[`Self::mark_reauthenticated`]）。
    pub async fn set_own_password(
        &self,
        verified: &User,
        session_id: &str,
        new_password: String,
    ) -> Result<Option<User>, UpdateUserError> {
        if verified.has_password() {
            return Err(UpdateUserError::Invalid("该账号已有密码，请修改密码"));
        }
        if !self.recently_reauthenticated(session_id) {
            return Err(UpdateUserError::ReauthenticationRequired);
        }
        validate_new_password(&new_password).map_err(UpdateUserError::Invalid)?;
        let password_hash = hash_password(new_password).await?;
        let updated = self
            .set_own_password_if_current(verified, &password_hash)
            .await?;
        if updated.is_some() {
            // 验证用一次即作废：这个会话想再走一次敏感操作，要重新刷通行密钥
            self.reauthenticated
                .lock()
                .unwrap()
                .remove(&session_id.to_owned());
        }
        Ok(updated)
    }

    /// 删除自己的密码（之后只能用通行密钥登录）。调用方已用 [`Self::check_password_from_ip`]
    /// 核对过 `verified` 这份快照的密码；这里在同一条 UPDATE 里再确认密码、会话版本都没变且仍有通行密钥。
    /// 成功后其它会话全部失效，返回新的用户（调用方据此重新登录当前会话）。
    pub async fn remove_own_password(
        &self,
        verified: &User,
    ) -> Result<Option<User>, UpdateUserError> {
        if !verified.has_password() {
            return Err(UpdateUserError::Invalid("该账号没有设置密码"));
        }
        let row: Option<UserRow> = sqlx::query_as(&format!(
            "UPDATE web_users SET password_hash = '{NO_PASSWORD}',
                session_version = session_version + 1, updated_at = unixepoch()
             WHERE id = ?1 AND password_hash = ?2 AND session_version = ?3 AND disabled = 0
               AND EXISTS (SELECT 1 FROM web_user_passkeys p WHERE p.user_id = web_users.id)
             RETURNING {USER_COLUMNS}"
        ))
        .bind(verified.id)
        .bind(&verified.password_hash)
        .bind(verified.session_version)
        .fetch_optional(&self.db)
        .await?;
        match row {
            Some(row) => row.try_into().map(Some).map_err(UpdateUserError::Database),
            // 快照过期：期间被改密、强制下线或禁用了，让调用方按「密码不正确」处理
            None => match self.passkey(verified.id).await? {
                Some(_) => Ok(None),
                None => Err(UpdateUserError::NoPasskey),
            },
        }
    }

    /// 删除通行密钥。没有密码的账号不能删：删了就没有任何登录方式了，这一条写在 DELETE 的条件里。
    pub async fn delete_passkey(&self, user_id: i64) -> Result<(), UpdateUserError> {
        let result = sqlx::query(
            "DELETE FROM web_user_passkeys
             WHERE user_id = ?1
               AND EXISTS (SELECT 1 FROM web_users u WHERE u.id = ?1 AND u.password_hash != '')",
        )
        .bind(user_id)
        .execute(&self.db)
        .await?;
        if result.rows_affected() == 0 {
            let error = if self.find_by_id(user_id).await?.is_none() {
                UpdateUserError::NotFound
            } else if self.passkey(user_id).await?.is_none() {
                UpdateUserError::NoPasskey
            } else {
                UpdateUserError::LastLoginMethod
            };
            return Err(error);
        }
        Ok(())
    }

    /// 登记通行密钥。已有的一把不能被覆盖（`user_id` 是主键），凭据 ID 也不能与别人的重复。
    pub async fn add_passkey(
        &self,
        user_id: i64,
        credential_id: Vec<u8>,
        public_key: Vec<u8>,
        name: String,
    ) -> Result<(), UpdateUserError> {
        let result = sqlx::query(
            "INSERT INTO web_user_passkeys (user_id, credential_id, public_key, sign_count, name)
             VALUES (?, ?, ?, 0, ?)",
        )
        .bind(user_id)
        .bind(credential_id)
        .bind(public_key)
        .bind(name)
        .execute(&self.db)
        .await;
        if let Err(error) = result {
            return match error {
                sqlx::Error::Database(ref db) if db.is_unique_violation() => {
                    // user_id 冲突是本人已有通行密钥；credential_id 冲突是凭据已被其它账号占用，分开报错。
                    if self.passkey(user_id).await?.is_some() {
                        Err(UpdateUserError::PasskeyExists)
                    } else {
                        Err(UpdateUserError::Invalid(
                            "该通行密钥凭据已被占用，无法重复登记",
                        ))
                    }
                }
                sqlx::Error::Database(ref db) if db.is_foreign_key_violation() => {
                    Err(UpdateUserError::NotFound)
                }
                error => Err(UpdateUserError::Database(error)),
            };
        }
        Ok(())
    }

    /// 一次通行密钥登录成功：记下认证器计数器（只增不减：同步型通行密钥在多台设备间计数器可能回退）
    /// 与最近使用时间。
    pub async fn record_passkey_use(
        &self,
        user_id: i64,
        sign_count: u32,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE web_user_passkeys
             SET sign_count = MAX(sign_count, ?), last_used_at = unixepoch()
             WHERE user_id = ?",
        )
        .bind(i64::from(sign_count))
        .bind(user_id)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    pub async fn passkey(&self, user_id: i64) -> Result<Option<Passkey>, sqlx::Error> {
        sqlx::query_as(&format!("{PASSKEY_QUERY} WHERE user_id = ?"))
            .bind(user_id)
            .fetch_optional(&self.db)
            .await
    }

    /// 登录时按浏览器给出的凭据 ID 找通行密钥（进而知道是谁）。
    pub async fn passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<Passkey>, sqlx::Error> {
        sqlx::query_as(&format!("{PASSKEY_QUERY} WHERE credential_id = ?"))
            .bind(credential_id)
            .fetch_optional(&self.db)
            .await
    }

    /// 用户管理列表：每个用户带通行密钥状态。
    pub async fn list_user_summaries(&self) -> Result<Vec<UserSummary>, sqlx::Error> {
        let passkeys: Vec<Passkey> = sqlx::query_as(PASSKEY_QUERY).fetch_all(&self.db).await?;
        let mut passkeys: HashMap<i64, PasskeySummary> = passkeys
            .iter()
            .map(|passkey| (passkey.user_id, PasskeySummary::from(passkey)))
            .collect();
        let users = self.list_users().await?;
        let mut users: Vec<UserSummary> = users.iter().map(UserSummary::from).collect();
        for user in &mut users {
            user.passkey = passkeys.remove(&user.id);
        }
        Ok(users)
    }

    /// 登录成功后记一笔最近登录时间。
    pub async fn record_login(&self, user_id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE web_users SET last_login_at = unixepoch() WHERE id = ?")
            .bind(user_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// 记一条登录尝试审计（成功 / 失败 / 被黑名单拦截）。写审计失败不影响登录流程，只打告警日志。
    pub async fn audit_login(
        &self,
        client_ip: Option<IpAddr>,
        username: &str,
        method: &str,
        outcome: &str,
        reason: &str,
    ) {
        let ip = client_ip
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_default();
        // 未登录请求里的用户名不可信，截断到合法用户名长度再存
        let username: String = username.chars().take(MAX_USERNAME_CHARS).collect();
        let result = async {
            sqlx::query(
                "INSERT INTO login_audit (at, ip, username, method, outcome, reason) \
                 VALUES (unixepoch(), ?, ?, ?, ?, ?)",
            )
            .bind(&ip)
            .bind(&username)
            .bind(method)
            .bind(outcome)
            .bind(reason)
            .execute(&self.db)
            .await?;
            sqlx::query(
                "DELETE FROM login_audit WHERE id <= \
                 COALESCE((SELECT MAX(id) FROM login_audit), 0) - ?",
            )
            .bind(LOGIN_AUDIT_MAX_ROWS)
            .execute(&self.db)
            .await?;
            Ok::<(), sqlx::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(error = ?error, "failed to record login audit entry");
        }
    }

    /// 查某个 IP 当前是否在黑名单内（黑名单只能永久封禁，没有过期时间）。
    pub async fn login_ip_ban(&self, client_ip: IpAddr) -> Result<Option<LoginIpBan>, sqlx::Error> {
        let ip = client_ip.to_canonical().to_string();
        sqlx::query_as::<_, LoginIpBan>("SELECT ip, created_at, created_by FROM login_ip_bans WHERE ip = ?")
            .bind(ip)
            .fetch_optional(&self.db)
            .await
    }

    /// 黑名单列表（新的在前）。
    pub async fn list_login_ip_bans(&self) -> Result<Vec<LoginIpBan>, sqlx::Error> {
        sqlx::query_as::<_, LoginIpBan>(
            "SELECT ip, created_at, created_by FROM login_ip_bans \
             ORDER BY created_at DESC, ip",
        )
        .fetch_all(&self.db)
        .await
    }

    /// 把某个 IP 加入黑名单（永久封禁）。已存在时保留原有记录，不覆盖添加人与时间。
    pub async fn ban_login_ip(
        &self,
        client_ip: IpAddr,
        created_by: &str,
    ) -> Result<LoginIpBan, sqlx::Error> {
        let ip = client_ip.to_canonical().to_string();
        sqlx::query(
            "INSERT INTO login_ip_bans (ip, created_at, created_by) VALUES (?1, unixepoch(), ?2) \
             ON CONFLICT(ip) DO NOTHING",
        )
        .bind(&ip)
        .bind(created_by)
        .execute(&self.db)
        .await?;
        sqlx::query_as::<_, LoginIpBan>("SELECT ip, created_at, created_by FROM login_ip_bans WHERE ip = ?")
            .bind(ip)
            .fetch_one(&self.db)
            .await
    }

    /// 解除 IP 黑名单；返回是否确有这条记录。同时清掉进程内两个限流器对该 IP 的失败计数与拉黑标记，
    /// 否则解封后的下一次尝试还会立刻被内存标记再次拉黑。
    pub async fn unban_login_ip(&self, client_ip: IpAddr) -> Result<bool, sqlx::Error> {
        let ip = client_ip.to_canonical().to_string();
        let affected = sqlx::query("DELETE FROM login_ip_bans WHERE ip = ?")
            .bind(ip)
            .execute(&self.db)
            .await?
            .rows_affected();
        if affected > 0 {
            self.limiter.clear_ip(client_ip);
            self.passkey_limiter.clear_ip(client_ip);
        }
        Ok(affected > 0)
    }

    /// 分页查登录审计（新的在前）。`outcome` 为空不限结果；`ip_filter` 为空不限 IP（子串匹配）。
    pub async fn list_login_audit(
        &self,
        limit: i64,
        offset: i64,
        outcome: Option<&str>,
        ip_filter: Option<&str>,
    ) -> Result<(Vec<LoginAuditEntry>, i64), sqlx::Error> {
        let mut clauses: Vec<&str> = Vec::new();
        if outcome.is_some() {
            clauses.push("outcome = ?");
        }
        if ip_filter.is_some() {
            clauses.push("instr(ip, ?) > 0");
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM login_audit{where_sql}");
        let mut count_query = sqlx::query_scalar::<_, i64>(&count_sql);
        let list_sql = format!(
            "SELECT id, at, ip, username, method, outcome, reason FROM login_audit{where_sql} \
             ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut list_query = sqlx::query_as::<_, LoginAuditEntry>(&list_sql);
        if let Some(outcome) = outcome {
            count_query = count_query.bind(outcome);
            list_query = list_query.bind(outcome);
        }
        if let Some(ip) = ip_filter {
            count_query = count_query.bind(ip);
            list_query = list_query.bind(ip);
        }
        let total = count_query.fetch_one(&self.db).await?;
        let items = list_query
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.db)
            .await?;
        Ok((items, total))
    }

    /// Password verification and hashing can take long enough for another request to
    /// reset credentials or revoke sessions. Only the verified account version may
    /// authorize this password change.
    async fn set_own_password_if_current(
        &self,
        verified: &User,
        password_hash: &str,
    ) -> Result<Option<User>, UpdateUserError> {
        let row: Option<UserRow> = sqlx::query_as(&format!(
            "UPDATE web_users SET password_hash = ?1,
                session_version = session_version + 1, updated_at = unixepoch()
             WHERE id = ?2 AND password_hash = ?3 AND session_version = ?4 AND disabled = 0
             RETURNING {USER_COLUMNS}"
        ))
        .bind(password_hash)
        .bind(verified.id)
        .bind(&verified.password_hash)
        .bind(verified.session_version)
        .fetch_optional(&self.db)
        .await?;
        row.map(User::try_from)
            .transpose()
            .map_err(UpdateUserError::Database)
    }

    /// CLI 用：按用户名重置密码并让该用户所有会话失效。
    pub async fn reset_password(
        &self,
        username: &str,
        password: String,
    ) -> Result<User, UpdateUserError> {
        let user = self
            .find_by_username(username)
            .await?
            .ok_or(UpdateUserError::NotFound)?;
        let changes = UserChanges {
            password: Some(password),
            ..Default::default()
        };
        self.update_user(user.id, changes).await
    }
    /// 带客户端 IP 限流与 Argon2 并发信号量保护的登录校验。
    pub async fn authenticate_from_ip(
        &self,
        creds: Credentials,
        client_ip: Option<IpAddr>,
    ) -> Result<AuthOutcome, Error> {
        let client_ip = client_ip.map(|ip| ip.to_canonical());
        if creds.username.is_empty()
            || creds.username.chars().count() > MAX_USERNAME_CHARS
            || creds.password.is_empty()
            || creds.password.len() > MAX_PASSWORD_BYTES
        {
            if let Some(retry_after) =
                self.limiter
                    .retry_after(client_ip, &creds.username, Instant::now())
            {
                return Ok(AuthOutcome::RateLimited { retry_after });
            }
            return Ok(AuthOutcome::InvalidCredentials);
        }
        match self
            .limiter
            .begin_attempt(client_ip, &creds.username, Instant::now())
        {
            AttemptGate::Allowed => {}
            AttemptGate::Locked(retry_after) => {
                return Ok(AuthOutcome::RateLimited { retry_after });
            }
            AttemptGate::BanIp => {
                self.auto_ban_ip(client_ip).await;
                return Ok(AuthOutcome::IpBanned);
            }
        }
        let user = self
            .find_by_username(&creds.username)
            .await?
            .filter(|user| !user.disabled);
        // 删了密码的账号也照常跑一次同等代价的校验，不让人靠响应时间看出「这个用户只用通行密钥」
        let hash = user
            .as_ref()
            .filter(|user| user.has_password())
            .map(|user| user.password_hash.clone())
            .unwrap_or_else(dummy_hash);
        let matches = password_matches(creds.password, hash).await?;
        // 失败在 begin_attempt 里已经记过账。
        // 没有密码的账号（只用通行密钥登录）永远不能走密码登录：dummy 校验只为等时，
        // 绝不能让 `matches` 放行它（即便 `password` 恰好等于等时校验用的随机口令）。
        let Some(user) = user.filter(|user| user.has_password() && matches) else {
            return Ok(AuthOutcome::InvalidCredentials);
        };
        self.limiter.record_success(client_ip, &creds.username);
        self.record_login(user.id).await?;
        Ok(AuthOutcome::Authenticated(user))
    }
}

impl AuthnBackend for Backend {
    type User = User;
    type Credentials = Credentials;
    type Error = Error;

    async fn authenticate(
        &self,
        creds: Self::Credentials,
    ) -> Result<Option<Self::User>, Self::Error> {
        match self.authenticate_from_ip(creds, None).await? {
            AuthOutcome::Authenticated(user) => Ok(Some(user)),
            AuthOutcome::InvalidCredentials
            | AuthOutcome::RateLimited { .. }
            | AuthOutcome::IpBanned => Ok(None),
        }
    }

    /// axum-login 每个请求都会调一次：禁用、删除、改角色都即时生效。
    async fn get_user(&self, user_id: &UserId<Self>) -> Result<Option<Self::User>, Self::Error> {
        Ok(self
            .find_by_id(*user_id)
            .await?
            .filter(|user| !user.disabled))
    }
}

pub type AuthSession = axum_login::AuthSession<Backend>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::infrastructure::connection_pool::ConnectionManager;

    fn credentials(username: &str, password: &str) -> Credentials {
        Credentials {
            username: username.into(),
            password: password.into(),
            next: None,
        }
    }

    /// Passkey 专用限流器里该 IP 是否处于锁定期（只读，不记账）。
    fn passkey_locked(backend: &Backend, ip: IpAddr) -> bool {
        backend
            .passkey_limiter
            .retry_after(Some(ip), PASSKEY_LIMITER_USERNAME, Instant::now())
            .is_some()
    }

    async fn backend() -> (tempfile::TempDir, Backend) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        (dir, Backend::new(pool))
    }

    /// 把一个全新库回退成迁移 6 之前的样子，并按旧版本的方式登记单管理员。
    async fn legacy_single_admin_database(password: &str) -> (tempfile::TempDir, String, i64) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 6")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DROP TABLE web_users")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO configuration (key, value) VALUES ('streamers', '{}')")
            .execute(&pool)
            .await
            .unwrap();
        let hash = hash_password(password.to_string()).await.unwrap();
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO configuration (key, value) VALUES ('biliup', ?) RETURNING id",
        )
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;
        (dir, hash, id)
    }

    /// 老的单用户安装升级后无需任何操作：同一个 id、同一个密码、原来的会话照样有效。
    #[tokio::test]
    async fn upgrading_a_single_admin_install_keeps_login_and_sessions() {
        let (dir, legacy_hash, legacy_id) = legacy_single_admin_database("old-password").await;
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .expect("迁移 6 必须能在旧库上跑通");
        let backend = Backend::new(pool.clone());

        let users = backend.list_users().await.unwrap();
        assert_eq!(users.len(), 1);
        let admin = &users[0];
        assert_eq!(admin.id, legacy_id, "user id 不变，旧会话才能找回用户");
        assert_eq!(admin.username, "biliup");
        assert_eq!(admin.role, Role::Admin);
        assert!(!admin.disabled);
        assert_eq!(
            AuthUser::session_auth_hash(admin),
            legacy_hash.as_bytes(),
            "auth hash 与旧版本一致，已登录的浏览器不会掉线"
        );

        let logged_in = backend
            .authenticate(credentials("biliup", "old-password"))
            .await
            .unwrap()
            .expect("原密码必须还能登录");
        assert_eq!(logged_in.id, legacy_id);
        assert!(
            backend.exists().await.unwrap(),
            "升级后不能重新进入初始化流程"
        );

        let kept: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM configuration WHERE key = 'biliup'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(kept, 1, "旧行保留，回退旧版本时仍可登录");
    }

    /// 从未设置过密码的库升级后仍是空的，照常走首次注册。
    #[tokio::test]
    async fn upgrading_an_install_without_password_stays_uninitialized() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        let backend = Backend::new(pool);
        assert!(!backend.exists().await.unwrap());
        assert!(backend.list_users().await.unwrap().is_empty());
        let admin = backend
            .bootstrap_admin(credentials("owner", "a-long-password"))
            .await
            .unwrap();
        assert_eq!(admin.role, Role::Admin);
    }

    #[tokio::test]
    async fn administrator_bootstrap_is_one_time_and_passwords_are_checked() {
        let (_dir, backend) = backend().await;

        assert!(matches!(
            backend
                .bootstrap_admin(credentials("biliup", "short"))
                .await,
            Err(CreateUserError::Invalid(_))
        ));
        assert!(matches!(
            backend
                .bootstrap_admin(credentials("biliup", &"x".repeat(1025)))
                .await,
            Err(CreateUserError::Invalid(_))
        ));
        assert!(matches!(
            backend
                .bootstrap_admin(credentials(" padded", "correct horse"))
                .await,
            Err(CreateUserError::Invalid(_))
        ));
        let admin = backend
            .bootstrap_admin(credentials("owner", "correct horse"))
            .await
            .unwrap();
        assert_eq!(admin.role, Role::Admin);
        assert!(matches!(
            backend
                .bootstrap_admin(credentials("second", "second password"))
                .await,
            Err(CreateUserError::AlreadyExists)
        ));
        assert!(
            backend
                .authenticate(credentials("owner", "wrong password"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .authenticate(credentials("OWNER", "correct horse"))
                .await
                .unwrap()
                .is_some(),
            "用户名大小写不敏感"
        );
        assert!(
            backend
                .authenticate(credentials("owner", &"x".repeat(1025)))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn concurrent_bootstrap_creates_exactly_one_administrator() {
        let (_dir, backend) = backend().await;

        let mut tasks = Vec::new();
        for index in 0..4 {
            let backend = backend.clone();
            tasks.push(tokio::spawn(async move {
                backend
                    .bootstrap_admin(credentials(&format!("admin{index}"), "password-123"))
                    .await
            }));
        }

        let mut created = 0;
        let mut rejected = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => created += 1,
                Err(CreateUserError::AlreadyExists) => rejected += 1,
                Err(error) => panic!("unexpected bootstrap error: {error}"),
            }
        }
        assert_eq!(created, 1);
        assert_eq!(rejected, 3);
        assert_eq!(backend.list_users().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn usernames_are_unique_case_insensitively() {
        let (_dir, backend) = backend().await;
        backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        assert!(matches!(
            backend
                .create_user("BiliUp", "password-2".into(), Role::Viewer)
                .await,
            Err(CreateUserError::AlreadyExists)
        ));
    }

    #[tokio::test]
    async fn the_last_enabled_admin_cannot_be_removed() {
        let (_dir, backend) = backend().await;
        let admin = backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        let demote = UserChanges {
            role: Some(Role::Operator),
            ..Default::default()
        };
        let disable = UserChanges {
            disabled: Some(true),
            ..Default::default()
        };
        assert!(matches!(
            backend.update_user(admin.id, demote.clone()).await,
            Err(UpdateUserError::LastAdmin)
        ));
        assert!(matches!(
            backend.update_user(admin.id, disable.clone()).await,
            Err(UpdateUserError::LastAdmin)
        ));
        assert!(matches!(
            backend.delete_user(admin.id).await,
            Err(UpdateUserError::LastAdmin)
        ));

        // 一个被禁用的超管不算数
        let spare = backend
            .create_user("spare", "password-2".into(), Role::Admin)
            .await
            .unwrap();
        backend
            .update_user(spare.id, disable.clone())
            .await
            .unwrap();
        assert!(matches!(
            backend.delete_user(admin.id).await,
            Err(UpdateUserError::LastAdmin)
        ));

        let enable = UserChanges {
            disabled: Some(false),
            ..Default::default()
        };
        backend.update_user(spare.id, enable).await.unwrap();
        backend.update_user(admin.id, demote).await.unwrap();
        assert!(matches!(
            backend.update_user(spare.id, disable).await,
            Err(UpdateUserError::LastAdmin)
        ));
        assert!(matches!(
            backend.delete_user(9999).await,
            Err(UpdateUserError::NotFound)
        ));
    }

    #[tokio::test]
    async fn concurrent_demotions_leave_one_admin() {
        let (_dir, backend) = backend().await;
        let a = backend
            .bootstrap_admin(credentials("a", "password-1"))
            .await
            .unwrap();
        let b = backend
            .create_user("b", "password-2".into(), Role::Admin)
            .await
            .unwrap();
        let demote = UserChanges {
            role: Some(Role::Viewer),
            ..Default::default()
        };
        let (ra, rb) = tokio::join!(
            backend.update_user(a.id, demote.clone()),
            backend.update_user(b.id, demote)
        );
        assert_eq!(ra.is_ok() as u8 + rb.is_ok() as u8, 1);
        let admins = backend
            .list_users()
            .await
            .unwrap()
            .into_iter()
            .filter(|user| user.role == Role::Admin)
            .count();
        assert_eq!(admins, 1);
    }

    #[tokio::test]
    async fn disabled_users_cannot_log_in_or_keep_sessions() {
        let (_dir, backend) = backend().await;
        backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        let viewer = backend
            .create_user("viewer", "password-2".into(), Role::Viewer)
            .await
            .unwrap();
        assert!(backend.get_user(&viewer.id).await.unwrap().is_some());
        let disable = UserChanges {
            disabled: Some(true),
            ..Default::default()
        };
        backend.update_user(viewer.id, disable).await.unwrap();
        assert!(backend.get_user(&viewer.id).await.unwrap().is_none());
        assert!(
            backend
                .authenticate(credentials("viewer", "password-2"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn password_resets_and_forced_logout_change_the_session_hash() {
        let (_dir, backend) = backend().await;
        let admin = backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        let original = admin.session_auth_hash().to_vec();
        assert_eq!(
            original,
            admin.password_hash.as_bytes(),
            "版本 0 与旧版会话兼容"
        );

        backend.logout_everywhere(admin.id).await.unwrap();
        let after_logout = backend.find_by_id(admin.id).await.unwrap().unwrap();
        assert_ne!(after_logout.session_auth_hash(), original.as_slice());

        let changed = backend
            .change_own_password(admin.id, "wrong-old".into(), "password-new".into(), None)
            .await
            .unwrap();
        assert!(changed.is_none(), "旧密码不对不能改");
        let changed = backend
            .change_own_password(admin.id, "password-1".into(), "password-new".into(), None)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            changed.session_auth_hash(),
            after_logout.session_auth_hash()
        );
        assert!(
            backend
                .authenticate(credentials("biliup", "password-new"))
                .await
                .unwrap()
                .is_some()
        );

        let reset = backend
            .reset_password("biliup", "password-cli".into())
            .await
            .unwrap();
        assert_ne!(reset.session_auth_hash(), changed.session_auth_hash());
        assert!(matches!(
            backend
                .reset_password("nobody", "password-cli".into())
                .await,
            Err(UpdateUserError::NotFound)
        ));
    }

    /// 账号必须始终留一种登录方式：没有通行密钥不能删密码，没有密码不能删通行密钥。
    /// 没有密码的账号要设回密码，必须先在这个会话里用通行密钥重新验证过身份。
    #[tokio::test]
    async fn a_passwordless_account_keeps_its_passkey_until_a_password_is_back() {
        let (_dir, backend) = backend().await;
        let admin = backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();

        assert!(
            matches!(
                backend.remove_own_password(&admin).await,
                Err(UpdateUserError::NoPasskey)
            ),
            "没有通行密钥不能删密码"
        );
        assert!(matches!(
            backend.delete_passkey(admin.id).await,
            Err(UpdateUserError::NoPasskey)
        ));

        backend
            .add_passkey(admin.id, vec![1; 16], vec![0xa0], "test key".into())
            .await
            .unwrap();
        assert_eq!(
            backend.passkey(admin.id).await.unwrap().unwrap().name,
            "test key"
        );
        assert!(
            matches!(
                backend
                    .add_passkey(admin.id, vec![2; 16], vec![0xa0], "another".into())
                    .await,
                Err(UpdateUserError::PasskeyExists)
            ),
            "每人只能有一把"
        );
        // 别人的凭据 ID 冲突不能误报成「本人已有通行密钥」
        let other = backend
            .create_user("other-passkey", "password-2".into(), Role::Viewer)
            .await
            .unwrap();
        assert!(matches!(
            backend
                .add_passkey(other.id, vec![1; 16], vec![0xa0], "squat".into())
                .await,
            Err(UpdateUserError::Invalid(_))
        ));
        assert!(backend.passkey(other.id).await.unwrap().is_none());

        // 已登录状态下核对密码：对 / 错分得清
        assert_eq!(
            backend
                .check_password_from_ip(&admin, "wrong password".into(), None)
                .await
                .unwrap(),
            CredentialCheck::Wrong
        );
        assert_eq!(
            backend
                .check_password_from_ip(&admin, "password-1".into(), None)
                .await
                .unwrap(),
            CredentialCheck::Ok
        );

        let passwordless = backend.remove_own_password(&admin).await.unwrap().unwrap();
        assert!(!passwordless.has_password());
        assert!(
            backend
                .authenticate(credentials("biliup", "password-1"))
                .await
                .unwrap()
                .is_none(),
            "删了密码，密码登录随之关闭"
        );
        assert!(
            backend.get_user(&passwordless.id).await.unwrap().is_some(),
            "账号本身照常可用"
        );

        assert!(
            matches!(
                backend.delete_passkey(admin.id).await,
                Err(UpdateUserError::LastLoginMethod)
            ),
            "没有密码不能删通行密钥"
        );
        assert!(backend.passkey(admin.id).await.unwrap().is_some());

        // 只有会话、没重新验证身份：设不了密码（否则会话被盗就能接管账号）
        assert!(matches!(
            backend
                .change_own_password(admin.id, String::new(), "password-2".into(), None)
                .await,
            Err(UpdateUserError::ReauthenticationRequired)
        ));
        assert!(matches!(
            backend
                .set_own_password(&passwordless, "session-a", "password-2".into())
                .await,
            Err(UpdateUserError::ReauthenticationRequired)
        ));
        assert!(!backend.recently_reauthenticated("session-a"));

        // 这个会话刷过通行密钥之后就能设；别的会话仍然不行
        backend.mark_reauthenticated("session-a");
        assert!(backend.recently_reauthenticated("session-a"));
        assert!(!backend.recently_reauthenticated("session-b"));
        let restored = backend
            .set_own_password(&passwordless, "session-a", "password-2".into())
            .await
            .unwrap()
            .unwrap();
        assert!(restored.has_password());
        assert!(
            !backend.recently_reauthenticated("session-a"),
            "重认证标记用一次即作废"
        );
        assert_ne!(
            restored.session_auth_hash(),
            passwordless.session_auth_hash()
        );
        assert!(
            backend
                .authenticate(credentials("biliup", "password-2"))
                .await
                .unwrap()
                .is_some()
        );
        // 已有密码的账号走普通的改密，不能再走这条路
        assert!(matches!(
            backend
                .set_own_password(&restored, "session-a", "password-3".into())
                .await,
            Err(UpdateUserError::Invalid(_))
        ));
        backend.delete_passkey(admin.id).await.unwrap();
        assert!(backend.passkey(admin.id).await.unwrap().is_none());
    }

    /// 回归：只用通行密钥的账号不能用任何密码登录——尤其是等时校验那份 dummy 哈希的原文，
    /// 或旧密码。已登录态核对密码同样不能把它判成 Ok（否则任何依赖该结果的接口都能被绕过）。
    #[tokio::test]
    async fn a_passwordless_account_cannot_log_in_with_any_password() {
        let (_dir, backend) = backend().await;
        let ip: IpAddr = "203.0.113.60".parse().unwrap();
        let admin = backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        backend
            .add_passkey(admin.id, vec![1; 16], vec![0xa0], "key".into())
            .await
            .unwrap();
        let passwordless = backend.remove_own_password(&admin).await.unwrap().unwrap();
        assert!(!passwordless.has_password());

        for guess in [
            "password-1",
            "biliup-timing-equalizer",
            "guess-another",
        ] {
            let outcome = backend
                .authenticate_from_ip(credentials("biliup", guess), Some(ip))
                .await
                .unwrap();
            assert!(
                matches!(outcome, AuthOutcome::InvalidCredentials),
                "无密码账号被密码 {guess:?} 登录了"
            );
        }
        // 空密码走参数校验分支，同样拒绝
        assert!(matches!(
            backend
                .authenticate_from_ip(credentials("biliup", ""), Some(ip))
                .await
                .unwrap(),
            AuthOutcome::InvalidCredentials
        ));

        // 已登录态核对密码：对无密码账号永远不是 Ok（即便猜到等时校验的原文）
        for guess in ["password-1", "biliup-timing-equalizer"] {
            let check = backend
                .check_password_from_ip(&passwordless, guess.into(), None)
                .await
                .unwrap();
            assert_eq!(check, CredentialCheck::Wrong, "guess {guess:?}");
        }
    }

    /// 会话被盗的人借「添加通行密钥」这类接口猜密码，和登录一样 5 次就锁。
    #[tokio::test]
    async fn authenticated_password_checks_are_rate_limited() {
        let (_dir, backend) = backend().await;
        let admin = backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert_eq!(
                backend
                    .check_password_from_ip(&admin, "wrong password".into(), None)
                    .await
                    .unwrap(),
                CredentialCheck::Wrong
            );
        }
        assert!(matches!(
            backend
                .check_password_from_ip(&admin, "password-1".into(), None)
                .await
                .unwrap(),
            CredentialCheck::RateLimited { .. }
        ));
        // 登录也被锁住：两处共用同一份失败计数
        assert!(matches!(
            backend
                .authenticate_from_ip(credentials("biliup", "password-1"), None)
                .await
                .unwrap(),
            AuthOutcome::RateLimited { .. }
        ));
    }

    #[tokio::test]
    async fn passkey_challenges_are_single_use() {
        let (_dir, backend) = backend().await;
        let rp = RelyingParty {
            rp_id: "localhost".into(),
            origin: "http://localhost:19159".into(),
        };
        let (id, challenge) = backend.issue_passkey_challenge(
            rp.clone(),
            ChallengePurpose::Login,
            Some("session-a".into()),
        );
        assert_eq!(challenge.len(), 32);
        assert!(
            backend
                .take_passkey_challenge(&id, Some("session-b"))
                .is_none(),
            "会话不匹配拒绝"
        );
        // 会话 B 的失败尝试不会销毁会话 A 的挑战：原会话仍可正常取用
        let taken = backend
            .take_passkey_challenge(&id, Some("session-a"))
            .unwrap();
        assert_eq!(taken.challenge, challenge);
        assert_eq!(taken.purpose, ChallengePurpose::Login);
        assert!(
            backend
                .take_passkey_challenge(&id, Some("session-a"))
                .is_none(),
            "用过即作废"
        );
        assert!(backend.take_passkey_challenge(&[0u8; 32], None).is_none());
        assert!(
            backend.take_passkey_challenge(&[1u8; 8], None).is_none(),
            "长度不对的 ID"
        );
    }

    #[tokio::test]
    async fn public_login_challenge_flood_does_not_evict_account_challenges() {
        let (_dir, backend) = backend().await;
        let rp = RelyingParty {
            rp_id: "localhost".into(),
            origin: "http://localhost:19159".into(),
        };
        let (account_id, _) = backend.issue_passkey_challenge(
            rp.clone(),
            ChallengePurpose::Reauthenticate { user_id: 1 },
            Some("session-a".into()),
        );
        for _ in 0..=MAX_TRACKED_PASSKEY_LOGIN_CHALLENGES {
            backend.issue_passkey_challenge(rp.clone(), ChallengePurpose::Login, None);
        }
        assert!(
            backend
                .take_passkey_challenge(&account_id, Some("session-a"))
                .is_some(),
            "公开的登录挑战洪泛不能把已登录态的登记/重认证挑战挤掉"
        );
    }

    #[tokio::test]
    async fn passkey_login_uses_its_own_limiter_buckets() {
        let (_dir, backend) = backend().await;
        let ip: IpAddr = "203.0.113.8".parse().unwrap();

        // 前 5 次尝试放行（第 5 次记账后占位桶锁定 1 小时），第 6 次起直接拒绝：激进参数不变
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(backend.begin_passkey_login_attempt(Some(ip)).await.is_ok());
        }
        assert!(passkey_locked(&backend, ip));
        let blocked = backend
            .begin_passkey_login_attempt(Some(ip))
            .await
            .unwrap_err();
        assert!(matches!(
            blocked,
            PasskeyLoginBlocked::RateLimited { retry_after }
                if (Duration::from_secs(3500)..=Duration::from_secs(3600)).contains(&retry_after)
        ));

        // Passkey 限流桶锁定完全不碰密码限流器
        assert!(
            passkey_locked(&backend, ip),
            "Passkey 自身限流生效"
        );
        assert!(
            backend
                .limiter
                .retry_after(Some(ip), "alice", Instant::now())
                .is_none(),
            "密码限流器不受 Passkey 失败影响"
        );

        // 另一个 IP 上：成功一次回清占位桶，并把 Passkey 单 IP 桶减去本次预记的一次
        let ip2: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(backend.begin_passkey_login_attempt(Some(ip2)).await.is_ok());
        assert!(backend.begin_passkey_login_attempt(Some(ip2)).await.is_ok());
        backend.record_passkey_login_success(Some(ip2));
        let guard = backend.passkey_limiter.inner.lock().unwrap();
        assert!(
            guard
                .by_ip_user
                .entries
                .get(&(ip2, PASSKEY_LIMITER_USERNAME.to_string()))
                .is_none()
        );
        assert_eq!(
            guard.by_ip.entries.get(&ip2).map(|(a, _)| a.failures),
            Some(1)
        );
    }

    #[tokio::test]
    async fn password_ip_spray_auto_bans_ip_permanently() {
        let (_dir, backend) = backend().await;
        let ip: IpAddr = "203.0.113.77".parse().unwrap();

        // 密码侧两次失败 + Passkey 失败互不累计（两个限流器各算各的）
        for _ in 0..2 {
            assert!(backend.begin_passkey_login_attempt(Some(ip)).await.is_ok());
        }
        assert!(!passkey_locked(&backend, ip));

        // alice 错 5 次（单用户名桶锁 1 小时）+ bob 错 4 次：IP 总桶累计 9 次
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(matches!(
                backend
                    .authenticate_from_ip(credentials("alice", "wrong-pass"), Some(ip))
                    .await
                    .unwrap(),
                AuthOutcome::InvalidCredentials
            ));
        }
        for _ in 0..(MAX_IP_LOGIN_FAILURES - MAX_LOGIN_FAILURES - 1) {
            assert!(matches!(
                backend
                    .authenticate_from_ip(credentials("bob", "wrong-pass"), Some(ip))
                    .await
                    .unwrap(),
                AuthOutcome::InvalidCredentials
            ));
        }
        assert!(backend.login_ip_ban(ip).await.unwrap().is_none());

        // 第 10 次跨用户名失败：不再锁 24 小时，直接把该 IP 永久写入黑名单
        assert!(matches!(
            backend
                .authenticate_from_ip(credentials("bob", "wrong-pass"), Some(ip))
                .await
                .unwrap(),
            AuthOutcome::IpBanned
        ));
        assert!(
            backend.login_ip_ban(ip).await.unwrap().is_some(),
            "达到跨用户名失败上限后必须写入永久黑名单"
        );
        assert!(matches!(
            backend
                .authenticate_from_ip(credentials("carol", "password-1"), Some(ip))
                .await
                .unwrap(),
            AuthOutcome::IpBanned
        ));

        // 管理员解封：删掉黑名单记录并清掉内存标记，该 IP 可以重新尝试
        assert!(backend.unban_login_ip(ip).await.unwrap());
        assert!(backend.login_ip_ban(ip).await.unwrap().is_none());
        assert!(matches!(
            backend
                .authenticate_from_ip(credentials("carol", "password-1"), Some(ip))
                .await
                .unwrap(),
            AuthOutcome::InvalidCredentials
        ));

        // 另一个 IP 的 Passkey 自身触发 5 次/1 小时锁定后，该 IP 的密码登录仍可尝试
        let ip3: IpAddr = "203.0.113.78".parse().unwrap();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(backend.begin_passkey_login_attempt(Some(ip3)).await.is_ok());
        }
        assert!(passkey_locked(&backend, ip3));
        assert!(matches!(
            backend
                .authenticate_from_ip(credentials("nobody", "guess-pass"), Some(ip3))
                .await
                .unwrap(),
            AuthOutcome::InvalidCredentials
        ));
    }

    #[tokio::test]
    async fn pending_password_changes_cannot_override_resets_or_revocations() {
        let (_dir, backend) = backend().await;
        let admin = backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        let viewer = backend
            .create_user("viewer", "password-2".into(), Role::Viewer)
            .await
            .unwrap();

        // This snapshot represents credentials verified before another request
        // finishes a reset, logout or disable operation.
        let reset = backend
            .reset_password("viewer", "password-reset".into())
            .await
            .unwrap();
        assert!(
            backend
                .set_own_password_if_current(&viewer, &admin.password_hash)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            backend
                .find_by_id(viewer.id)
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            reset.password_hash
        );

        backend.logout_everywhere(viewer.id).await.unwrap();
        assert!(
            backend
                .set_own_password_if_current(&reset, &admin.password_hash)
                .await
                .unwrap()
                .is_none()
        );

        let before_disable = backend.find_by_id(viewer.id).await.unwrap().unwrap();
        let disabled = backend
            .update_user(
                viewer.id,
                UserChanges {
                    disabled: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_ne!(
            disabled.session_auth_hash(),
            before_disable.session_auth_hash()
        );
        assert!(
            backend
                .set_own_password_if_current(&before_disable, &admin.password_hash)
                .await
                .unwrap()
                .is_none()
        );
        let enabled = backend
            .update_user(
                viewer.id,
                UserChanges {
                    disabled: Some(false),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_ne!(
            enabled.session_auth_hash(),
            before_disable.session_auth_hash()
        );
        assert!(
            backend
                .set_own_password_if_current(&before_disable, &admin.password_hash)
                .await
                .unwrap()
                .is_none(),
            "re-enabling an account must not restore a revoked session"
        );

        let changed = backend
            .set_own_password_if_current(&enabled, &admin.password_hash)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(changed.session_auth_hash(), enabled.session_auth_hash());
        assert!(
            backend
                .set_own_password_if_current(&enabled, &reset.password_hash)
                .await
                .unwrap()
                .is_none(),
            "two requests verified against the same password cannot both commit"
        );
    }

    #[tokio::test]
    async fn repeated_failures_lock_the_username_for_a_while() {
        let (_dir, backend) = backend().await;
        backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(
                backend
                    .authenticate(credentials("biliup", "nope-nope"))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            backend
                .authenticate(credentials("biliup", "password-1"))
                .await
                .unwrap()
                .is_none(),
            "锁定期间正确密码也按失败处理"
        );

        // 锁到期后恢复
        let limiter = LoginLimiter::default();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let start = Instant::now();
        for _ in 0..MAX_LOGIN_FAILURES {
            limiter.record_failure(Some(ip), "x", start);
        }
        assert!(limiter.is_locked(Some(ip), "X", start));
        assert!(limiter.is_locked(Some(ip), "x", start + Duration::from_secs(30)));
        assert!(!limiter.is_locked(
            Some(ip),
            "x",
            start + USER_LOGIN_LOCK + Duration::from_secs(1)
        ));
        limiter.record_failure(
            Some(ip),
            "x",
            start + USER_LOGIN_LOCK + Duration::from_secs(1),
        );
        assert!(!limiter.is_locked(
            Some(ip),
            "x",
            start + USER_LOGIN_LOCK + Duration::from_secs(1)
        ));
    }

    #[tokio::test]
    async fn external_ip_failures_cannot_lock_out_admin_from_another_ip() {
        let (_dir, backend) = backend().await;
        backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();

        let attacker_v4: IpAddr = "203.0.113.55".parse().unwrap();
        let attacker_mapped: IpAddr = "::ffff:203.0.113.55".parse().unwrap();
        let admin_ip: IpAddr = "198.51.100.7".parse().unwrap();

        // 外部攻击者连续猜错 5 次后自身（含 IPv4-mapped IPv6 等价表示）进入限流
        for _ in 0..MAX_LOGIN_FAILURES {
            let outcome = backend
                .authenticate_from_ip(credentials("biliup", "wrong-pass"), Some(attacker_v4))
                .await
                .unwrap();
            assert!(matches!(outcome, AuthOutcome::InvalidCredentials));
        }
        let mapped_outcome = backend
            .authenticate_from_ip(credentials("biliup", "password-1"), Some(attacker_mapped))
            .await
            .unwrap();
        assert!(
            matches!(mapped_outcome, AuthOutcome::RateLimited { .. }),
            "同一 IP 的 IPv4-mapped IPv6 形式也必须共享限流计数"
        );

        // 真实管理员从自己的 IP 登录完全不受外部错误请求干扰
        let admin_outcome = backend
            .authenticate_from_ip(credentials("biliup", "password-1"), Some(admin_ip))
            .await
            .unwrap();
        assert!(
            matches!(admin_outcome, AuthOutcome::Authenticated(user) if user.username == "biliup")
        );
    }

    #[test]
    fn single_ip_username_spray_bans_that_ip_only() {
        let limiter = LoginLimiter::default();
        let start = Instant::now();
        let spray_ip: IpAddr = "203.0.113.99".parse().unwrap();
        let clean_ip: IpAddr = "198.51.100.42".parse().unwrap();

        for i in 0..(MAX_IP_LOGIN_FAILURES - 1) {
            assert_eq!(
                limiter.begin_attempt(Some(spray_ip), &format!("victim-{i}"), start),
                AttemptGate::Allowed
            );
        }
        assert_eq!(
            limiter.begin_attempt(Some(spray_ip), "victim-last", start),
            AttemptGate::BanIp,
            "单 IP 跨用户名累计失败达阈值时立即要求永久拉黑该 IP"
        );
        assert_eq!(
            limiter.begin_attempt(Some(spray_ip), "another-victim", start),
            AttemptGate::BanIp,
            "已标记拉黑的 IP 后续尝试持续要求封禁"
        );
        assert_eq!(
            limiter.begin_attempt(Some(clean_ip), "another-victim", start),
            AttemptGate::Allowed,
            "其它正常 IP 不受喷洒 IP 影响"
        );
    }

    /// 限流不能被并发绕过：一批同时到达的猜测都在第一次失败落账之前过了锁定检查，就会全部真的去
    /// 校验密码，「5 次锁 1 小时」形同虚设。还没出结果的尝试也要算数：同一用户名同时在途的尝试
    /// 到了上限，后来的请求（哪怕密码是对的）一律按失败处理。
    #[tokio::test]
    async fn concurrent_guesses_cannot_outrun_the_lock() {
        let (_dir, backend) = backend().await;
        backend
            .bootstrap_admin(credentials("biliup", "password-1"))
            .await
            .unwrap();
        // 占住全部 Argon2 许可：猜测都停在算哈希之前，没有一次失败来得及落账
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_PASSWORD_TASKS {
            held.push(acquire_password_task_permit().await);
        }
        let guesses: Vec<_> = (0..MAX_LOGIN_FAILURES)
            .map(|index| {
                let backend = backend.clone();
                tokio::spawn(async move {
                    backend
                        .authenticate(credentials("biliup", &format!("guess-{index}")))
                        .await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let late = tokio::spawn({
            let backend = backend.clone();
            async move {
                backend
                    .authenticate(credentials("biliup", "password-1"))
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(held);
        for guess in guesses {
            assert!(guess.await.unwrap().unwrap().is_none());
        }
        assert!(
            late.await.unwrap().unwrap().is_none(),
            "上限个尝试还在途时，后来的请求不能再去校验密码"
        );
    }

    #[test]
    fn the_limiter_table_is_bounded_even_when_all_entries_are_locked() {
        let limiter = LoginLimiter::default();
        let now = Instant::now();
        for index in 0..(MAX_TRACKED_USERNAMES * 2) {
            let ip = IpAddr::V4(Ipv4Addr::from(index as u32 + 1));
            for _ in 0..MAX_LOGIN_FAILURES {
                limiter.record_failure(Some(ip), &format!("user-{index}"), now);
            }
        }
        let guard = limiter.inner.lock().unwrap();
        assert!(guard.by_ip_user.len() <= MAX_TRACKED_USERNAMES);
        assert!(guard.by_ip.len() <= MAX_TRACKED_IPS);
    }

    #[tokio::test]
    async fn setup_token_is_generated_verified_and_consumed_once() {
        let (_dir, backend) = backend().await;
        assert!(!backend.setup_token_explicitly_configured());
        let token = backend
            .current_setup_token()
            .expect("fresh backend must generate a one-time setup token");
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|ch| ch.is_ascii_hexdigit()));

        assert!(matches!(
            backend
                .register_admin(
                    RegisterCredentials {
                        username: "owner".into(),
                        password: "correct horse".into(),
                        setup_token: None,
                    },
                    true,
                )
                .await,
            Err(CreateUserError::InvalidSetupToken)
        ));
        assert!(matches!(
            backend
                .register_admin(
                    RegisterCredentials {
                        username: "owner".into(),
                        password: "correct horse".into(),
                        setup_token: Some("wrong-setup-token".into()),
                    },
                    true,
                )
                .await,
            Err(CreateUserError::InvalidSetupToken)
        ));

        // Validation failure (short password) must not burn the valid setup token.
        assert!(matches!(
            backend
                .register_admin(
                    RegisterCredentials {
                        username: "owner".into(),
                        password: "short".into(),
                        setup_token: Some(token.clone()),
                    },
                    true,
                )
                .await,
            Err(CreateUserError::Invalid(_))
        ));
        assert_eq!(
            backend.current_setup_token().as_deref(),
            Some(token.as_str())
        );

        let admin = backend
            .register_admin(
                RegisterCredentials {
                    username: "owner".into(),
                    password: "correct horse".into(),
                    setup_token: Some(format!("  {token}  ")),
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(admin.role, Role::Admin);
        assert!(
            backend.current_setup_token().is_none(),
            "setup token must be consumed immediately upon initial admin creation"
        );

        // Even if the web_users table were emptied externally, the consumed token cannot be reused.
        sqlx::query("DELETE FROM web_users")
            .execute(backend.pool())
            .await
            .unwrap();
        assert!(matches!(
            backend
                .register_admin(
                    RegisterCredentials {
                        username: "owner2".into(),
                        password: "correct horse".into(),
                        setup_token: Some(token),
                    },
                    true,
                )
                .await,
            Err(CreateUserError::InvalidSetupToken)
        ));
    }

    #[tokio::test]
    async fn explicit_env_setup_token_is_enforced_even_for_local_bootstrap() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();

        let empty_env_backend = Backend::with_setup_token_env(pool.clone(), Some("   "));
        assert!(!empty_env_backend.setup_token_explicitly_configured());

        let backend = Backend::with_setup_token_env(pool, Some("  preset-env-token\n"));
        assert!(backend.setup_token_explicitly_configured());
        assert_eq!(
            backend.current_setup_token().as_deref(),
            Some("preset-env-token")
        );

        assert!(matches!(
            backend
                .bootstrap_admin(credentials("owner", "a-long-password"))
                .await,
            Err(CreateUserError::InvalidSetupToken)
        ));

        let admin = backend
            .register_admin(
                RegisterCredentials {
                    username: "owner".into(),
                    password: "a-long-password".into(),
                    setup_token: Some("preset-env-token".into()),
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(admin.role, Role::Admin);
        assert!(backend.current_setup_token().is_none());
    }
}
