-- 登录审计与登录 IP 黑名单。
--
-- login_audit：每次密码 / 通行密钥登录尝试（成功、失败、被黑名单拦截）记一行；
-- 只保留最近若干行（写入时按 id 截断），不会无限增长。
-- 失败的 reason：invalid_credentials / rate_limited / busy / error /
--   invalid_challenge / unknown_credential / assertion_rejected /
--   user_mismatch / account_disabled / session_error / ip_banned。
CREATE TABLE login_audit (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       INTEGER NOT NULL,
    ip       TEXT    NOT NULL,
    username TEXT    NOT NULL DEFAULT '',
    method   TEXT    NOT NULL CHECK (method IN ('password', 'passkey')),
    outcome  TEXT    NOT NULL CHECK (outcome IN ('success', 'failure', 'blocked')),
    reason   TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX idx_login_audit_id ON login_audit (id DESC);
CREATE INDEX idx_login_audit_ip ON login_audit (ip, id DESC);

-- 登录 IP 黑名单：只能永久封禁，解封即删行。
CREATE TABLE login_ip_bans (
    ip         TEXT    PRIMARY KEY,
    created_at INTEGER NOT NULL,
    created_by TEXT    NOT NULL DEFAULT ''
);
