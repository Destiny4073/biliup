-- 通行密钥（Passkey / WebAuthn）登录。每个用户最多登记一把，由接口保证（先查后插），user_id 主键兜底。
-- credential_id：认证器生成的凭据 ID 原始字节，登录时按它找到用户与公钥；
-- public_key：COSE_Key 的 CBOR 原文，校验登录断言签名时解析；
-- sign_count：认证器的签名计数器，用来发现被克隆的认证器；
-- name：登记时按浏览器与系统起的名字，只用于显示。
CREATE TABLE web_user_passkeys (
    user_id       INTEGER PRIMARY KEY REFERENCES web_users (id) ON DELETE CASCADE,
    credential_id BLOB    NOT NULL UNIQUE,
    public_key    BLOB    NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    name          TEXT    NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
    last_used_at  INTEGER
);
