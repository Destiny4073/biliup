//! WebAuthn（通行密钥）协议的最小实现：登记与登录断言的校验。
//!
//! 不核验认证器的设备证书链（型号与来源）：支持 `attestation: "none"` 对应的 `fmt: "none"`，
//! 以及 `packed` 自证证明（用登记的公钥验签，证明客户端持有对应私钥）。登录断言则严格验证
//! 来源、挑战、rpIdHash、用户在场/用户验证与签名。签名验证用已有的 `ring`，COSE 公钥用下面
//! 一小段 CBOR 解码器解析，不为此引入 WebAuthn 库。
//!
//! 协议依据 W3C WebAuthn Level 2 §7.1（登记）与 §7.2（登录断言）。

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use url::Url;

/// 显式指定信赖方 ID（凭据绑定的域名）的环境变量；留空时按请求来源的主机名推断。
pub const RP_ID_ENV: &str = "BILIUP_WEBAUTHN_RP_ID";

/// 凭据 ID 最长 1023 字节（WebAuthn 规范的规定）。
const MAX_CREDENTIAL_ID_LEN: usize = 1023;
/// 浏览器送回来的单个 base64url 字段的长度上限；正常的登记远不到 4KB，超过的直接拒掉，不必解码。
const MAX_BASE64_CHARS: usize = 64 * 1024;
const MAX_CBOR_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum WebauthnError {
    /// 数据格式不对：不是合法的 CBOR / JSON / base64url，字段缺失或互相对不上
    #[error("malformed credential data")]
    Malformed,
    /// 浏览器报告的来源不是本站，或调用来自别的网站嵌的页面
    #[error("credential origin mismatch")]
    OriginMismatch,
    /// 认证器返回的东西本实现不认：非 P-256 的曲线、不支持的公钥类型、没有凭据数据的 fido-u2f
    #[error("unsupported credential type")]
    Unsupported,
    /// 没有用户在场或没有完成用户验证（没解锁设备、没录生物特征）
    #[error("user presence or verification is missing")]
    UserVerification,
    /// 登录断言的签名验证失败
    #[error("signature verification failed")]
    BadSignature,
}

// ---------------------------------------------------------------------------------------------
// 信赖方
// ---------------------------------------------------------------------------------------------

/// 校验用的信赖方：`rp_id` 是浏览器把凭据绑定到的域名，`origin` 是页面来源（协议 + 主机 + 端口）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelyingParty {
    pub rp_id: String,
    pub origin: String,
}

impl RelyingParty {
    /// 按请求头确定信赖方。`rp_id` 默认取来源的主机名；配置了 [`RP_ID_ENV`] 时以它为准，
    /// 但来源主机名必须是它或它的子域 —— 否则浏览器根本不会给出凭据，直接报错比让用户对着
    /// 失败的弹窗猜要好。
    pub(crate) fn from_headers(headers: &HeaderMap) -> Result<Self, &'static str> {
        let origin =
            request_origin(headers).ok_or("无法确定访问来源，请通过浏览器打开本页面后再试")?;
        let host =
            origin_host(&origin).ok_or("通行密钥仅支持通过 http:// 或 https:// 访问")?;
        let rp_id = configured_rp_id().unwrap_or_else(|| host.clone());
        if !host.eq_ignore_ascii_case(&rp_id) && !host.ends_with(&format!(".{rp_id}")) {
            return Err("当前访问域名与环境变量 BILIUP_WEBAUTHN_RP_ID 不一致，无法使用通行密钥");
        }
        Ok(Self { rp_id, origin })
    }
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn special_origin(url: &Url) -> Option<String> {
    matches!(url.scheme(), "http" | "https")
        .then(|| url.origin().ascii_serialization())
}

/// 页面来源只认 `Origin` 请求头：浏览器的 WebAuthn POST 一定带它，不依赖可能被代理改写的
/// `Host` / `X-Forwarded-Host` / `X-Forwarded-Proto`。
fn request_origin(headers: &HeaderMap) -> Option<String> {
    let origin = header_value(headers, "origin")?;
    Url::parse(origin)
        .ok()
        .and_then(|url| special_origin(&url))
}

/// 来源里的主机名（IPv6 去掉方括号），作为默认 rp_id。
fn origin_host(origin: &str) -> Option<String> {
    let url = Url::parse(origin).ok()?;
    Some(
        url.host_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase(),
    )
}

fn configured_rp_id() -> Option<String> {
    static CONFIGURED: OnceLock<Option<String>> = OnceLock::new();
    CONFIGURED
        .get_or_init(|| {
            std::env::var(RP_ID_ENV)
                .ok()
                .map(|value| {
                    value
                        .trim()
                        .trim_matches('.')
                        .to_ascii_lowercase()
                })
                .filter(|value| !value.is_empty())
        })
        .clone()
}

// ---------------------------------------------------------------------------------------------
// base64url
// ---------------------------------------------------------------------------------------------

/// 只有测试用（拼假凭据）；接口层发挑战时直接用 `B64.encode`。
#[cfg(test)]
pub(crate) fn encode_base64url(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// 浏览器给的是无填充的 base64url；带填充的写法也认。
pub(crate) fn decode_base64url(text: &str) -> Result<Vec<u8>, WebauthnError> {
    if text.len() > MAX_BASE64_CHARS {
        return Err(WebauthnError::Malformed);
    }
    B64.decode(text.trim_end_matches('='))
        .map_err(|_| WebauthnError::Malformed)
}

// ---------------------------------------------------------------------------------------------
// CBOR 与 COSE 公钥
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cbor {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
}

impl Cbor {
    fn as_i64(&self) -> Result<i64, WebauthnError> {
        match self {
            Cbor::Unsigned(value) => i64::try_from(*value).map_err(|_| WebauthnError::Malformed),
            Cbor::Negative(value) => Ok(*value),
            _ => Err(WebauthnError::Malformed),
        }
    }

    fn as_bytes(&self) -> Result<&[u8], WebauthnError> {
        match self {
            Cbor::Bytes(bytes) => Ok(bytes.as_slice()),
            _ => Err(WebauthnError::Malformed),
        }
    }

    fn as_text(&self) -> Result<&str, WebauthnError> {
        match self {
            Cbor::Text(text) => Ok(text.as_str()),
            _ => Err(WebauthnError::Malformed),
        }
    }
}

/// 解析过的 COSE 公钥（RFC 9052 §7）。
#[derive(Debug, Clone)]
pub(crate) enum CoseKey {
    /// ES256（alg -7）：P-256 非压缩点 `04 || X || Y`
    Es256([u8; 65]),
    /// RS256（alg -257）：DER 编码的 PKCS#1 `RSAPublicKey`
    Rs256(Vec<u8>),
    /// EdDSA（alg -8）：Ed25519 公钥
    Ed25519([u8; 32]),
}

impl CoseKey {
    /// 校验 `signature` 是对 `message` 的签名。
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), WebauthnError> {
        let result = match self {
            // WebAuthn §6.5.6：ES256 断言签名是 ASN.1 DER 编码的 Ecdsa-Sig-Value，而非 JWT 的 64 字节定长格式。
            CoseKey::Es256(key) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key[..])
                .verify(message, signature),
            CoseKey::Rs256(der) => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der[..])
                .verify(message, signature),
            CoseKey::Ed25519(key) => {
                UnparsedPublicKey::new(&ED25519, &key[..]).verify(message, signature)
            }
        };
        result.map_err(|_| WebauthnError::BadSignature)
    }

    fn algorithm_id(&self) -> i64 {
        match self {
            CoseKey::Es256(_) => -7,
            CoseKey::Rs256(_) => -257,
            CoseKey::Ed25519(_) => -8,
        }
    }
}

/// 解码一个 CBOR 项，返回它与占用的字节数。
///
/// 只认 WebAuthn 会用到的类型（整数、字节串、文本串、数组、映射）与定长编码；整数必须是
/// 最短编码（CTAP2 规范形式），不定长（0x1f）、浮点、跳过码一律拒绝。
pub(crate) fn decode_cbor(data: &[u8]) -> Result<(Cbor, usize), WebauthnError> {
    decode_item(data, 0, 0)
}

fn decode_item(data: &[u8], at: usize, depth: usize) -> Result<(Cbor, usize), WebauthnError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(WebauthnError::Malformed);
    }
    let (major, value, mut at) = read_head(data, at)?;
    let item = match major {
        0 => Cbor::Unsigned(value),
        1 => Cbor::Negative(
            -1 - i64::try_from(value).map_err(|_| WebauthnError::Malformed)?,
        ),
        2 | 3 => {
            let len = usize::try_from(value).map_err(|_| WebauthnError::Malformed)?;
            let end = at.checked_add(len).ok_or(WebauthnError::Malformed)?;
            let bytes = data.get(at..end).ok_or(WebauthnError::Malformed)?;
            at = end;
            if major == 2 {
                Cbor::Bytes(bytes.to_vec())
            } else {
                Cbor::Text(
                    String::from_utf8(bytes.to_vec()).map_err(|_| WebauthnError::Malformed)?,
                )
            }
        }
        4 => {
            let mut items = Vec::new();
            for _ in 0..value {
                let (item, next) = decode_item(data, at, depth + 1)?;
                at = next;
                items.push(item);
            }
            Cbor::Array(items)
        }
        5 => {
            let mut entries = Vec::new();
            for _ in 0..value {
                let (key, next) = decode_item(data, at, depth + 1)?;
                let (item, next) = decode_item(data, next, depth + 1)?;
                at = next;
                entries.push((key, item));
            }
            Cbor::Map(entries)
        }
        _ => return Err(WebauthnError::Malformed),
    };
    Ok((item, at))
}

/// 读一项的头：主类型、参数值、正文起始位置。
fn read_head(data: &[u8], at: usize) -> Result<(u8, u64, usize), WebauthnError> {
    let first = *data.get(at).ok_or(WebauthnError::Malformed)?;
    let info = first & 0x1f;
    let (value, width, minimum) = match info {
        0..=23 => (u64::from(info), 0usize, 0u64),
        24 => {
            let byte = *data.get(at + 1).ok_or(WebauthnError::Malformed)?;
            (u64::from(byte), 1, 24)
        }
        25 => {
            let bytes = data.get(at + 1..at + 3).ok_or(WebauthnError::Malformed)?;
            (
                u64::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                2,
                0x100,
            )
        }
        26 => {
            let bytes = data.get(at + 1..at + 5).ok_or(WebauthnError::Malformed)?;
            (
                u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                4,
                0x1_0000,
            )
        }
        27 => {
            let bytes = data
                .get(at + 1..at + 9)
                .ok_or(WebauthnError::Malformed)?;
            (
                u64::from_be_bytes(bytes.try_into().map_err(|_| WebauthnError::Malformed)?),
                8,
                0x1_0000_0000,
            )
        }
        _ => return Err(WebauthnError::Malformed),
    };
    // 最短编码：能用更窄的宽度表示却用了更宽的，不是规范形式
    if value < minimum {
        return Err(WebauthnError::Malformed);
    }
    Ok((first >> 5, value, at + 1 + width))
}

/// 解析 COSE_Key，返回公钥与它占用的字节数（调用方据此切出要保存的原文）。
/// `alg` 可缺省，按密钥类型推断；有则必须与类型一致。
pub(crate) fn parse_cose_key(bytes: &[u8]) -> Result<(CoseKey, usize), WebauthnError> {
    let (Cbor::Map(entries), used) = decode_cbor(bytes)? else {
        return Err(WebauthnError::Malformed);
    };
    let mut params: Vec<(i64, &Cbor)> = Vec::with_capacity(entries.len());
    for (key, value) in &entries {
        let key = key.as_i64()?;
        if params.iter().any(|(existing, _)| *existing == key) {
            return Err(WebauthnError::Malformed);
        }
        params.push((key, value));
    }
    let key_type = param(&params, 1).ok_or(WebauthnError::Malformed)?.as_i64()?;
    let key = match key_type {
        2 => {
            // EC2：只有 P-256
            if param(&params, -1).ok_or(WebauthnError::Malformed)?.as_i64()? != 1 {
                return Err(WebauthnError::Unsupported);
            }
            check_alg(&params, -7)?;
            let x = param(&params, -2).ok_or(WebauthnError::Malformed)?.as_bytes()?;
            let y = param(&params, -3).ok_or(WebauthnError::Malformed)?.as_bytes()?;
            if x.len() != 32 || y.len() != 32 {
                return Err(WebauthnError::Malformed);
            }
            let mut key = [0u8; 65];
            key[0] = 0x04;
            key[1..33].copy_from_slice(x);
            key[33..].copy_from_slice(y);
            CoseKey::Es256(key)
        }
        3 => {
            check_alg(&params, -257)?;
            let modulus = param(&params, -1).ok_or(WebauthnError::Malformed)?.as_bytes()?;
            let exponent = param(&params, -2).ok_or(WebauthnError::Malformed)?.as_bytes()?;
            CoseKey::Rs256(rsa_public_key_der(modulus, exponent)?)
        }
        1 => {
            // OKP：只有 Ed25519
            if param(&params, -1).ok_or(WebauthnError::Malformed)?.as_i64()? != 6 {
                return Err(WebauthnError::Unsupported);
            }
            check_alg(&params, -8)?;
            let x = param(&params, -2).ok_or(WebauthnError::Malformed)?.as_bytes()?;
            let key: [u8; 32] = x.try_into().map_err(|_| WebauthnError::Malformed)?;
            CoseKey::Ed25519(key)
        }
        _ => return Err(WebauthnError::Unsupported),
    };
    Ok((key, used))
}

fn param<'a>(params: &'a [(i64, &'a Cbor)], label: i64) -> Option<&'a Cbor> {
    params
        .iter()
        .find(|(key, _)| *key == label)
        .map(|(_, value)| *value)
}

fn check_alg(params: &[(i64, &Cbor)], expected: i64) -> Result<(), WebauthnError> {
    match params.iter().find(|(k, _)| *k == 3) {
        None => Ok(()),
        Some((_, alg)) => {
            if alg.as_i64()? == expected {
                Ok(())
            } else {
                Err(WebauthnError::Unsupported)
            }
        }
    }
}

fn der_length(len: usize) -> Vec<u8> {
    match len {
        0..=0x7f => vec![len as u8],
        0x80..=0xff => vec![0x81, len as u8],
        _ => vec![0x82, (len >> 8) as u8, (len & 0xff) as u8],
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    out.extend(der_length(content.len()));
    out.extend_from_slice(content);
    out
}

/// INTEGER：去掉多余的前导 0；最高位为 1 时补一个 0，表示这是正数。
fn der_integer(bytes: &[u8]) -> Result<Vec<u8>, WebauthnError> {
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .ok_or(WebauthnError::Malformed)?;
    let significant = &bytes[first..];
    let mut content = Vec::with_capacity(significant.len() + 1);
    if significant[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(significant);
    Ok(der(0x02, &content))
}

/// PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` 的 DER 编码；
/// `ring` 的 RSA 校验要的就是这个形式（不是 SPKI）。
fn rsa_public_key_der(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>, WebauthnError> {
    let mut content = der_integer(modulus)?;
    content.extend(der_integer(exponent)?);
    Ok(der(0x30, &content))
}

// ---------------------------------------------------------------------------------------------
// 登记与登录断言
// ---------------------------------------------------------------------------------------------

/// 登记成功后要存下来的凭据。
#[derive(Debug, Clone)]
pub(crate) struct RegisteredCredential {
    pub credential_id: Vec<u8>,
    /// COSE_Key 的 CBOR 原文
    pub public_key: Vec<u8>,
}

/// 校验通过的登录断言。
#[derive(Debug, Clone)]
pub(crate) struct Assertion {
    pub sign_count: u32,
    /// 认证器存着的用户 ID（登记时给的）；有的认证器不带
    pub user_handle: Option<Vec<u8>>,
}

/// `navigator.credentials.create()` 的结果里的凭据 ID，登录接口用它查用户。
pub(crate) fn credential_id(credential: &Value) -> Result<Vec<u8>, WebauthnError> {
    credential_parts(credential).map(|(raw_id, _)| raw_id)
}

/// 校验 `navigator.credentials.create()` 的结果（登记）。通过即可把 [`RegisteredCredential`] 存为用户的通行密钥。
pub(crate) fn verify_registration(
    rp: &RelyingParty,
    challenge: &[u8],
    credential: &Value,
) -> Result<RegisteredCredential, WebauthnError> {
    let (raw_id, response) = credential_parts(credential)?;
    let attestation_object = response_bytes(response, "attestationObject")?;
    let client_data = response_bytes(response, "clientDataJSON")?;
    verify_client_data(&client_data, "webauthn.create", challenge, rp)?;

    // attestationObject := CBOR 映射 { fmt, attStmt, authData }
    let Cbor::Map(entries) = decode_cbor(&attestation_object)?.0 else {
        return Err(WebauthnError::Malformed);
    };
    let mut auth_data: Option<&[u8]> = None;
    let mut format: Option<&str> = None;
    let mut att_stmt: Option<&Cbor> = None;
    for (key, value) in &entries {
        let Cbor::Text(key) = key else {
            return Err(WebauthnError::Malformed);
        };
        match key.as_str() {
            "authData" if auth_data.replace(value.as_bytes()?).is_none() => {}
            "fmt" if format.replace(value.as_text()?).is_none() => {}
            "attStmt" if att_stmt.replace(value).is_none() => {}
            _ => return Err(WebauthnError::Malformed),
        }
    }
    let auth_data = auth_data.ok_or(WebauthnError::Malformed)?;
    let format = format.ok_or(WebauthnError::Malformed)?;
    let att_stmt = att_stmt.ok_or(WebauthnError::Malformed)?;
    let auth = AuthenticatorData::parse(auth_data)?;
    auth.verify(rp, true)?;
    let attested = auth.attested.ok_or(WebauthnError::Malformed)?;

    // attestedCredentialData := aaguid (16) || credentialIdLength (2) || credentialId || credentialPublicKey
    if attested.len() < 18 {
        return Err(WebauthnError::Malformed);
    }
    let credential_len = usize::from(u16::from_be_bytes([attested[16], attested[17]]));
    let credential_end = 18 + credential_len;
    if credential_len == 0
        || credential_len > MAX_CREDENTIAL_ID_LEN
        || attested.len() < credential_end
        || &attested[18..credential_end] != raw_id.as_slice()
    {
        return Err(WebauthnError::Malformed);
    }
    let (key, key_len) = parse_cose_key(&attested[credential_end..])?;
    verify_attestation_statement(format, att_stmt, auth_data, &client_data, &key)?;
    Ok(RegisteredCredential {
        credential_id: raw_id,
        public_key: attested[credential_end..credential_end + key_len].to_vec(),
    })
}

/// 校验登记的证明声明。我们按 `attestation: "none"` 请求时浏览器返回 `fmt: "none"`（`attStmt` 为空）；
/// 若认证器仍返回 `packed` 自证证明，则用刚登记的公钥验签 `authData || SHA256(clientDataJSON)`，
/// 确认调用方确实持有该公钥对应的私钥。证书链证明不在本服务的使用场景内，明确拒绝。
fn verify_attestation_statement(
    format: &str,
    statement: &Cbor,
    auth_data: &[u8],
    client_data: &[u8],
    public_key: &CoseKey,
) -> Result<(), WebauthnError> {
    let Cbor::Map(entries) = statement else {
        return Err(WebauthnError::Malformed);
    };
    match format {
        "none" if entries.is_empty() => Ok(()),
        "none" => Err(WebauthnError::Malformed),
        "packed" => {
            let mut alg: Option<i64> = None;
            let mut signature: Option<&[u8]> = None;
            for (key, value) in entries {
                let Cbor::Text(key) = key else {
                    return Err(WebauthnError::Malformed);
                };
                match key.as_str() {
                    "alg" if alg.is_none() => alg = Some(value.as_i64()?),
                    "sig" if signature.is_none() => signature = Some(value.as_bytes()?),
                    _ => return Err(WebauthnError::Malformed),
                }
            }
            if alg != Some(public_key.algorithm_id()) {
                return Err(WebauthnError::Malformed);
            }
            let signature = signature.ok_or(WebauthnError::Malformed)?;
            let mut message = auth_data.to_vec();
            message.extend_from_slice(Sha256::digest(client_data).as_slice());
            public_key.verify(&message, signature)
        }
        _ => Err(WebauthnError::Unsupported),
    }
}

/// 校验 `navigator.credentials.get()` 的结果（登录断言）：是本站的、挑战对得上、
/// 由 `credential_id` 对应的那把登记过的公钥签署、用户在场且完成了验证。
pub(crate) fn verify_assertion(
    rp: &RelyingParty,
    challenge: &[u8],
    credential_id: &[u8],
    public_key: &[u8],
    credential: &Value,
) -> Result<Assertion, WebauthnError> {
    let (raw_id, response) = credential_parts(credential)?;
    if raw_id.as_slice() != credential_id {
        return Err(WebauthnError::Malformed);
    }
    let auth_data = response_bytes(response, "authenticatorData")?;
    let client_data = response_bytes(response, "clientDataJSON")?;
    let signature = response_bytes(response, "signature")?;
    let user_handle = match response.get("userHandle") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(decode_base64url(text)?),
        Some(_) => return Err(WebauthnError::Malformed),
    };
    verify_client_data(&client_data, "webauthn.get", challenge, rp)?;

    let auth = AuthenticatorData::parse(&auth_data)?;
    auth.verify(rp, false)?;
    let (key, key_len) = parse_cose_key(public_key)?;
    if key_len != public_key.len() {
        return Err(WebauthnError::Malformed);
    }
    // 签名对象是 authenticatorData || SHA-256(clientDataJSON)
    let mut signed = auth_data.clone();
    signed.extend_from_slice(Sha256::digest(&client_data).as_slice());
    key.verify(&signed, &signature)?;
    Ok(Assertion {
        sign_count: auth.sign_count,
        user_handle,
    })
}

/// `PublicKeyCredential` 的 JSON 形式：`type`、`id`（`rawId` 的 base64url）、`rawId`、`response`。
fn credential_parts(
    credential: &Value,
) -> Result<(Vec<u8>, &Map<String, Value>), WebauthnError> {
    let object = credential.as_object().ok_or(WebauthnError::Malformed)?;
    if object.get("type").and_then(Value::as_str) != Some("public-key") {
        return Err(WebauthnError::Malformed);
    }
    let raw_id = decode_base64url(
        object
            .get("rawId")
            .and_then(Value::as_str)
            .ok_or(WebauthnError::Malformed)?,
    )?;
    if raw_id.is_empty() || raw_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(WebauthnError::Malformed);
    }
    let id = decode_base64url(
        object
            .get("id")
            .and_then(Value::as_str)
            .ok_or(WebauthnError::Malformed)?,
    )?;
    if id != raw_id {
        return Err(WebauthnError::Malformed);
    }
    let response = object
        .get("response")
        .and_then(Value::as_object)
        .ok_or(WebauthnError::Malformed)?;
    Ok((raw_id, response))
}

fn response_bytes(response: &Map<String, Value>, name: &str) -> Result<Vec<u8>, WebauthnError> {
    decode_base64url(
        response
            .get(name)
            .and_then(Value::as_str)
            .ok_or(WebauthnError::Malformed)?,
    )
}

fn verify_client_data(
    json: &[u8],
    expected_type: &str,
    challenge: &[u8],
    rp: &RelyingParty,
) -> Result<(), WebauthnError> {
    let value: Value = serde_json::from_slice(json).map_err(|_| WebauthnError::Malformed)?;
    let object = value.as_object().ok_or(WebauthnError::Malformed)?;
    if object.get("type").and_then(Value::as_str) != Some(expected_type) {
        return Err(WebauthnError::Malformed);
    }
    let echoed = decode_base64url(
        object
            .get("challenge")
            .and_then(Value::as_str)
            .ok_or(WebauthnError::Malformed)?,
    )?;
    if echoed.as_slice() != challenge {
        return Err(WebauthnError::Malformed);
    }
    // 来源必须是本站；crossOrigin 为 true 说明是别的网站嵌着本站的页面在调用
    if object.get("origin").and_then(Value::as_str) != Some(rp.origin.as_str()) {
        return Err(WebauthnError::OriginMismatch);
    }
    if object.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(WebauthnError::OriginMismatch);
    }
    Ok(())
}

/// authenticatorData：rpIdHash (32) || flags (1) || signCount (4) || [attestedCredentialData || extensions]
struct AuthenticatorData<'a> {
    rp_id_hash: [u8; 32],
    flags: u8,
    sign_count: u32,
    /// AT 位置位时头部之后的字节（登记时有）
    attested: Option<&'a [u8]>,
}

impl<'a> AuthenticatorData<'a> {
    /// UP：用户在场
    const USER_PRESENT: u8 = 0x01;
    /// UV：完成了用户验证
    const USER_VERIFIED: u8 = 0x04;
    /// AT：带着凭据数据
    const ATTESTED: u8 = 0x40;

    fn parse(data: &'a [u8]) -> Result<Self, WebauthnError> {
        if data.len() < 37 {
            return Err(WebauthnError::Malformed);
        }
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&data[..32]);
        let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
        Ok(Self {
            rp_id_hash,
            flags: data[32],
            sign_count,
            attested: (data[32] & Self::ATTESTED != 0).then_some(&data[37..]),
        })
    }

    /// 是本站的（rpIdHash 对得上）、用户在场且完成了用户验证；登记时还必须带凭据数据。
    fn verify(&self, rp: &RelyingParty, require_attested: bool) -> Result<(), WebauthnError> {
        if Sha256::digest(rp.rp_id.as_bytes()).as_slice() != self.rp_id_hash.as_slice() {
            return Err(WebauthnError::OriginMismatch);
        }
        if self.flags & (Self::USER_PRESENT | Self::USER_VERIFIED)
            != (Self::USER_PRESENT | Self::USER_VERIFIED)
        {
            return Err(WebauthnError::UserVerification);
        }
        // fido-u2f 这类 CTAP1 认证器不会把公钥放进 authData
        if require_attested && self.attested.is_none() {
            return Err(WebauthnError::Unsupported);
        }
        Ok(())
    }
}

/// 测试用的「认证器」：用 `ring` 现生成一把 P-256 密钥，按浏览器的格式拼出登记与登录凭据。
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    pub(crate) struct FakeAuthenticator {
        key: EcdsaKeyPair,
        credential_id: Vec<u8>,
        cose_public_key: Vec<u8>,
    }

    impl FakeAuthenticator {
        pub(crate) fn new(credential_id: &[u8]) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .unwrap();
            let point: &[u8] = key.public_key().as_ref();
            // COSE_Key := { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }，CTAP2 规范编码
            let mut cose_public_key = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
            cose_public_key.extend_from_slice(&point[1..33]);
            cose_public_key.extend_from_slice(&[0x22, 0x58, 0x20]);
            cose_public_key.extend_from_slice(&point[33..65]);
            Self {
                key,
                credential_id: credential_id.to_vec(),
                cose_public_key,
            }
        }

        fn authenticator_data(
            &self,
            rp: &RelyingParty,
            flags: u8,
            counter: u32,
            attested: bool,
        ) -> Vec<u8> {
            let mut data = Sha256::digest(rp.rp_id.as_bytes()).as_slice().to_vec();
            data.push(flags);
            data.extend_from_slice(&counter.to_be_bytes());
            if attested {
                data.extend_from_slice(&[0u8; 16]);
                data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
                data.extend_from_slice(&self.credential_id);
                data.extend_from_slice(&self.cose_public_key);
            }
            data
        }

        fn client_data(kind: &str, challenge: &[u8], rp: &RelyingParty) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({
                "type": kind,
                "challenge": encode_base64url(challenge),
                "origin": rp.origin,
                "crossOrigin": false,
            }))
            .unwrap()
        }

        /// `navigator.credentials.create()` 的结果
        pub(crate) fn registration(&self, rp: &RelyingParty, challenge: &[u8]) -> Value {
            let auth = self.authenticator_data(rp, 0x45, 0, true);
            // attestationObject := { "fmt": "none", "attStmt": {}, "authData": <bytes> }
            let mut attestation = vec![
                0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't',
                b'S', b't', b'm', b't', 0xa0, 0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a',
            ];
            push_byte_string_header(&mut attestation, auth.len());
            attestation.extend_from_slice(&auth);
            let client = Self::client_data("webauthn.create", challenge, rp);
            serde_json::json!({
                "type": "public-key",
                "id": encode_base64url(&self.credential_id),
                "rawId": encode_base64url(&self.credential_id),
                "response": {
                    "attestationObject": encode_base64url(&attestation),
                    "clientDataJSON": encode_base64url(&client),
                },
            })
        }

        /// `navigator.credentials.get()` 的结果
        pub(crate) fn assertion(&self, rp: &RelyingParty, challenge: &[u8], counter: u32) -> Value {
            let auth = self.authenticator_data(rp, 0x05, counter, false);
            let client = Self::client_data("webauthn.get", challenge, rp);
            let mut signed = auth.clone();
            signed.extend_from_slice(Sha256::digest(&client).as_slice());
            let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
            serde_json::json!({
                "type": "public-key",
                "id": encode_base64url(&self.credential_id),
                "rawId": encode_base64url(&self.credential_id),
                "response": {
                    "authenticatorData": encode_base64url(&auth),
                    "clientDataJSON": encode_base64url(&client),
                    "signature": encode_base64url(signature.as_ref()),
                },
            })
        }

        /// `packed` 自证证明格式的登记结果（`attStmt` 里带 `alg` 和 `sig`）。
        pub(crate) fn packed_registration(&self, rp: &RelyingParty, challenge: &[u8]) -> Value {
            let auth = self.authenticator_data(rp, 0x45, 0, true);
            let client = Self::client_data("webauthn.create", challenge, rp);
            let mut signed = auth.clone();
            signed.extend_from_slice(Sha256::digest(&client).as_slice());
            let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();

            // attStmt := { "alg": -7, "sig": <bytes> }（alg = -7 即 CBOR major 1 值 6 -> 0x26）
            let mut stmt = vec![0xa2, 0x63, b'a', b'l', b'g', 0x26, 0x63, b's', b'i', b'g'];
            push_byte_string_header(&mut stmt, signature.as_ref().len());
            stmt.extend_from_slice(signature.as_ref());

            // attestationObject := { "fmt": "packed", "attStmt": {...}, "authData": <bytes> }
            let mut attestation = vec![
                0xa3, 0x63, b'f', b'm', b't', 0x66, b'p', b'a', b'c', b'k', b'e', b'd', 0x67, b'a',
                b't', b't', b'S', b't', b'm', b't',
            ];
            attestation.extend_from_slice(&stmt);
            attestation.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
            push_byte_string_header(&mut attestation, auth.len());
            attestation.extend_from_slice(&auth);

            serde_json::json!({
                "type": "public-key",
                "id": encode_base64url(&self.credential_id),
                "rawId": encode_base64url(&self.credential_id),
                "response": {
                    "attestationObject": encode_base64url(&attestation),
                    "clientDataJSON": encode_base64url(&client),
                },
            })
        }
    }

    fn push_byte_string_header(out: &mut Vec<u8>, len: usize) {
        match len {
            0..=23 => out.push(0x40 | len as u8),
            24..=255 => {
                out.push(0x58);
                out.push(len as u8);
            }
            _ => {
                out.push(0x59);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    fn relying_party() -> RelyingParty {
        RelyingParty {
            rp_id: "localhost".into(),
            origin: "http://localhost:19159".into(),
        }
    }

    #[test]
    fn cbor_accepts_canonical_items_and_rejects_the_rest() {
        assert_eq!(decode_cbor(&[0x05]).unwrap(), (Cbor::Unsigned(5), 1));
        assert_eq!(
            decode_cbor(&[0x18, 0x05]).unwrap_err(),
            WebauthnError::Malformed,
            "5 不该用 1 字节宽"
        );
        assert_eq!(decode_cbor(&[0x38, 0x63]).unwrap(), (Cbor::Negative(-100), 2));
        assert_eq!(
            decode_cbor(&[0x43, 1, 2, 3]).unwrap(),
            (Cbor::Bytes(vec![1, 2, 3]), 4)
        );
        assert_eq!(
            decode_cbor(&[0xa1, 0x01, 0x26]).unwrap(),
            (Cbor::Map(vec![(Cbor::Unsigned(1), Cbor::Negative(-7))]), 3)
        );
        assert!(matches!(decode_cbor(&[0x1f]), Err(WebauthnError::Malformed)), "不定长");
        assert!(matches!(decode_cbor(&[0xf5]), Err(WebauthnError::Malformed)), "浮点 / 简单值");
        assert!(matches!(decode_cbor(&[0x43, 1, 2]), Err(WebauthnError::Malformed)), "被截断");
        assert!(matches!(decode_cbor(&[0x01, 0x02]), Ok((_, 1))), "尾随字节由调用方按占用长度判断");
    }

    #[test]
    fn cose_key_parses_supported_keys_and_rejects_the_rest() {
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&[0x11; 32]);
        cose.extend_from_slice(&[0x22, 0x58, 0x20]);
        cose.extend_from_slice(&[0x22; 32]);
        let (key, used) = parse_cose_key(&cose).unwrap();
        assert_eq!(used, cose.len());
        let CoseKey::Es256(point) = key else {
            panic!("expected ES256");
        };
        assert_eq!(point[0], 0x04);
        assert_eq!(&point[1..33], &[0x11; 32]);
        assert_eq!(&point[33..], &[0x22; 32]);

        // alg 缺省时按曲线推断
        let mut without_alg = vec![0xa4, 0x01, 0x02, 0x20, 0x01, 0x21, 0x58, 0x20];
        without_alg.extend_from_slice(&[0x11; 32]);
        without_alg.extend_from_slice(&[0x22, 0x58, 0x20]);
        without_alg.extend_from_slice(&[0x22; 32]);
        assert!(matches!(parse_cose_key(&without_alg), Ok((CoseKey::Es256(_), _))));

        // 换成 P-384 则不支持
        let mut p384 = cose.clone();
        p384[6] = 2;
        assert_eq!(parse_cose_key(&p384).unwrap_err(), WebauthnError::Unsupported);

        // 重复的键
        let mut duplicate = vec![0xa6];
        duplicate.extend_from_slice(&cose[1..]);
        duplicate.extend_from_slice(&[0x03, 0x26]);
        assert_eq!(parse_cose_key(&duplicate).unwrap_err(), WebauthnError::Malformed);

        // 后面跟着扩展也能切出公钥本身
        let mut with_extensions = cose.clone();
        with_extensions.push(0xa0);
        let (_, used) = parse_cose_key(&with_extensions).unwrap();
        assert_eq!(used, cose.len());

        let mut modulus = vec![0u8];
        modulus.extend([0xAB; 256]);
        let der = rsa_public_key_der(&modulus, &[0x01, 0x00, 0x01]).unwrap();
        assert_eq!(der[0], 0x30, "SEQUENCE");
        assert!(der.ends_with(&[0x02, 0x03, 0x01, 0x00, 0x01]), "e = 65537");
        assert!(
            der.windows(4).any(|window| window == [0x02, 0x82, 0x01, 0x01]),
            "最高位为 1 的模数前补 0 表示正数"
        );
    }

    #[test]
    fn relying_party_follows_the_request_origin() {
        let mut headers = HeaderMap::new();
        headers.insert("origin", "https://Biliup.Example.com:443".parse().unwrap());
        let rp = RelyingParty::from_headers(&headers).unwrap();
        assert_eq!(rp.origin, "https://biliup.example.com");
        assert_eq!(rp.rp_id, "biliup.example.com");

        let mut headers = HeaderMap::new();
        headers.insert("origin", "http://192.168.1.5:19159".parse().unwrap());
        let rp = RelyingParty::from_headers(&headers).unwrap();
        assert_eq!(rp.origin, "http://192.168.1.5:19159");
        assert_eq!(rp.rp_id, "192.168.1.5");

        let mut headers = HeaderMap::new();
        headers.insert("origin", "http://[::1]:19159".parse().unwrap());
        let rp = RelyingParty::from_headers(&headers).unwrap();
        assert_eq!(rp.rp_id, "::1");

        // 只给 Host / X-Forwarded-Host 而没有 Origin 的请求一律拒绝
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "192.168.1.5:19159".parse().unwrap());
        headers.insert("x-forwarded-host", "biliup.example.com".parse().unwrap());
        assert!(RelyingParty::from_headers(&headers).is_err());

        let mut headers = HeaderMap::new();
        headers.insert("origin", "tauri://localhost".parse().unwrap());
        assert!(RelyingParty::from_headers(&headers).is_err());
        assert!(RelyingParty::from_headers(&HeaderMap::new()).is_err());
    }

    #[test]
    fn registration_and_assertion_verify_end_to_end() {
        let rp = relying_party();
        let authenticator = test_support::FakeAuthenticator::new(&[7u8; 16]);

        let challenge = b"registration-challenge";
        let registration = authenticator.registration(&rp, challenge);
        let registered = verify_registration(&rp, challenge, &registration).unwrap();
        assert_eq!(registered.credential_id, vec![7u8; 16]);
        assert!(!registered.public_key.is_empty());

        // 挑战不对、来源不对都过不了
        assert_eq!(
            verify_registration(&rp, b"other-challenge", &registration).unwrap_err(),
            WebauthnError::Malformed
        );
        let elsewhere = RelyingParty {
            rp_id: "localhost".into(),
            origin: "http://evil.example".into(),
        };
        assert_eq!(
            verify_registration(&elsewhere, challenge, &registration).unwrap_err(),
            WebauthnError::OriginMismatch
        );

        let challenge = b"login-challenge";
        let assertion = authenticator.assertion(&rp, challenge, 7);
        let signature = decode_base64url(
            assertion["response"]["signature"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(signature.first().copied(), Some(0x30), "WebAuthn ES256 签名必须是 DER SEQUENCE");
        let verified = verify_assertion(
            &rp,
            challenge,
            &registered.credential_id,
            &registered.public_key,
            &assertion,
        )
        .unwrap();
        assert_eq!(verified.sign_count, 7);
        assert_eq!(verified.user_handle, None);
        assert_eq!(
            verify_assertion(&rp, b"other-challenge", &registered.credential_id, &registered.public_key, &assertion)
                .unwrap_err(),
            WebauthnError::Malformed
        );

        // 同一个凭据 ID、换一把私钥签的：签名验证失败
        let stranger = test_support::FakeAuthenticator::new(&[7u8; 16]);
        assert_eq!(
            verify_assertion(&rp, challenge, &registered.credential_id, &registered.public_key, &stranger.assertion(&rp, challenge, 1))
                .unwrap_err(),
            WebauthnError::BadSignature
        );

        // 别的凭据 ID 签的
        let other = test_support::FakeAuthenticator::new(&[9u8; 16]);
        assert_eq!(
            verify_assertion(&rp, challenge, &registered.credential_id, &registered.public_key, &other.assertion(&rp, challenge, 1))
                .unwrap_err(),
            WebauthnError::Malformed
        );

        // rpId 不同（浏览器不会给出凭据，这里直接当数据对不上）
        let other_rp = RelyingParty {
            rp_id: "other.example".into(),
            origin: rp.origin.clone(),
        };
        assert_eq!(
            verify_assertion(&other_rp, challenge, &registered.credential_id, &registered.public_key, &assertion)
                .unwrap_err(),
            WebauthnError::OriginMismatch
        );
    }

    #[test]
    fn packed_self_attestation_verifies_and_rejects_bad_signatures() {
        let rp = relying_party();
        let authenticator = test_support::FakeAuthenticator::new(&[42u8; 16]);
        let challenge = b"packed-registration";

        let registration = authenticator.packed_registration(&rp, challenge);
        let registered = verify_registration(&rp, challenge, &registration).unwrap();
        assert_eq!(registered.credential_id, vec![42u8; 16]);

        // 改掉 attStmt 里签名的一个字节（不做自证验证的话这里会漏过）：必须报签名验证失败
        let mut raw = decode_base64url(
            registration["response"]["attestationObject"].as_str().unwrap(),
        )
        .unwrap();
        let marker = [0x63, b's', b'i', b'g'];
        let pos = raw.windows(marker.len()).position(|w| w == marker).unwrap();
        raw[pos + 6] ^= 0x01;
        let mut tampered = registration.clone();
        tampered["response"]["attestationObject"] =
            serde_json::json!(encode_base64url(&raw));
        assert_eq!(
            verify_registration(&rp, challenge, &tampered).unwrap_err(),
            WebauthnError::BadSignature
        );
    }
}
