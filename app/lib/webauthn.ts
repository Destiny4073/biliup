/**
 * 通行密钥（WebAuthn）的浏览器端封装。后端在 crates/biliup-cli/src/server/api/webauthn.rs，
 * 协议校验在 crates/biliup-cli/src/server/infrastructure/webauthn.rs。
 *
 * 两个约定：
 * - 二进制一律用无填充的 base64url 传给后端 / 从后端收；
 * - 凭据不依赖 `PublicKeyCredential.toJSON()`（较新的浏览器才有），按 WebAuthn 规定的 JSON 形式手工序列化。
 */
import { API_BASE } from './api-streamer'

/** 已登记的通行密钥（每人最多一把），与后端 `PasskeySummary` 对应 */
export interface PasskeyInfo {
  name: string
  created_at: number
  last_used_at: number | null
}

/** 后端发挑战时的响应：`id` 原样带回即可 */
export interface CreationChallenge {
  id: string
  /** 后端认可、将要保存的名字 */
  name: string
  publicKey: {
    challenge: string
    rp: { id: string; name: string }
    user: { id: string; name: string; displayName: string }
    pubKeyCredParams: { type: 'public-key'; alg: number }[]
    timeout?: number
    attestation?: AttestationConveyancePreference
    residentKey?: ResidentKeyRequirement
    authenticatorSelection?: {
      residentKey?: ResidentKeyRequirement
      userVerification?: UserVerificationRequirement
    }
  }
}

export interface RequestChallenge {
  id: string
  publicKey: {
    challenge: string
    rpId: string
    /** 后端留空：让浏览器列出本站所有可发现凭据 */
    allowCredentials?: { type: 'public-key'; id: string }[]
    userVerification: UserVerificationRequirement
    timeout?: number
  }
}

export function passkeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== 'undefined'
  )
}

/** 用不了时的原因，能用返回 null */
export function passkeyUnsupportedReason(): string | null {
  if (typeof window === 'undefined') return '仅在浏览器中可用'
  if (!window.isSecureContext) return '通行密钥需要通过 HTTPS（或本机 localhost）访问'
  if (typeof window.PublicKeyCredential === 'undefined') return '当前浏览器不支持通行密钥'
  return null
}

export function base64urlToBuffer(base64: string): ArrayBuffer {
  const padded = base64.replace(/-/g, '+').replace(/_/g, '/')
  const bytes = Uint8Array.from(atob(padded.padEnd(Math.ceil(padded.length / 4) * 4, '=')), (c) => c.charCodeAt(0))
  return bytes.buffer
}

export function bufferToBase64url(buffer: ArrayBuffer | ArrayBufferView): string {
  const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** `navigator.credentials.create()` 的参数；TS 的 lib.dom 还没把 `residentKey` 并进正式类型，自己补上 */
export type CreationOptions = PublicKeyCredentialCreationOptions & {
  residentKey?: ResidentKeyRequirement
  authenticatorSelection?: AuthenticatorSelectionCriteria & { residentKey?: ResidentKeyRequirement }
}

/** 把后端的登记挑战翻译成 `navigator.credentials.create()` 的参数 */
export function toCreationOptions(challenge: CreationChallenge): CreationOptions {
  const { publicKey } = challenge
  return {
    challenge: base64urlToBuffer(publicKey.challenge),
    rp: publicKey.rp,
    user: { ...publicKey.user, id: base64urlToBuffer(publicKey.user.id) },
    pubKeyCredParams: publicKey.pubKeyCredParams,
    timeout: publicKey.timeout,
    attestation: publicKey.attestation,
    residentKey: publicKey.residentKey,
    authenticatorSelection: publicKey.authenticatorSelection,
  }
}

/** 把后端的登录挑战翻译成 `navigator.credentials.get()` 的参数 */
export function toRequestOptions(challenge: RequestChallenge): PublicKeyCredentialRequestOptions {
  const { publicKey } = challenge
  return {
    challenge: base64urlToBuffer(publicKey.challenge),
    rpId: publicKey.rpId,
    userVerification: publicKey.userVerification,
    timeout: publicKey.timeout,
    ...(publicKey.allowCredentials?.length
      ? {
          allowCredentials: publicKey.allowCredentials.map((credential) => ({
            ...credential,
            id: base64urlToBuffer(credential.id),
          })),
        }
      : {}),
  }
}

export interface SerializedCreationCredential {
  type: 'public-key'
  id: string
  rawId: string
  response: { attestationObject: string; clientDataJSON: string }
}

export function serializeCreationCredential(credential: PublicKeyCredential): SerializedCreationCredential {
  const response = credential.response as AuthenticatorAttestationResponse
  return {
    type: 'public-key',
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    response: {
      attestationObject: bufferToBase64url(response.attestationObject),
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
    },
  }
}

export interface SerializedAssertionCredential {
  type: 'public-key'
  id: string
  rawId: string
  response: {
    authenticatorData: string
    clientDataJSON: string
    signature: string
    userHandle: string | null
  }
}

export function serializeAssertionCredential(credential: PublicKeyCredential): SerializedAssertionCredential {
  const response = credential.response as AuthenticatorAssertionResponse
  return {
    type: 'public-key',
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    response: {
      authenticatorData: bufferToBase64url(response.authenticatorData),
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      signature: bufferToBase64url(response.signature),
      userHandle: response.userHandle ? bufferToBase64url(response.userHandle) : null,
    },
  }
}

/** 浏览器拒绝 / 用户取消时，把 `DOMException` 翻译成用户看得懂的话 */
export function describePasskeyError(error: unknown, action: string): string {
  const name = error instanceof DOMException ? error.name : ''
  switch (name) {
    case 'NotAllowedError':
      return `已取消或超时，未能${action}通行密钥`
    case 'SecurityError':
      return '浏览器拒绝了请求：通行密钥与访问地址绑定，请用添加时的地址访问'
    case 'InvalidStateError':
      return '这把通行密钥已经登记过了'
    case 'NotSupportedError':
      return '此设备或浏览器不支持通行密钥'
    case 'NetworkError':
      return '无法联系通行密钥同步服务（如 iCloud 钥匙串），请稍后再试'
    default:
      return `浏览器未能完成通行密钥${action}`
  }
}

/** 失败提示：浏览器抛的用上面的人话，接口返回的用服务端提示 */
export function passkeyErrorMessage(error: unknown, action: string): string {
  if (error instanceof DOMException) return describePasskeyError(error, action)
  return (error as Error | null)?.message || `通行密钥${action}失败，请稍后重试`
}

/** 带上服务端中文提示的接口错误；`status` 供调用方区分「密码不正确」和「尝试次数过多」 */
export class PasskeyApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
    this.name = 'PasskeyApiError'
  }
}

/**
 * 已登录状态下用自己登记的通行密钥再验一次身份（`/v1/me/reauth`）。成功后当前会话在几分钟内
 * 可以做敏感操作（给没有密码的账号设置密码）。用户取消或浏览器不支持时抛错，文案用 `passkeyErrorMessage`。
 */
export async function verifyPasskeyIdentity(): Promise<void> {
  const options = await callPasskeyApi<RequestChallenge>('POST', '/v1/me/reauth/options')
  const credential = (await navigator.credentials.get({
    publicKey: toRequestOptions(options),
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('浏览器未能完成通行密钥验证')
  await callPasskeyApi('POST', '/v1/me/reauth', { id: options.id, credential: serializeAssertionCredential(credential) })
}

/**
 * 调登录态下的通行密钥接口（`/v1/me/passkey*`、`/v1/me/reauth*`、`/v1/me/password`）。
 * 成功返回解析后的 JSON（可能为 null）；失败抛 `PasskeyApiError`，401 时跳转登录页。
 */
export async function callPasskeyApi<T = unknown>(method: string, url: string, body?: unknown): Promise<T> {
  const res = await fetch(API_BASE + url, {
    method,
    credentials: 'include',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (res.status === 401) {
    window.location.assign('/login')
    throw new PasskeyApiError(401, '登录已失效')
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new PasskeyApiError(res.status, data?.message || `操作失败（HTTP ${res.status}）`)
  }
  return res.json().catch(() => null) as Promise<T>
}

function firstMatch(text: string, patterns: [RegExp, string][]): string {
  const hit = patterns.find(([pattern]) => pattern.test(text))
  return hit ? hit[1] : ''
}

/** 登记时给通行密钥起个默认名字：按浏览器与系统猜一个，用户可以改 */
export function guessDeviceName(): string {
  if (typeof navigator === 'undefined') return '通行密钥'
  const ua = navigator.userAgent
  const browser =
    firstMatch(ua, [
      [/\bEdg\//, 'Edge'],
      [/\bMicroMessenger\//i, '微信'],
      [/CriOS\//, 'Chrome'],
      [/FxiOS\//, 'Firefox'],
      [/\bChrome\//, 'Chrome'],
      [/\bFirefox\//, 'Firefox'],
      [/\bSafari\//, 'Safari'],
    ]) || '浏览器'
  const os =
    firstMatch(ua, [
      [/Windows/, 'Windows'],
      [/Android/, 'Android'],
      [/iPhone|iPad|iPod/, 'iOS'],
      [/Mac OS X/, 'macOS'],
      [/CrOS/, 'ChromeOS'],
      [/Linux/, 'Linux'],
    ]) || ''
  return os ? `${browser} · ${os}` : browser
}
