'use client'
import { useState } from 'react'
import { Banner, Button, Input, Spin, Tag, Toast, Typography } from '@douyinfe/semi-ui'
import { revalidateMe } from '../lib/api-streamer'
import { humDate } from '../lib/utils'
import { timeAgo } from '../lib/use-dashboard'
import type { Me } from '../lib/use-me'
import {
  PasskeyApiError,
  callPasskeyApi,
  passkeyErrorMessage,
  passkeyUnsupportedReason,
  serializeCreationCredential,
  toCreationOptions,
  guessDeviceName,
  type CreationChallenge,
} from '../lib/webauthn'
import { FormDialog } from './shell'
import styles from './passkey-modal.module.scss'

const { Text } = Typography

/** 需要输入当前密码的操作 */
type Confirming = 'passkey' | 'password'

/**
 * 密码不对 / 尝试太频繁：显示在密码框下面（`密码不正确` 之类），返回 true。
 * 其它错误（网络、浏览器取消等）弹 Toast，返回 false。
 */
function reportConfirmError(error: unknown, action: string): boolean {
  if (error instanceof PasskeyApiError && (error.status === 400 || error.status === 429)) {
    return true
  }
  Toast.error(passkeyErrorMessage(error, action))
  return false
}

/**
 * 管理自己的通行密钥与密码（每人最多一把通行密钥）。后端保证：
 * - 账号始终留一种登录方式：没有通行密钥不能删密码，没有密码不能删通行密钥；
 * - 添加 / 删除通行密钥、删除密码都要输入当前密码（光有登录态不够）。
 * 按钮的显隐只是把这些规则提前告诉用户。
 */
export default function PasskeyModal({
  visible,
  me,
  onClose,
  onChanged,
}: {
  visible: boolean
  me: Me | undefined
  onClose: () => void
  /** 通行密钥或密码变动之后（已顺手刷新 `/v1/me`） */
  onChanged?: () => void
}) {
  const unsupported = passkeyUnsupportedReason()
  const hasPassword = me?.has_password === true
  const passkey = me?.passkey ?? null
  const [customName, setCustomName] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirming, setConfirming] = useState<Confirming | null>(null)
  const [password, setPassword] = useState('')
  const [confirmError, setConfirmError] = useState<string | null>(null)
  // 名字的默认值按浏览器与系统猜；弹窗只在客户端可见时渲染，这里直接读 navigator 即可
  const name = customName ?? (typeof navigator === 'undefined' ? '' : guessDeviceName())

  const changed = () => {
    revalidateMe()
    onChanged?.()
  }

  const resetConfirm = () => {
    setConfirming(null)
    setPassword('')
    setConfirmError(null)
    setCustomName(null)
  }

  const handleClose = () => {
    resetConfirm()
    onClose()
  }

  const add = async () => {
    setBusy(true)
    setConfirmError(null)
    try {
      const options = await callPasskeyApi<CreationChallenge>('POST', '/v1/me/passkey/options', {
        name: name.trim() || undefined,
        password,
      })
      const credential = (await navigator.credentials.create({
        publicKey: toCreationOptions(options),
      })) as PublicKeyCredential | null
      if (!credential) return
      // 名字在发挑战那一步已经交给后端并存进挑战里了，这里只要带回凭据
      await callPasskeyApi('POST', '/v1/me/passkey', {
        id: options.id,
        credential: serializeCreationCredential(credential),
      })
      Toast.success(`已添加通行密钥「${options.name}」，现在可以用它登录`)
      handleClose()
      changed()
    } catch (e) {
      if (reportConfirmError(e, '添加')) setConfirmError(passkeyErrorMessage(e, '添加'))
    } finally {
      setBusy(false)
    }
  }

  const removePasskey = async () => {
    setBusy(true)
    setConfirmError(null)
    try {
      await callPasskeyApi('DELETE', '/v1/me/passkey', { password })
      Toast.success('已删除通行密钥')
      handleClose()
      changed()
    } catch (e) {
      if (reportConfirmError(e, '删除')) setConfirmError(passkeyErrorMessage(e, '删除'))
    } finally {
      setBusy(false)
    }
  }

  const removePassword = async () => {
    setBusy(true)
    setConfirmError(null)
    try {
      await callPasskeyApi('DELETE', '/v1/me/password', { password })
      Toast.success('密码已删除，此后只用通行密钥登录；其它设备需要重新登录')
      resetConfirm()
      changed()
    } catch (e) {
      if (reportConfirmError(e, '删除')) setConfirmError(passkeyErrorMessage(e, '删除'))
    } finally {
      setBusy(false)
    }
  }

  /** 添加通行密钥 / 删除通行密钥 / 删除密码共用的「输入当前密码」块 */
  const confirmPassword = (action: () => void, okText: string, onCancel: () => void) => (
    <div className={styles.section}>
      <Input
        mode="password"
        placeholder="输入当前密码以确认"
        autoComplete="current-password"
        aria-label="当前密码"
        value={password}
        onChange={(value) => {
          setPassword(value)
          setConfirmError(null)
        }}
        onEnterPress={() => {
          if (password && !busy) action()
        }}
        style={{ width: '100%' }}
      />
      {confirmError && (
        <Text type="danger" size="small">
          {confirmError}
        </Text>
      )}
      <div className={styles.inline}>
        <Button theme="solid" type={confirming === 'password' ? 'danger' : 'primary'} loading={busy} disabled={!password} onClick={action}>
          {okText}
        </Button>
        <Button disabled={busy} onClick={onCancel}>
          取消
        </Button>
      </div>
    </div>
  )

  return (
    <FormDialog
      title="通行密钥"
      size="sm"
      visible={visible}
      onCancel={handleClose}
      cancelText="关闭"
      confirmLoading={busy}
    >
      {!me ? (
        <div className={styles.loading}>
          <Spin />
        </div>
      ) : (
        <div className={styles.body}>
          {unsupported && (
            <Banner
              type="warning"
              fullMode={false}
              closeIcon={null}
              description={`${unsupported}，无法在这里添加或使用通行密钥。`}
            />
          )}
          <dl className={styles.status}>
            <dt>密码</dt>
            <dd>
              {hasPassword ? (
                <Text type="success">已设置</Text>
              ) : (
                <Tag size="small" color="orange">
                  未设置 · 只用通行密钥
                </Tag>
              )}
            </dd>
            <dt>通行密钥</dt>
            <dd>
              {passkey ? (
                <>
                  <Text strong>{passkey.name}</Text>
                  <Text type="tertiary" size="small" className={styles.hint}>
                    登记于 {humDate(passkey.created_at)}
                    {passkey.last_used_at ? ` · 最近使用 ${timeAgo(passkey.last_used_at)}` : ''}
                  </Text>
                </>
              ) : (
                <Text type="tertiary">未添加</Text>
              )}
            </dd>
          </dl>

          {!passkey && !unsupported && (
            <div className={styles.section}>
              <div className={styles.inline}>
                <Input
                  value={name}
                  onChange={setCustomName}
                  maxLength={64}
                  placeholder="给这把通行密钥起个名字"
                  aria-label="通行密钥名称"
                  style={{ flex: 1 }}
                />
                <Button theme="solid" disabled={busy || confirming !== null} onClick={() => setConfirming('passkey')}>
                  添加通行密钥
                </Button>
              </div>
              <Text type="tertiary" size="small" className={styles.hint}>
                每个账号只能登记一把；通行密钥与访问地址绑定，换地址后要重新添加。
              </Text>
              {confirming === 'passkey' &&
                confirmPassword(add, '确认，开始添加', resetConfirm)}
              {confirming === 'passkey' && (
                <Text type="tertiary" size="small" className={styles.hint}>
                  为防止他人捡到已登录的浏览器就绑上自己的通行密钥，添加前要输入当前密码；之后浏览器会请你解锁设备、录入指纹或面容。
                </Text>
              )}
            </div>
          )}

          {passkey && (
            <div className={styles.section}>
              {!confirming && (
                <>
                  <Button
                    type="danger"
                    theme="light"
                    disabled={!hasPassword || busy}
                    onClick={() => setConfirming('passkey')}
                  >
                    删除通行密钥
                  </Button>
                  {!hasPassword && (
                    <Text type="tertiary" size="small" className={styles.hint}>
                      要删除通行密钥，必须先添加密码（账户菜单「设置密码」）。
                    </Text>
                  )}
                </>
              )}
              {confirming === 'passkey' && confirmPassword(removePasskey, '确认删除通行密钥', resetConfirm)}
            </div>
          )}

          {hasPassword && passkey && (
            <div className={styles.section}>
              {!confirming ? (
                <>
                  <Button type="danger" theme="light" disabled={busy} onClick={() => setConfirming('password')}>
                    删除密码
                  </Button>
                  <Text type="tertiary" size="small" className={styles.hint}>
                    删除后只能用通行密钥登录；之后想再删除通行密钥，必须先重新添加密码。
                  </Text>
                </>
              ) : confirming === 'password' ? (
                confirmPassword(removePassword, '确认删除密码', resetConfirm)
              ) : null}
            </div>
          )}
        </div>
      )}
    </FormDialog>
  )
}
