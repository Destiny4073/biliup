'use client'
import { useEffect, useRef, useState } from 'react'
import { Banner, Button, Form, Toast, Typography } from '@douyinfe/semi-ui'
import type { FormApi } from '@douyinfe/semi-ui/lib/es/form'
import { API_BASE, revalidateMe } from '../lib/api-streamer'
import { passkeyErrorMessage, verifyPasskeyIdentity } from '../lib/webauthn'
import { FormDialog } from './shell'

export const MIN_PASSWORD_LENGTH = 8

type Values = { old_password: string; new_password: string; confirm: string }

/** 一次通行密钥验证的结果；`attempt` 对不上说明是上一轮的旧结果 */
type Verification = { attempt: number; status: 'verified' | 'failed'; error?: string }

/**
 * 修改自己的密码。成功后当前浏览器保持登录，其它设备上的会话全部失效。
 * `hasPassword` 为 false（只用通行密钥登录的账号）时是「设置密码」：没有旧密码可核对，
 * 后端要求当前会话刚用通行密钥验证过身份（光有登录态不够，否则会话被盗就能借此接管账号），
 * 所以弹窗一打开就刷一次通行密钥，验证结果 5 分钟内有效。
 */
export default function ChangePasswordModal({
  visible,
  onClose,
  hasPassword = true,
}: {
  visible: boolean
  onClose: () => void
  /** 账号当前有没有密码；没有时隐藏「当前密码」并先刷通行密钥 */
  hasPassword?: boolean
}) {
  const api = useRef<FormApi<Values>>(undefined)
  const [saving, setSaving] = useState(false)
  // 第几轮验证：重新验证或重新打开弹窗都会 +1，旧结果自然作废
  const [attempt, setAttempt] = useState(0)
  const [verification, setVerification] = useState<Verification | null>(null)

  useEffect(() => {
    if (!visible || hasPassword) return
    let current = true
    verifyPasskeyIdentity().then(
      () => current && setVerification({ attempt, status: 'verified' }),
      (error) =>
        current && setVerification({ attempt, status: 'failed', error: passkeyErrorMessage(error, '验证') }),
    )
    return () => {
      current = false
    }
  }, [visible, hasPassword, attempt])

  const verified = !hasPassword && verification?.attempt === attempt && verification.status === 'verified'
  const verifyError =
    !hasPassword && verification?.attempt === attempt && verification.status === 'failed' ? verification.error : null

  const close = () => {
    setAttempt((n) => n + 1)
    onClose()
  }

  const save = async (newPassword: string, oldPassword?: string, isRetry = false) => {
    const res = await fetch(`${API_BASE}/v1/me/password`, {
      method: 'PUT',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ old_password: oldPassword ?? '', new_password: newPassword }),
    })
    if (res.status === 401) {
      window.location.assign('/login')
      return false
    }
    if (!res.ok) {
      const body = await res.json().catch(() => null)
      const message = body?.message || `修改失败（HTTP ${res.status}）`
      if (hasPassword && res.status === 400 && message === '当前密码不正确') {
        api.current?.setError('old_password', message)
        return false
      }
      // 验证过期了（隔了太久才点保存）：再刷一次通行密钥，最多自动重试一次
      if (!hasPassword && res.status === 403 && !isRetry) {
        try {
          await verifyPasskeyIdentity()
        } catch (error) {
          // 不换轮次：换了会立刻再弹一次浏览器验证
          setVerification({ attempt, status: 'failed', error: passkeyErrorMessage(error, '验证') })
          return false
        }
        setVerification({ attempt, status: 'verified' })
        return save(newPassword, undefined, true)
      }
      Toast.error(message)
      return false
    }
    return true
  }

  const submit = async () => {
    let values: Values
    try {
      values = (await api.current?.validate()) as Values
    } catch {
      return
    }
    setSaving(true)
    try {
      if (!(await save(values.new_password, hasPassword ? values.old_password : undefined))) return
      Toast.success(
        hasPassword ? '密码已修改，其它设备上的登录已失效' : '密码已设置，现在密码和通行密钥都可以登录',
      )
      // 无密码账号首次设密码后 has_password 会翻转，刷新缓存以免菜单仍显示「设置密码」
      revalidateMe()
      close()
    } catch {
      Toast.error('网络错误，请稍后重试')
    } finally {
      setSaving(false)
    }
  }

  return (
    <FormDialog
      title={hasPassword ? '修改密码' : '设置密码'}
      size="sm"
      visible={visible}
      onOk={submit}
      onCancel={close}
      okText="保存"
      okDisabled={!hasPassword && !verified}
      confirmLoading={saving}
    >
      <Form<Values> getFormApi={(formApi) => (api.current = formApi)} labelPosition="top">
        {!hasPassword && (
          <div style={{ marginBottom: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <Banner
              type={verified ? 'success' : verifyError ? 'warning' : 'info'}
              fullMode={false}
              closeIcon={null}
              description={
                verified
                  ? '已用通行密钥验证身份，现在可以设置新密码（验证 5 分钟内有效）。'
                  : verifyError
                    ? `${verifyError}。设置密码前必须先用通行密钥验证身份。`
                    : '正在用通行密钥验证身份，浏览器会请你解锁设备、录入指纹或面容…'
              }
            />
            {verifyError && (
              <Button size="small" onClick={() => setAttempt((n) => n + 1)}>
                重新验证
              </Button>
            )}
          </div>
        )}
        {hasPassword && (
          <Form.Input
            field="old_password"
            label="当前密码"
            mode="password"
            autoComplete="current-password"
            rules={[{ required: true, message: '请输入当前密码' }]}
          />
        )}
        <Form.Input
          field="new_password"
          label={hasPassword ? '新密码' : '密码'}
          mode="password"
          autoComplete="new-password"
          rules={[
            { required: true, message: '请输入新密码' },
            {
              validator: (_rule: unknown, value: string) =>
                new TextEncoder().encode(value ?? '').length >= MIN_PASSWORD_LENGTH,
              message: `至少 ${MIN_PASSWORD_LENGTH} 个字符`,
            },
          ]}
        />
        <Form.Input
          field="confirm"
          label="确认新密码"
          mode="password"
          autoComplete="new-password"
          rules={[
            { required: true, message: '请再次输入新密码' },
            {
              validator: (_rule: unknown, value: string) =>
                value === api.current?.getValue('new_password'),
              message: '两次输入不一致',
            },
          ]}
        />
      </Form>
      <Typography.Text type="tertiary" size="small">
        保存后当前浏览器保持登录，其它设备需要用新密码重新登录。
      </Typography.Text>
    </FormDialog>
  )
}
