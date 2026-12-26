'use client'

import React, { useEffect, useRef, useState } from 'react'
import { Button, Input, Toast, useFormApi, useFormState } from '@douyinfe/semi-ui'
import { IconDelete, IconEdit, IconLive, IconUpload } from '@douyinfe/semi-icons'
import { API_BASE } from '@/app/lib/api-streamer'
import styles from './template-cover-field.module.scss'

/** 模板封面选择「直播间封面」时 cover_path 中保存的保留值 */
export const LIVE_COVER_MARKER = '@live'
/** 表单里的临时字段：选中图片后先记下待上传标记，提交模板时才真正上传 */
const PENDING_FIELD = '_cover_pending'

const COVER_TYPES = ['image/jpeg', 'image/png', 'image/webp']
const MAX_COVER_BYTES = 5 * 1024 * 1024
const UPLOADED_PATTERN = /^cover\/(?:fleet-)?tpl-\d+\.(jpg|png)$/i

/** 选中后暂存在浏览器里的封面文件：表单只存 token，等保存模板时再上传到服务端 */
const pendingCoverFiles = new Map<string, File>()

function createPendingToken(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`
}

/** 随保存模板请求一起提交的封面图片（base64），服务端拿到模板 id 后写盘命名 */
export interface TemplateCoverUpload {
  data: string
}

function readFileBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onerror = () => reject(reader.error ?? new Error('读取图片失败'))
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : ''
      const comma = result.indexOf(',')
      if (comma < 0) {
        reject(new Error('读取图片失败'))
        return
      }
      resolve(result.slice(comma + 1))
    }
    reader.readAsDataURL(file)
  })
}

/**
 * 保存模板前调用：把暂存在浏览器里的封面读成 base64，放进保存模板请求的 `cover_upload`
 * 字段一起提交；保存失败时不要清理，便于重试。没有待上传文件时返回 null。
 */
export async function preparePendingTemplateCover(
  values: Record<string, any> | undefined,
): Promise<TemplateCoverUpload | null> {
  const token =
    typeof values?.[PENDING_FIELD] === 'string' ? (values[PENDING_FIELD] as string) : ''
  if (!token) return null
  const file = pendingCoverFiles.get(token)
  if (!file) return null
  return { data: await readFileBase64(file) }
}

/** 模板保存成功后调用：清掉表单里的待上传标记，组件卸载/切换时释放本地预览地址 */
export function finishPendingTemplateCover(
  formApi: { setValue: (field: string, value: any) => void } | undefined,
  values: Record<string, any> | undefined,
) {
  const token =
    typeof values?.[PENDING_FIELD] === 'string' ? (values[PENDING_FIELD] as string) : ''
  if (token) pendingCoverFiles.delete(token)
  formApi?.setValue(PENDING_FIELD, '')
}

function coverPathOf(values: Record<string, any> | undefined): string {
  const raw = values?.cover_path
  return typeof raw === 'string' ? raw.trim() : ''
}

// 模板封面按模板 id 命名，换图时同名文件会被覆盖，加时间戳避免浏览器复用旧图缓存
const PREVIEW_VERSION = Date.now()

function previewUrlOf(
  path: string,
  templateId: number,
  scope: 'local' | 'fleet',
): string | null {
  if (!UPLOADED_PATTERN.test(path)) return null
  const base = scope === 'fleet' ? 'fleet/templates' : 'upload/streamers'
  return `${API_BASE}/v1/${base}/${templateId}/cover?v=${PREVIEW_VERSION}`
}

function summaryOf(path: string): string {
  if (!path) return '不设置（由 B 站随机生成）'
  if (path === LIVE_COVER_MARKER) return '开播时的直播间封面'
  if (UPLOADED_PATTERN.test(path)) return `上传的图片 ${path.slice('cover/'.length)}`
  return `自定义路径 ${path}`
}

type PendingCover = { token: string; url: string; name: string }

/** 投稿模板的封面选择：不设置 / 上传图片 / 直播间封面 / 自定义路径 */
export default function TemplateCoverField({
  templateScope = 'local',
}: {
  templateScope?: 'local' | 'fleet'
}) {
  const formApi = useFormApi()
  const { values } = useFormState()
  const coverPath = coverPathOf(values)
  const templateId =
    typeof values?.id === 'number' && Number.isInteger(values.id) && values.id > 0
      ? values.id
      : null
  const pendingToken =
    typeof values?.[PENDING_FIELD] === 'string' ? (values[PENDING_FIELD] as string) : ''
  const [pending, setPending] = useState<PendingCover | null>(null)
  const activePending = pending && pending.token === pendingToken ? pending : null
  const isPending = activePending !== null
  const isLive = !isPending && coverPath === LIVE_COVER_MARKER
  const isUploaded = !isPending && !isLive && UPLOADED_PATTERN.test(coverPath)
  const previewUrl = activePending
    ? activePending.url
    : isUploaded && templateId !== null
      ? previewUrlOf(coverPath, templateId, templateScope)
      : null
  const [pathOpen, setPathOpen] = useState(false)
  const [pathDraft, setPathDraft] = useState('')
  const [pathError, setPathError] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  // 表单里的待上传标记被外部清掉（提交上传成功或切换模式）后，释放本地预览地址
  useEffect(() => {
    if (!pending || pending.token === pendingToken) return
    URL.revokeObjectURL(pending.url)
    pendingCoverFiles.delete(pending.token)
    setPending(null)
  }, [pending, pendingToken])

  // 未保存就离开页面时，释放本地文件和预览地址
  useEffect(
    () => () => {
      if (!pending) return
      URL.revokeObjectURL(pending.url)
      pendingCoverFiles.delete(pending.token)
    },
    [pending],
  )

  const clearPending = () => {
    if (pending) {
      URL.revokeObjectURL(pending.url)
      pendingCoverFiles.delete(pending.token)
      setPending(null)
    }
    formApi.setValue(PENDING_FIELD, '')
  }

  const setCover = (value: string) => {
    clearPending()
    formApi.setValue('cover_path', value)
    setPathError('')
  }

  const closePathPanel = () => {
    setPathOpen(false)
    setPathError('')
  }

  const pickFile = (file: File | undefined) => {
    if (!file) return
    if (!COVER_TYPES.includes(file.type)) {
      Toast.error({ content: '只支持 JPEG、PNG、WebP 图片', duration: 4 })
      return
    }
    if (file.size > MAX_COVER_BYTES) {
      Toast.error({ content: '封面图片最大 5 MB，压缩或裁小一点再上传', duration: 4 })
      return
    }
    if (pending) {
      URL.revokeObjectURL(pending.url)
      pendingCoverFiles.delete(pending.token)
    }
    closePathPanel()
    const token = createPendingToken()
    pendingCoverFiles.set(token, file)
    setPending({ token, url: URL.createObjectURL(file), name: file.name })
    formApi.setValue(PENDING_FIELD, token)
  }

  const openPathPanel = () => {
    setPathDraft(isLive ? '' : coverPath)
    setPathOpen(true)
    setPathError('')
  }

  const applyPath = () => {
    const value = pathDraft.trim()
    if (!value) {
      setPathError('请填写封面文件路径')
      return
    }
    if (value === LIVE_COVER_MARKER) {
      setPathError('这个值是保留值，使用左侧「直播间封面」按钮')
      return
    }
    setCover(value)
    closePathPanel()
  }

  return (
    <div className={styles.coverField} data-template-cover="">
      <div className={styles.summary}>
        {isPending
          ? `待上传的图片 ${activePending?.name ?? ''}（保存模板时上传）`
          : `现在：${summaryOf(coverPath)}`}
      </div>
      <div className={styles.coverRow}>
        <div
          className={styles.coverBox}
          data-cover-source={
            isPending ? 'upload' : isLive ? 'live' : isUploaded ? 'upload' : coverPath ? 'path' : 'none'
          }
        >
          {previewUrl ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img src={previewUrl} alt="模板封面预览" />
          ) : isLive ? (
            <span className={styles.placeholder}>
              <IconLive size="large" />
              开播时的直播间封面
            </span>
          ) : coverPath ? (
            <span className={styles.placeholder}>
              <IconEdit size="large" />
              自定义路径
            </span>
          ) : (
            <span className={styles.placeholder}>B 站随机封面</span>
          )}
        </div>
        <div className={styles.coverActions}>
          <Button
            size="small"
            icon={<IconUpload />}
            type={isPending || isUploaded ? 'primary' : 'tertiary'}
            onClick={() => fileRef.current?.click()}
          >
            上传图片
          </Button>
          <Button
            size="small"
            icon={<IconLive />}
            type={isLive ? 'primary' : 'tertiary'}
            onClick={() => {
              setCover(LIVE_COVER_MARKER)
              closePathPanel()
            }}
          >
            直播间封面
          </Button>
          <Button
            size="small"
            icon={<IconEdit />}
            type={!isLive && !isUploaded && !isPending && coverPath ? 'primary' : 'tertiary'}
            onClick={pathOpen ? closePathPanel : openPathPanel}
          >
            自定义路径
          </Button>
          {coverPath || isPending ? (
            <Button
              size="small"
              theme="borderless"
              type="tertiary"
              icon={<IconDelete />}
              onClick={() => {
                setCover('')
                closePathPanel()
              }}
            >
              改回随机封面
            </Button>
          ) : null}
          <input
            ref={fileRef}
            type="file"
            accept={COVER_TYPES.join(',')}
            hidden
            data-cover-file=""
            onChange={e => {
              const file = e.target.files?.[0]
              e.target.value = ''
              pickFile(file)
            }}
          />
        </div>
      </div>
      {pathOpen ? (
        <div className={styles.pathPanel}>
          <div className={styles.pathRow}>
            <Input
              style={{ flex: '1 1 260px', minWidth: 0 }}
              value={pathDraft}
              onChange={setPathDraft}
              placeholder="cover/up.jpg"
              onEnterPress={applyPath}
            />
            <Button size="small" type="primary" onClick={applyPath}>
              应用
            </Button>
            <Button size="small" theme="borderless" type="tertiary" onClick={closePathPanel}>
              取消
            </Button>
          </div>
          {pathError ? (
            <span className={styles.error}>{pathError}</span>
          ) : (
            <span className={styles.hint}>
              服务器上的本地封面路径，例如 cover/up.jpg；也可以直接点「上传图片」保存到 cover/ 目录
            </span>
          )}
        </div>
      ) : (
        <div className={styles.hint}>
          {isLive
            ? '开播时自动下载直播间封面，取不到时由 B 站随机生成'
            : isPending
              ? '已暂存在浏览器，保存模板时再上传到 cover/ 目录'
              : '支持 JPEG / PNG / WebP，最大 5 MB；不设置时由 B 站随机生成'}
        </div>
      )}
    </div>
  )
}
