'use client'
import React from 'react'
import { Button, Popconfirm, Tag, Tooltip, Typography } from '@douyinfe/semi-ui'
import { IconDeleteStroked, IconEdit2Stroked, IconSendStroked } from '@douyinfe/semi-icons'
import type { StudioEntity } from '@/app/lib/api-streamer'
import { statementLabel } from '@/app/lib/upload-template'
import styles from './template-card.module.scss'

const { Text } = Typography

/** 延迟投稿的秒数 → 「8小时」「1天2小时」「1天2小时30分钟」；没设置延迟返回 null */
export function formatDelay(dtime?: number | null): string | null {
  if (!dtime || dtime <= 0) return null
  const days = Math.floor(dtime / 86400)
  const hours = Math.floor((dtime % 86400) / 3600)
  // 向下取整，否则不是整分钟的 dtime 会被进位成「3小时60分钟」
  const minutes = Math.floor((dtime % 3600) / 60)
  const parts: string[] = []
  if (days > 0) parts.push(`${days}天`)
  if (hours > 0) parts.push(`${hours}小时`)
  if (minutes > 0 || parts.length === 0) parts.push(`${minutes}分钟`)
  return parts.join('')
}

function formatUtcOffset(minutes: number): string {
  const sign = minutes < 0 ? '-' : '+'
  const abs = Math.abs(minutes)
  const hours = Math.floor(abs / 60)
  const rest = abs % 60
  return `UTC${sign}${String(hours).padStart(2, '0')}:${String(rest).padStart(2, '0')}`
}

/** 固定定时：相对开播日期的天/时/分，返回卡片上的紧凑文案和悬浮提示 */
export function formatSchedule(
  day?: number | null,
  hour?: number | null,
  minute?: number | null,
  offset?: number | null
): { text: string; title: string } | null {
  if (day == null) return null
  const dayText = day === 0 ? '当天' : `第${day + 1}天`
  const hh = String(hour ?? 0).padStart(2, '0')
  const mm = String(minute ?? 0).padStart(2, '0')
  const offsetMinutes = offset ?? 480
  const time = `${dayText}${hh}:${mm}`
  const zone = formatUtcOffset(offsetMinutes)
  return {
    text: offsetMinutes === 480 ? time : `${time}(${zone})`,
    title: `定时发布：相对开播日期 ${dayText} ${hh}:${mm}（${zone}）`,
  }
}

/** 创作声明 / 授权声明的简短展示 */
function statementCardLabel(template: StudioEntity): string {
  const statement = statementLabel(template)
  if (template.copyright === 1) return `自制·${statement}`
  if (template.copyright === 2) return '转载'
  return statement
}

export interface TemplateCardProps {
  template: StudioEntity
  /**
   * 投稿账号显示名（由 user_cookie 换成 B 站昵称）。拿不到就显示「—」：
   * user_cookie 是 biliup 所在机器上的凭据文件路径，不能回落到它
   */
  account?: string | null
  /** 分区名（tid → 「网络游戏」）；拉不到分区树时为空，只显示 tid */
  tidName?: string
  /** 新版分区名（human_type2 → 名称）；拉不到时为空，只显示 human_type2 */
  humanType2Name?: string
  /** 分区悬浮提示：完整路径「游戏 / 网络游戏」 */
  tidHint?: string
  canSubmit: boolean
  canEdit: boolean
  /** 控制面 / 本机 Fleet 下发的模板：只读，改删在后端返回 409 */
  managed?: boolean
  managedHint?: string
  /** 一主一备配对里的模板：改动两台同步，不能在这里删除 */
  pairLabel?: string
  pairHint?: string
  deleteHint?: string
  onSend: () => void
  onEdit: () => void
  onDelete: () => Promise<void> | void
}

/**
 * 投稿模板卡片：名称 + 标题模板 + 账号 / 创作声明 / 分区 / 定时 + 标签，底部是投稿、编辑、删除。
 * 与「节点管理」的模板卡片、直播间卡片共用同一套卡片语言（圆角、描边、hover 抬升、底栏操作）。
 * 名称最多两行，不再被右侧按钮挤成两个字。
 */
export default function TemplateCard({
  template,
  account,
  tidName,
  humanType2Name,
  tidHint,
  canSubmit,
  canEdit,
  managed,
  managedHint,
  pairLabel,
  pairHint,
  deleteHint,
  onSend,
  onEdit,
  onDelete,
}: TemplateCardProps) {
  const schedule = formatSchedule(
    template.schedule_day,
    template.schedule_hour,
    template.schedule_minute,
    template.schedule_utc_offset
  )
  const delay = schedule ? null : formatDelay(template.dtime)
  const tags = template.tags ?? []
  const accountText = account || '—'
  const title = template.title?.trim()
  const humanType2 = template.human_type2 ?? null
  const deleteDisabled = !!managed || !!pairLabel

  return (
    <article className={styles.card} aria-label={`投稿模板 ${template.template_name}`}>
      <header className={styles.head}>
        <Text strong className={styles.name} title={template.template_name}>
          {template.template_name}
        </Text>
        {managed ? (
          <Tooltip content={managedHint}>
            <Tag size="small" color="violet" className={styles.badge}>
              托管
            </Tag>
          </Tooltip>
        ) : null}
        {pairLabel ? (
          <Tooltip content={pairHint}>
            <Tag size="small" color="green" className={styles.badge}>
              {pairLabel}
            </Tag>
          </Tooltip>
        ) : null}
      </header>

      <div className={styles.titleRow} title={title || undefined}>
        <span className={styles.label}>标题</span>
        {title ? (
          <span className={styles.titleText}>{title}</span>
        ) : (
          <span className={styles.muted}>未设置标题模板</span>
        )}
      </div>

      <div className={styles.meta}>
        <span className={styles.metaItem} title={`投稿账号：${accountText}`}>
          <span className={styles.label}>账号</span>
          <span className={styles.metaValue}>{accountText}</span>
        </span>
        <span className={styles.metaItem} title="创作声明">
          <span className={styles.label}>创作声明</span>
          <span className={styles.metaValue}>{statementCardLabel(template)}</span>
        </span>
        <span className={styles.metaItem} title={tidHint ?? '投稿分区 tid'}>
          <span className={styles.label}>分区</span>
          <span className={styles.metaValue}>
            {humanType2 != null ? humanType2 : (template.tid ?? '—')}
            {humanType2 != null
              ? humanType2Name
                ? `(${humanType2Name})`
                : null
              : tidName
                ? `(${tidName})`
                : null}
          </span>
        </span>
        {schedule ? (
          <span className={styles.metaItem} title={schedule.title}>
            <span className={styles.label}>定时</span>
            <span className={styles.metaValue}>{schedule.text}</span>
          </span>
        ) : null}
        {delay ? (
          <span className={styles.metaItem} title="录完后再等这么久投稿">
            <span className={styles.label}>延迟</span>
            <span className={styles.metaValue}>{delay}</span>
          </span>
        ) : null}
      </div>

      {tags.length > 0 ? (
        <div className={styles.tags} title={tags.join('、')}>
          {tags.slice(0, 4).map((tag) => (
            <span key={tag} className={styles.chip}>
              #{tag}
            </span>
          ))}
          {tags.length > 4 ? <span className={styles.chip}>+{tags.length - 4}</span> : null}
        </div>
      ) : null}

      {canSubmit || canEdit ? (
        <footer className={styles.foot}>
          {canSubmit ? (
            <Button
              size="small"
              theme="borderless"
              type="primary"
              icon={<IconSendStroked />}
              onClick={onSend}
            >
              投稿
            </Button>
          ) : null}
          {canEdit ? (
            <Button
              size="small"
              theme="borderless"
              icon={<IconEdit2Stroked />}
              disabled={managed}
              title={managed ? managedHint : '编辑模板'}
              onClick={onEdit}
            >
              编辑
            </Button>
          ) : null}
          {canEdit ? (
            <Popconfirm
              title="确定是否要删除？"
              content="此操作将不可逆"
              margin={50}
              disabled={deleteDisabled}
              onConfirm={() => onDelete()}
            >
              <Button
                size="small"
                theme="borderless"
                type="danger"
                icon={<IconDeleteStroked />}
                disabled={deleteDisabled}
                title={managed ? managedHint : pairLabel ? deleteHint : '删除模板'}
              >
                删除
              </Button>
            </Popconfirm>
          ) : null}
        </footer>
      ) : null}
    </article>
  )
}
