/** 上传模板表单与接口字段之间的换算，新建 / 编辑 / Fleet 模板共用。 */

import { MAX_TAGS } from './publish'
export { MAX_TAGS, MAX_TAG_CHARS } from './publish'

export const CREATION_STATEMENT_NONE = -1
export const CREATION_STATEMENT_REPRINT = 'reprint'

export const CREATION_STATEMENT_OPTIONS = [
  { value: CREATION_STATEMENT_NONE, label: '内容无需标注' },
  { value: 1, label: '含AI生成内容' },
  { value: 2, label: '含虚构演绎内容' },
  { value: 3, label: '内容含营销信息' },
  { value: 4, label: '个人观点，仅供参考' },
  { value: CREATION_STATEMENT_REPRINT, label: '内容为转载' },
] as const

export function statementLabel(template: {
  copyright?: number | null
  creation_statement_id?: number | null
}): string {
  if (template.copyright === 2) return '内容为转载'
  const id = template.creation_statement_id ?? CREATION_STATEMENT_NONE
  return CREATION_STATEMENT_OPTIONS.find((item) => item.value === id)?.label ?? '内容无需标注'
}

/** 旧模板 uploader 值为 Noop（忽略大小写和首尾空格）时视为开启「不上传」 */
export function isNoUploadUploader(uploader: unknown): boolean {
  return typeof uploader === 'string' && uploader.trim().toLowerCase() === 'noop'
}

/** 新建模板时创作声明相关的表单默认值：默认「内容为转载」 */
export function templateFormDefaults() {
  return {
    no_upload: false,
    isDtime: false,
    isScheduled: false,
    dtime: null as number | null,
    schedule_day: 0,
    schedule_hour: 0,
    schedule_minute: 0,
    schedule_utc_offset: 480,
    copyright: 2,
    creation_statement_id: null as number | null,
    no_reprint: 0,
    watermark: false,
    recreate: false,
    space_hidden: false,
    human_type2: null as number | null,
    topic_id: null as number | null,
    topic_name: null as string | null,
    mission_id: null as number | null,
    season_id: null as number | null,
    season_name: null as string | null,
    no_disturbance: false,
  }
}

/** 已有模板（含老版本模板）→ 创作声明表单回显值 */
export function templateToFormValues(data: {
  uploader?: string | null
  copyright?: number | null
  creation_statement_id?: number | null
  watermark?: number | null
  recreate?: number | null
  space_hidden?: number | null
  human_type2?: number | null
  topic_id?: number | null
  topic_name?: string | null
  mission_id?: number | null
  season_id?: number | null
  season_name?: string | null
  no_disturbance?: number | null | boolean
  dtime?: number | null
  schedule_day?: number | null
  schedule_hour?: number | null
  schedule_minute?: number | null
  schedule_utc_offset?: number | null
}) {
  // 缺少版权类型的旧数据按默认「内容为转载」回显
  const copyright =
    data.copyright === 1 ? 1 : data.copyright === 3 ? 3 : 2
  const isScheduled = data.schedule_day != null
  return {
    // 旧版上传插件字段自动换算：Noop → 开；空值或其它值（含 bili_web/biliup-rs）→ 关
    no_upload: isNoUploadUploader(data.uploader),
    // 固定定时与延迟发布互斥；旧模板只有 dtime 时回显为延迟发布
    isScheduled,
    isDtime: !isScheduled && Boolean(data.dtime),
    schedule_day: data.schedule_day ?? 0,
    schedule_hour: data.schedule_hour ?? 0,
    schedule_minute: data.schedule_minute ?? 0,
    // 未设置时区偏移的老数据默认按 UTC+8 北京时间
    schedule_utc_offset: data.schedule_utc_offset ?? 480,
    copyright,
    // 转载由 copyright = 2 表达；其他情况保持原值，空值按内容无需标注处理
    creation_statement_id:
      copyright === 2 ? null : (data.creation_statement_id ?? null),
    no_reprint: copyright === 1 ? 1 : 0,
    // 老模板新字段为空时按 B 站默认值显示：水印关、空间隐藏关、允许二创关
    watermark: data.watermark === 1,
    recreate: data.recreate === 1,
    space_hidden: data.space_hidden === 1,
    human_type2: data.human_type2 ?? null,
    topic_id: data.topic_id ?? null,
    topic_name: data.topic_name ?? null,
    mission_id: data.mission_id ?? null,
    season_id: data.season_id ?? null,
    season_name: data.season_name ?? null,
    // 上传模板里存的是 0 / 1；Fleet 模板也可能是布尔值
    no_disturbance: data.no_disturbance === 1 || data.no_disturbance === true,
  }
}

/** 表单值 → 模板提交的创作声明相关字段（符合新版投稿页的存法） */
export function templateFormPayload(values: Record<string, any>) {
  const copyright =
    values.copyright === 1 ? 1 : values.copyright === 3 ? 3 : 2
  const isReprint = copyright === 2
  const rawStatement = values.creation_statement_id
  const statement =
    rawStatement === undefined || rawStatement === null || rawStatement === ''
      ? null
      : Number(rawStatement)
  const rawHuman = values.human_type2
  const humanType2 =
    rawHuman === undefined || rawHuman === null || rawHuman === '' ? null : Number(rawHuman)
  const rawTopic = values.topic_id
  const topicId =
    rawTopic === undefined || rawTopic === null || rawTopic === '' ? null : Number(rawTopic)
  const topicName = topicId == null ? null : (values.topic_name ?? null)
  const rawMission = values.mission_id
  const missionId =
    topicId == null
      ? null
      : rawMission === undefined || rawMission === null || rawMission === ''
        ? 0
        : Number(rawMission)
  const rawSeason = values.season_id
  const seasonNumber = Number(rawSeason)
  const seasonId =
    rawSeason === undefined ||
    rawSeason === null ||
    rawSeason === '' ||
    !Number.isFinite(seasonNumber)
      ? null
      : seasonNumber
  const seasonName = seasonId == null ? null : (values.season_name ?? null)
  // 只有选择了合集才提交「此稿件不生成更新推送」；清除合集后为 null（序列化时省略该键）
  const noDisturbance = seasonId == null ? null : values.no_disturbance ? 1 : 0
  const scheduled = Boolean(values.isScheduled)
  const delayed = !scheduled && Boolean(values.isDtime)
  const clampInt = (raw: unknown, fallback: number, min: number, max: number) => {
    const value = Number(raw)
    if (!Number.isFinite(value)) return fallback
    return Math.min(max, Math.max(min, Math.floor(value)))
  }
  return {
    // 「不上传」开关：开 → Noop；关 → 清空 uploader（非 Noop，正常上传）
    uploader: values.no_upload ? 'Noop' : null,
    // 定时发布 / 延迟发布互斥；定时优先
    dtime: delayed ? (values.dtime ?? null) : null,
    schedule_day: scheduled ? clampInt(values.schedule_day, 0, 0, 13) : null,
    schedule_hour: scheduled ? clampInt(values.schedule_hour, 0, 0, 23) : null,
    schedule_minute: scheduled ? clampInt(values.schedule_minute, 0, 0, 55) : null,
    schedule_utc_offset: scheduled ? clampInt(values.schedule_utc_offset, 480, -720, 840) : null,
    copyright,
    no_reprint: copyright === 1 ? 1 : 0,
    copyright_source: isReprint ? (values.copyright_source ?? '') : '',
    creation_statement_id: isReprint ? null : statement,
    watermark: values.watermark ? 1 : 0,
    recreate: values.recreate ? 1 : -1,
    space_hidden: values.space_hidden ? 1 : 2,
    human_type2: humanType2,
    topic_id: topicId,
    topic_name: topicName,
    mission_id: missionId,
    season_id: seasonId,
    season_name: seasonName,
    no_disturbance: noDisturbance,
  }
}

/** 选中话题时把同名标签移动到标签列表最前面；替换话题时移除旧话题标签 */
export function tagsAfterTopicSelected(
  tags: string[] | null | undefined,
  previousTopicName: string | null | undefined,
  topicName: string
): string[] {
  const rest = (tags ?? []).filter(
    (tag) => tag !== topicName && tag !== previousTopicName
  )
  const next = [topicName, ...rest]
  return next.length > MAX_TAGS ? next.slice(0, MAX_TAGS) : next
}

/** 清除话题 / 在标签位置叉掉话题标签时，同步移除该标签 */
export function tagsAfterTopicRemoved(
  tags: string[] | null | undefined,
  topicName: string | null | undefined
): string[] {
  if (!topicName) return tags ?? []
  return (tags ?? []).filter((tag) => tag !== topicName)
}
