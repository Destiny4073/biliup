import React, { useMemo, useState, useRef } from 'react'
import { FormFCChild } from '@douyinfe/semi-ui/lib/es/form'
import {
  IconChevronDown,
  IconChevronUp,
  IconHash,
  IconMinusCircle,
  IconPlusCircle,
} from '@douyinfe/semi-icons'
import {
  Avatar,
  Button,
  Collapsible,
  Form,
  InputGroup,
  Space,
  Typography,
  ArrayField,
  Notification,
  ScrollList,
  ScrollItem,
  Tag,
  Tooltip,
  // TextArea,
  useFormState,
} from '@douyinfe/semi-ui'
import { BiliType, StudioEntity } from '../lib/api-streamer'
import { MAX_TAG_CHARS, MAX_TAGS } from '../lib/upload-template'
import { useBiliUsers, useHumanType2List, useTypeTree } from '../lib/use-streamers'
import CreationStatementField from './CreationStatementField'
import SeasonSelectField from './SeasonSelectField'
import TemplateCoverField from './TemplateCoverField'
import TopicSelectField from './TopicSelectField'
import styles from './template-fields.module.scss'
import { errorMessage } from '../lib/use-fleet'

/** 切换手动投稿模板时清空上次勾选的文件列表，避免跨模板误投重复录像 */
export function nextTemplateDialogSelection(
  previousTemplateId: number | undefined,
  nextTemplateId: number,
  previousSelection: (string | number)[],
): (string | number)[] {
  if (previousTemplateId !== nextTemplateId) {
    return []
  }
  return previousSelection
}

/** 删除投稿模板并捕获 409 等服务端错误弹出提示，避免未捕获 Promise 拒绝 */
export async function deleteTemplateSafely(
  deleteFn: (id: number) => Promise<unknown>,
  id: number,
  handlers?: {
    onSuccess?: () => void
    onError?: (message: string) => void
  },
): Promise<boolean> {
  try {
    await deleteFn(id)
    handlers?.onSuccess?.()
    return true
  } catch (e: unknown) {
    const message = errorMessage(e) || '删除模板失败，请稍后重试'
    handlers?.onError?.(message)
    return false
  }
}

/** 校验并解析编辑页的 `?id=` 查询参数；缺失或非正整数时返回 null */
export function parseTemplateEditId(rawId: string | null): number | null {
  if (rawId === null || !rawId.trim()) return null
  const parsed = Number(rawId)
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null
}

/** 分区树不可用（无可用 B 站账号 / 接口报错）或旧 tid 已不在分区树中时，降级为直接填写数字 tid */
export function resolveTemplateTidField(
  tid: number | null | undefined,
  typeTree: { value: number; children?: BiliType[] }[] | undefined,
): { plainTid: boolean; tidValue: number | [number, number] | undefined; missingParent: boolean } {
  if (!typeTree || typeTree.length === 0) {
    return { plainTid: true, tidValue: tid ?? undefined, missingParent: false }
  }
  if (tid === null || tid === undefined) {
    return { plainTid: false, tidValue: undefined, missingParent: false }
  }
  const parent = typeTree.find((tt) => tt.children?.some((ct) => ct.id === tid))?.value
  if (parent === undefined) {
    return { plainTid: true, tidValue: tid, missingParent: true }
  }
  return { plainTid: false, tidValue: [parent, tid], missingParent: false }
}

/** 新版分区列表不可用或已填 human_type2 不在最新列表中时，降级为直接填写数字 */
export function resolveTemplateHumanType2Field(
  humanType2: number | null | undefined,
  list: { id: number; name: string }[] | undefined,
): { plainHumanType2: boolean; humanType2Value: number | undefined; missingHumanType2: boolean } {
  if (!list || list.length === 0) {
    return { plainHumanType2: true, humanType2Value: humanType2 ?? undefined, missingHumanType2: false }
  }
  if (humanType2 === null || humanType2 === undefined) {
    return { plainHumanType2: false, humanType2Value: undefined, missingHumanType2: false }
  }
  if (!list.some((item) => item.id === humanType2)) {
    return { plainHumanType2: true, humanType2Value: humanType2, missingHumanType2: true }
  }
  return { plainHumanType2: false, humanType2Value: humanType2, missingHumanType2: false }
}

/** 从 Cascader `[parent, child]` 或 plainTid 数字输入中统一提取二级分区 tid */
export function extractTidFromFormValue(tidFieldValue: unknown): number {
  return Array.isArray(tidFieldValue) ? Number(tidFieldValue[1]) : Number(tidFieldValue)
}

/** 延迟发布的最短时间：5 分钟 */
const MIN_DELAY_SECONDS = 5 * 60
/** 延迟发布最多可选 14 天 23 小时 55 分钟（小于 15 天上限） */
const MAX_DELAY_DAYS = 14
const MAX_DELAY_TOTAL_HOURS = 24 * 15

/** 把已保存的延迟发布 dtime(秒)换算成滚轮的「天 / 小时 / 分钟」；没有或不在可选范围内时用默认的 5 分钟 */
export function delayFromDtime(dtime: unknown): { days: number; hours: number; minutes: number } {
  if (typeof dtime === 'number' && Number.isFinite(dtime) && dtime > 0) {
    const totalHours = Math.floor(dtime / 3600)
    const minutes = Math.floor((dtime % 3600) / 60)
    if (dtime >= MIN_DELAY_SECONDS && totalHours < MAX_DELAY_TOTAL_HOURS) {
      return {
        days: Math.floor(totalHours / 24),
        hours: totalHours % 24,
        minutes: Math.floor(minutes / 5) * 5,
      }
    }
  }
  return { days: 0, hours: 0, minutes: 5 }
}

/** 延迟时间的完整展示，与滚轮列保持同一套写法 */
function formatDelayDuration(days: number, hours: number, minutes: number): string {
  const parts: string[] = []
  if (days > 0) parts.push(`${days}天`)
  if (hours > 0) parts.push(`${hours}小时`)
  if (minutes > 0 || parts.length === 0) parts.push(`${minutes}分钟`)
  return parts.join('')
}

/** 定时发布：相对直播场次开播日期最多选到第 14 天（偏移 0..13） */
const MAX_SCHEDULE_DAY_OFFSET = 13

/** 定时发布的展示：当天 0时5分 / 第2天 15时30分 */
function formatScheduleDuration(day: number, hour: number, minute: number): string {
  const dayText = day === 0 ? '当天' : `第${day + 1}天`
  return `${dayText} ${hour}时${minute}分`
}

function boundedInt(value: unknown, min: number, max: number): number {
  const number = Number(value)
  if (!Number.isFinite(number)) return min
  return Math.min(max, Math.max(min, Math.floor(number)))
}

/** 常用时区/首都时区对应的真实 UTC 偏移（分钟）；缺省用 UTC+08:00，冷门的 UTC+08:45 等不列入 */
const SCHEDULE_UTC_OFFSET_VALUES = [
  -600, -540, -480, -420, -360, -300, -240, -180,
  0,
  60, 120, 180, 210, 240, 300, 330, 360, 420, 480, 540, 570, 600, 720,
]

function formatUtcOffset(minutes: number): string {
  const sign = minutes < 0 ? '-' : '+'
  const abs = Math.abs(minutes)
  const hours = Math.floor(abs / 60)
  const rest = abs % 60
  return `UTC${sign}${String(hours).padStart(2, '0')}:${String(rest).padStart(2, '0')}`
}

const SCHEDULE_UTC_OFFSETS = SCHEDULE_UTC_OFFSET_VALUES.map(value => ({
  value,
  text: formatUtcOffset(value),
}))

function normalizeScheduleOffset(value: unknown): number {
  if (value === null || value === undefined || value === '') return 480
  const number = Number(value)
  if (!Number.isFinite(number)) return 480
  if (SCHEDULE_UTC_OFFSET_VALUES.includes(number)) return number
  // 兼容曾经保存过的非真实时区（例如 UTC+08:30）：落到最近的真实时区偏移
  return SCHEDULE_UTC_OFFSET_VALUES.reduce(
    (best, candidate) =>
      Math.abs(candidate - number) < Math.abs(best - number) ? candidate : best,
    480
  )
}

export function dtimeFromDelay(days: number, hours: number, minutes: number): number {
  return days * 86400 + hours * 3600 + minutes * 60
}

/** 滚轮改动天、小时或分钟时立即换算新的 dtime 秒数，无需额外点击内部小「确认」按钮才写入表单 */
export function applyDtimeWheelChange(
  current: { days: number; hours: number; minutes: number },
  patch: { days?: number; hours?: number; minutes?: number },
): { days: number; hours: number; minutes: number; dtime: number } {
  const days = patch.days ?? current.days
  const hours = patch.hours ?? current.hours
  const minutes = patch.minutes ?? current.minutes
  return { days, hours, minutes, dtime: dtimeFromDelay(days, hours, minutes) }
}

type TemplateFieldsProps = FormFCChild<StudioEntity & { isDtime: boolean; isScheduled: boolean }> & {
  /** 替换「投稿账号」一栏（Fleet 控制面按节点上报的 mid 选账号，而不是本机的凭据文件） */
  accountField?: React.ReactNode
  /** 分区树拉不到时（本机没有 B 站账号）改为直接填分区 ID，值是数字而不是 [父, 子] */
  plainTid?: boolean
  /** 新版分区列表拉不到或快照中的 human_type2 不在列表时改为直接填新版分区 ID */
  plainHumanType2?: boolean
  /** 是否允许请求分区树和新版分区列表；没有可用账号时传 false，避免必然失败的请求反复重试 */
  partitionEnabled?: boolean
  /** 模板类型：Fleet 控制面模板的封面预览走 /v1/fleet/templates/{id}/cover */
  templateScope?: 'local' | 'fleet'
}

const TemplateFields: React.FC<TemplateFieldsProps> = ({
  formState,
  formApi,
  values,
  accountField,
  plainTid,
  plainHumanType2,
  partitionEnabled = true,
  templateScope = 'local',
}) => {
  const {
    Section,
    Input,
    DatePicker,
    TimePicker,
    Select,
    Switch,
    InputNumber,
    Checkbox,
    CheckboxGroup,
    Cascader,
    TagInput,
    TextArea,
  } = Form
  const { Text, Paragraph } = Typography
  const { typeTree, isError, isLoading } = useTypeTree(partitionEnabled)
  const { humanType2List } = useHumanType2List(partitionEnabled)
  const resolvedHumanType2 = resolveTemplateHumanType2Field(
    values?.human_type2,
    humanType2List,
  )
  const showPlainHumanType2 = plainHumanType2 ?? resolvedHumanType2.plainHumanType2
  const humanType2Options = useMemo(() => {
    const options = humanType2List.map((type) => ({ value: type.id, label: type.name }))
    const current = values?.human_type2
    if (current != null && !options.some((option) => option.value === current)) {
      options.unshift({ value: current, label: `分区 ${current}` })
    }
    return options
  }, [humanType2List, values?.human_type2])
  const treeData = typeTree?.map((type: BiliType) => {
    return {
      ...type,
      children: type.children.map(cType => {
        return {
          label: (
            <>
              {cType.name}{' '}
              <Text type="quaternary" size="small">
                {cType.desc}
              </Text>
            </>
          ),
          value: cType.id,
        }
      }),
    }
  })
  const collapsed = (
    <>
      <Switch field="watermark" label="添加水印" />
      <Switch field="is_only_self" label="仅自己可见" />
      <Switch field="recreate" label="允许二创" />
      <CheckboxGroup
        field="sound"
        options={[
          { label: '杜比音效', value: 'dolby' },
          { label: 'Hi-Res无损音质', value: 'hires' },
        ]}
        direction="horizontal"
        label="音效设置"
      />
      <CheckboxGroup
        field="interaction"
        options={[
          { label: '关闭弹幕', value: 'up_close_danmu' },
          { label: '关闭评论', value: 'up_close_reply' },
          { label: '开启精选评论', value: 'up_selection_reply' },
        ]}
        direction="horizontal"
        label="互动设置"
      />
      <Input field="dynamic" label="粉丝动态" style={{ width: '100%', maxWidth: 464 }} maxLength={233} />
      <Switch field="space_hidden" label="在个人空间-投稿中隐藏" />
      <TextArea
          style={{ width: '100%', maxWidth: 560 }}
          field="extra_fields"
          label="额外字段"
          placeholder="Json格式，示例：{key: 'value'}"
          autosize={{ minRows: 1 }}
          showClear
          rules={[
            {
              validator: (rule, value) => {
                if (!value) return true;
                try {
                  JSON.parse(value);
                  return true;
                } catch (e) {
                  return false;
                }
              },
              message: '请输入正确的Json格式文本',
            }
          ]}
        />
      <Switch field="no_upload" label="不上传（Noop）" />
      <ArrayField field="credits">
        {({ add, arrayFields }) => (
          <Form.Section text="简介@替换">
            <div className="semi-form-field-extra" style={{ fontSize: '14px' }}>
              如需在简介中@别人，请使用此项。示例：
              <br />
              简介：{'\u007B'}streamer{'\u007D'}主播直播间地址：{'\u007B'}url{'\u007D'} 【@credit】
              <br />
              其中的&quot;@credits&quot;会依次替换为下面输入的@
            </div>
            <Button icon={<IconPlusCircle />} onClick={() => add()} theme="light">
              添加行
            </Button>
            {arrayFields.map(({ field, key, remove }, i) => (
              <div key={key} style={{ width: '100%', display: 'flex' }}>
                <InputGroup>
                  <Input field={`${field}.username`} label="需要@的用户名" placeholder="username" />
                  <Input field={`${field}.uid`} label="需要@的uid" placeholder="uid" />
                </InputGroup>
                <Button
                  type="danger"
                  theme="borderless"
                  icon={<IconMinusCircle />}
                  onClick={remove}
                  style={{ margin: 12 }}
                />
              </div>
            ))}
          </Form.Section>
        )}
      </ArrayField>
    </>
  )
  const [isOpen, setOpen] = useState(false)
  const [titleTimeHintOpen, setTitleTimeHintOpen] = useState(false)
  const { biliUsers } = useBiliUsers()
  const list = biliUsers?.map(item => {
    return {
      value: item.value,
      label: (
        <span style={{ display: 'flex', alignItems: 'center' }}>
          <Avatar
            size="extra-small"
            src={item.face}
            imgAttr={{ referrerPolicy: 'no-referrer' }}
            style={{ flexShrink: 0 }}
          />
          <span style={{ marginLeft: 8 }}>{item.name}</span>
        </span>
      ),
    }
  })
  const currentAccount = formApi.getValue('user_cookie')
  const accountOptions =
    currentAccount === 'account:current'
      ? [{ value: currentAccount, label: '保留当前账号' }, ...(list ?? [])]
      : list
  const toggle = () => {
    setOpen(!isOpen)
    formApi.scrollToField('isDtime')
  }
  const scrollStyle = {
    border: 'unset',
    boxShadow: 'unset',
    width: 300,
    height: 300,
  }
  const allowedDaysList = new Array(MAX_DELAY_DAYS + 1).fill(0).map((_, i) => ({
    value: i,
    text: `${i}天`,
  }))
  const allowedHoursList = new Array(24).fill(0).map((_, i) => ({
    value: i,
    text: `${i}小时`,
  }))
  // 滚轮的初始选中值取自表单里已有的 dtime(编辑模板时)。Semi Form 在构造时就把 initValues 放进
  // store,首次渲染即可读到,直接作为 useState 初始值,不必挂载后在 effect 里再 setState 一轮
  const initialDelay = delayFromDtime(formApi.getValue('dtime'))
  const [selectedDays, setSelectedDays] = useState(() => initialDelay.days)
  const [selectedHours, setSelectedHours] = useState(() => initialDelay.hours)
  const [selectedMinutes, setSelectedMinutes] = useState(() => initialDelay.minutes)
  // 最少延迟 5 分钟：天和小时都为 0 时，0 分钟不可选
  const allowedMinutesList = new Array(60 / 5).fill(0).map((_, i) => {
    const value = i * 5
    return {
      value,
      text: `${value}分钟`,
      disabled: selectedDays === 0 && selectedHours === 0 && value < 5,
    }
  })
  const allowedScheduleDays = new Array(MAX_SCHEDULE_DAY_OFFSET + 1).fill(0).map((_, i) => ({
    value: i,
    text: i === 0 ? '当天' : `第${i + 1}天`,
  }))
  const allowedScheduleHours = new Array(24).fill(0).map((_, i) => ({
    value: i,
    text: `${i}时`,
  }))
  const allowedScheduleMinutes = new Array(60 / 5).fill(0).map((_, i) => ({
    value: i * 5,
    text: `${i * 5}分`,
  }))
  const [scheduleUtcOffset, setScheduleUtcOffset] = useState(() =>
    normalizeScheduleOffset(formApi.getValue('schedule_utc_offset'))
  )
  const [scheduleDay, setScheduleDay] = useState(() =>
    boundedInt(formApi.getValue('schedule_day'), 0, MAX_SCHEDULE_DAY_OFFSET)
  )
  const [scheduleHour, setScheduleHour] = useState(() =>
    boundedInt(formApi.getValue('schedule_hour'), 0, 23)
  )
  const [scheduleMinute, setScheduleMinute] = useState(() =>
    boundedInt(formApi.getValue('schedule_minute'), 0, 55)
  )
  const daysRef = useRef(selectedDays)
  const hoursRef = useRef(selectedHours)
  const minutesRef = useRef(selectedMinutes)
  // 长按按键时输入事件会连续触发，标签超限提醒按类型去重并节流，避免通知刷屏
  const tagWarningAtRef = useRef({ count: 0, input: 0 })
  const warnTagLimit = (kind: 'count' | 'input', content: string) => {
    const now = Date.now()
    if (now - tagWarningAtRef.current[kind] < 1500) return
    tagWarningAtRef.current[kind] = now
    Notification.warning({
      id: `template-tag-${kind}-warning`,
      title: '标签输入错误',
      position: 'top',
      content,
      duration: 3,
    })
  }

  const commitWheelDelay = (patch: { days?: number; hours?: number; minutes?: number }) => {
    const next = applyDtimeWheelChange(
      { days: daysRef.current, hours: hoursRef.current, minutes: minutesRef.current },
      patch,
    )
    daysRef.current = next.days
    hoursRef.current = next.hours
    minutesRef.current = next.minutes
    setSelectedDays(next.days)
    setSelectedHours(next.hours)
    setSelectedMinutes(next.minutes)
    formApi.setValue('dtime', next.dtime)
    return next
  }

  return (
    <>
      <Section text={'基本信息'}>
        <Input
          rules={[{ required: true, message: '请输入模板名称' }]}
          field="template_name"
          label="模板名称"
          style={{ width: '100%', maxWidth: 464 }}
        />
        {accountField ?? (
          <Form.Select
            rules={[{ required: true, message: '请选择投稿账号' }]}
            field="user_cookie"
            label={{ text: '投稿账号' }}
            style={{ width: '100%', maxWidth: 272 }}
            optionList={accountOptions}
          />
        )}
      </Section>
      <Section text={'基本设置'}>
        <Form.Slot label="视频封面">
          <TemplateCoverField templateScope={templateScope} />
        </Form.Slot>
        <Input
          field="title"
          label="稿件标题"
          style={{ width: '100%', maxWidth: 464 }}
          placeholder="请输入稿件标题"
          maxLength={80}
          extraText={
            <div style={{ fontSize: 14 }}>
              {'\u007B'}streamer{'\u007D'}：录播备注
              <br />
              {'\u007B'}title{'\u007D'}：直播标题
              <br />
              %Y-%m-%d %H_%M_%S：开始录制时的 年-月-日 时_分_秒 (
              <Tooltip
                trigger="custom"
                visible={titleTimeHintOpen}
                content={
                  <div>
                    支持strftime格式
                    <br />
                    时间使用服务器时区
                  </div>
                }
              >
                <span
                  role="button"
                  tabIndex={0}
                  aria-label="标题时间格式说明"
                  style={{ textDecoration: 'underline', cursor: 'help' }}
                  onMouseEnter={() => setTitleTimeHintOpen(true)}
                  onMouseLeave={() => setTitleTimeHintOpen(false)}
                  onClick={() => setTitleTimeHintOpen(true)}
                  onFocus={() => setTitleTimeHintOpen(true)}
                  onBlur={() => setTitleTimeHintOpen(false)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      setTitleTimeHintOpen(true)
                    }
                  }}
                >
                  ?
                </span>
              </Tooltip>
              )
            </div>
          }
        />
        <Form.Slot label="创作声明">
          <CreationStatementField />
        </Form.Slot>
        {values?.copyright === 2 ? (
          <Input
            field="copyright_source"
            label="转载来源"
            style={{ width: '100%', maxWidth: 560 }}
            placeholder="转载视频请注明来源，留空时将提交直播链接"
          />
        ) : null}
        {plainTid ? (
          <InputNumber
            field="tid"
            label="分区 ID"
            style={{ width: '100%', maxWidth: 272 }}
            placeholder="投稿分区 tid"
            extraText="本机没有可用的 B 站账号，拉不到分区列表，请直接填分区 ID"
            rules={[{ required: true, message: '请输入分区 ID' }]}
          />
        ) : (
          <Cascader
            field="tid"
            label="分区"
            className={styles.templateCascader}
            style={{ width: '100%', maxWidth: 272 }}
            treeData={treeData}
            placeholder="投稿分区"
            dropdownStyle={{ maxWidth: 670 }}
            dropdownClassName={styles.templateCascaderDropdown}
            rules={[{ required: true, message: '请选择分区' }]}
          />
        )}
        {showPlainHumanType2 ? (
          <InputNumber
            field="human_type2"
            label="新版分区 ID"
            style={{ width: '100%', maxWidth: 272 }}
            placeholder="可选，新版投稿分区 human_type2"
            extraText="可选，本机没有可用的 B 站账号，拉不到分区列表，请直接填新版分区 ID"
          />
        ) : (
          <Form.Select
            field="human_type2"
            label="新版分区"
            style={{ width: '100%', maxWidth: 272 }}
            placeholder="可选，新版投稿分区"
            showClear
            optionList={humanType2Options}
            emptyContent="暂无新版分区数据"
          />
        )}
        <TagInput
          className={styles.tagInput}
          max={MAX_TAGS}
          maxLength={MAX_TAG_CHARS}
          field="tags"
          label="标签"
          allowDuplicates={false}
          addOnBlur={true}
          separator=","
          placeholder="可用英文逗号分隔以批量输入标签，失焦/Enter键以保存"
          style={{ width: '100%', maxWidth: 560 }}
          rules={[{ required: true, message: '标签不能为空' }]}
          renderTagItem={(value, index, onClose) => {
            const isTopic =
              Boolean(values?.topic_name) && value === values.topic_name
            return (
              <Tag
                key={`${index}-${value}`}
                className={`semi-tagInput-wrapper-tag semi-tagInput-wrapper-tag-size-large ${
                  isTopic ? styles.topicTag : ''
                }`}
                color="white"
                size="large"
                type="light"
                closable
                onClose={onClose}
                aria-label={`Closable Tag: ${value}`}
              >
                <span className={styles.topicTagContent}>
                  {isTopic ? (
                    <IconHash size="small" className={styles.topicTagIcon} />
                  ) : null}
                  <Paragraph
                    className="semi-tagInput-wrapper-typo"
                    ellipsis={{ showTooltip: true, rows: 1 }}
                  >
                    {value}
                  </Paragraph>
                </span>
              </Tag>
            )
          }}
          onRemove={(removedValue) => {
            if (values?.topic_name && removedValue === values.topic_name) {
              formApi.setValue('topic_id', null)
              formApi.setValue('topic_name', null)
              formApi.setValue('mission_id', null)
            }
          }}
          onExceed={v => {
            warnTagLimit('count', `标签数量不能超过${MAX_TAGS}个`)
          }}
          onInputExceed={v => {
            warnTagLimit('input', `单个标签字数不能超过${MAX_TAG_CHARS}字`)
          }}
        />
        <Form.Slot label="参与话题">
          <TopicSelectField />
        </Form.Slot>
        <TextArea
          style={{ width: '100%', maxWidth: 560 }}
          field="description"
          label="简介"
          placeholder="填写更全面的相关信息，让更多的人能找到你的视频吧"
          autosize
          maxCount={2000}
          showClear
        />

        <Switch
          field="isScheduled"
          label="定时发布"
          extraText="以开始录制时的日期为基准，上传完成后距设定时间不足 5 分钟时将改为立即发布"
          onChange={checked => {
            if (checked) {
              // 打开定时自动关闭延迟
              formApi.setValue('isDtime', false)
              formApi.setValue('schedule_utc_offset', scheduleUtcOffset)
              formApi.setValue('schedule_day', scheduleDay)
              formApi.setValue('schedule_hour', scheduleHour)
              formApi.setValue('schedule_minute', scheduleMinute)
            }
          }}
        />
        {values.isScheduled ? (
          <ScrollList
            className={styles.wheelScrollList}
            data-scrollbars="off"
            style={{ ...scrollStyle, width: 480 }}
            header={'定时发布时间'}
            footer={
              <Button
                size="small"
                type="primary"
                onClick={() => {
                  formApi.setValue('schedule_utc_offset', scheduleUtcOffset)
                  formApi.setValue('schedule_day', scheduleDay)
                  formApi.setValue('schedule_hour', scheduleHour)
                  formApi.setValue('schedule_minute', scheduleMinute)
                  Notification.success({
                    title: '保存成功',
                    content: `定时发布：${formatUtcOffset(scheduleUtcOffset)} ${formatScheduleDuration(scheduleDay, scheduleHour, scheduleMinute)}`,
                    duration: 3,
                    position: 'top',
                  })
                }}
              >
                确认
              </Button>
            }
          >
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={SCHEDULE_UTC_OFFSETS}
              type={1}
              selectedIndex={SCHEDULE_UTC_OFFSETS.findIndex(item => item.value === scheduleUtcOffset)}
              onSelect={item => {
                setScheduleUtcOffset(item.value)
                formApi.setValue('schedule_utc_offset', item.value)
              }}
            />
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedScheduleDays}
              type={2}
              selectedIndex={allowedScheduleDays.findIndex(item => item.value === scheduleDay)}
              onSelect={item => {
                setScheduleDay(item.value)
                formApi.setValue('schedule_day', item.value)
              }}
            />
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedScheduleHours}
              type={3}
              selectedIndex={allowedScheduleHours.findIndex(item => item.value === scheduleHour)}
              onSelect={item => {
                setScheduleHour(item.value)
                formApi.setValue('schedule_hour', item.value)
              }}
            />
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedScheduleMinutes}
              type={4}
              selectedIndex={allowedScheduleMinutes.findIndex(item => item.value === scheduleMinute)}
              onSelect={item => {
                setScheduleMinute(item.value)
                formApi.setValue('schedule_minute', item.value)
              }}
            />
          </ScrollList>
        ) : null}
        <Switch
          field="isDtime"
          label="延迟发布"
          extraText="以上传完成的时间为基准设置延迟，建议预留足够的时间给 B 站转码和审核"
          onChange={checked => {
            if (checked) {
              // 打开延迟自动关闭定时
              formApi.setValue('isScheduled', false)
              // 打开时滚轮已显示一个延迟（默认 5 分钟），没点「确认」也按它保存；
              // 否则 dtime 为空，保存后延迟发布被悄悄丢掉，再打开开关也是关的
              if (!formApi.getValue('dtime')) {
                formApi.setValue(
                  'dtime',
                  dtimeFromDelay(daysRef.current, hoursRef.current, minutesRef.current),
                )
              }
            }
          }}
        />
        {values.isDtime ? (
          <ScrollList
            className={styles.wheelScrollList}
            data-scrollbars="off"
            style={scrollStyle}
            header={'延迟发布时间'}
            footer={
              <Button
                size="small"
                type="primary"
                onClick={() => {
                  const committed = commitWheelDelay({})
                  Notification.success({
                    title: '保存成功',
                    content: `延迟发布：${formatDelayDuration(committed.days, committed.hours, committed.minutes)}`,
                    duration: 3,
                    position: 'top',
                  })
                }}
              >
                确认
              </Button>
            }
          >
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedDaysList}
              type={1}
              selectedIndex={allowedDaysList.findIndex(item => item.value === selectedDays)}
              onSelect={item => {
                const next = commitWheelDelay({ days: item.value })
                if (next.days === 0 && next.hours === 0 && next.minutes < 5) {
                  commitWheelDelay({ minutes: 5 })
                }
              }}
            />
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedHoursList}
              type={2}
              selectedIndex={allowedHoursList.findIndex(item => item.value === selectedHours)}
              onSelect={item => {
                const next = commitWheelDelay({ hours: item.value })
                if (next.days === 0 && next.hours === 0 && next.minutes < 5) {
                  commitWheelDelay({ minutes: 5 })
                }
              }}
            />
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedMinutesList}
              type={3}
              selectedIndex={allowedMinutesList.findIndex(item => item.value === selectedMinutes)}
              onSelect={item => {
                commitWheelDelay({ minutes: item.value })
              }}
            />
          </ScrollList>
        ) : null}
        <Form.Slot label="加入合集">
          <SeasonSelectField />
        </Form.Slot>
        {values?.season_id != null ? (
          <Switch field="no_disturbance" label="此稿件不生成更新推送" />
        ) : null}
      </Section>
      <Section
        style={{ paddingBottom: 40 }}
        text={
          <div style={{ cursor: 'pointer' }} onClick={toggle}>
            更多设置{' '}
            {isOpen ? (
              <IconChevronUp style={{ marginLeft: 12 }} />
            ) : (
              <IconChevronDown style={{ marginLeft: 12 }} />
            )}
          </div>
        }
      >
        <Collapsible isOpen={isOpen} keepDOM>
          {collapsed}
        </Collapsible>
      </Section>
    </>
  )
}

export default TemplateFields
