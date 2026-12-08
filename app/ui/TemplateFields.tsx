import React, { useState, useMemo, useCallback } from 'react'
import { FormFCChild } from '@douyinfe/semi-ui/lib/es/form'
import {
  IconChevronDown,
  IconChevronUp,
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
  // TextArea,
  useFormState,
} from '@douyinfe/semi-ui'
import useSWR from 'swr'
import { BiliType, fetcher, StudioEntity } from '../lib/api-streamer'
import { useBiliUsers, useTypeTree } from '../lib/use-streamers'

/** 把已保存的定时发布延迟 dtime(秒)换算成滚轮的「小时 / 分钟」;没有或不在可选范围内时用默认的 4 小时 0 分 */
function delayFromDtime(dtime: any): { hours: number; minutes: number } {
  if (dtime) {
    const hours = Math.floor(dtime / 3600)
    const minutes = Math.floor((dtime % 3600) / 60)
    if (hours >= 4 && hours < 24 * 15) {
      return { hours, minutes: Math.floor(minutes / 5) * 5 }
    }
  }
  return { hours: 4, minutes: 0 }
}

/** 投稿页实际提交的新版一级分区（human_type2）。平台调整分区时以视频页的频道树为准 */
const HUMAN_TYPE2_OPTIONS = [
  { value: 1001, label: '影视' },
  { value: 1002, label: '娱乐' },
  { value: 1003, label: '音乐' },
  { value: 1004, label: '舞蹈' },
  { value: 1005, label: '动画' },
  { value: 1006, label: '绘画' },
  { value: 1007, label: '鬼畜' },
  { value: 1008, label: '游戏' },
  { value: 1009, label: '资讯' },
  { value: 1010, label: '知识' },
  { value: 1011, label: '人工智能' },
  { value: 1012, label: '科技数码' },
  { value: 1013, label: '汽车' },
  { value: 1014, label: '时尚美妆' },
  { value: 1015, label: '家装房产' },
  { value: 1016, label: '户外潮流' },
  { value: 1017, label: '健身' },
  { value: 1018, label: '体育运动' },
  { value: 1019, label: '手工' },
  { value: 1020, label: '美食' },
  { value: 1021, label: '小剧场' },
  { value: 1022, label: '旅游出行' },
  { value: 1023, label: '三农' },
  { value: 1024, label: '动物' },
  { value: 1025, label: '亲子' },
  { value: 1026, label: '健康' },
  { value: 1027, label: '情感' },
  { value: 1028, label: '神秘学' },
  { value: 1029, label: 'vlog' },
  { value: 1030, label: '生活兴趣' },
  { value: 1031, label: '生活经验' },
]

type TemplateFieldsProps = FormFCChild<StudioEntity & { isDtime: boolean }> & {
  /** 替换「投稿账号」一栏（Fleet 控制面按节点上报的 mid 选账号，而不是本机的凭据文件） */
  accountField?: React.ReactNode
  /** 分区树拉不到时（本机没有 B 站账号）改为直接填分区 ID，值是数字而不是 [父, 子] */
  plainTid?: boolean
}

const TemplateFields: React.FC<TemplateFieldsProps> = ({
  formState,
  formApi,
  values,
  accountField,
  plainTid,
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
    RadioGroup,
    Radio,
    Cascader,
    TagInput,
    TextArea,
  } = Form
  const { Text } = Typography
  const { typeTree, isError, isLoading } = useTypeTree()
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
      <Input field="dynamic" label="粉丝动态" style={{ width: '100%', maxWidth: 464 }} />
      <Form.Select
        field="uploader"
        label="上传插件"
        initValue={values.uploader ?? 'biliup-rs'}
        style={{ width: '100%', maxWidth: 250 }}
        showClear
      >
        <Form.Select.Option value="bili_web">bili_web</Form.Select.Option>
        <Form.Select.Option value="biliup-rs">biliup-rs</Form.Select.Option>
        <Form.Select.Option value="Noop">Noop</Form.Select.Option>
      </Form.Select>
      <Switch
        field="no_reprint"
        label={values.copyright === 2 ? '自制声明（转载稿件不可选）' : '自制声明'}
        disabled={values.copyright === 2}
      />
      <Switch
        field="allow_recreate"
        label="允许二创"
        extraText="关掉时投稿会显式提交「不允许二创」；以前不提交这个字段，B 站也按不允许处理"
      />
      <Switch field="is_only_self" label="仅自己可见" />
      <Form.Switch field="charging_pay" label="开启充电面板" />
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
  const { biliUsers } = useBiliUsers()
  const list = biliUsers?.map(item => {
    return {
      value: item.value,
      label: (
        <>
          <Avatar size="extra-small" src={item.face} />
          <span style={{ marginLeft: 8 }}>{item.name}</span>
        </>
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
  const allowedHoursList = new Array(24 * 15).fill(0).map((_, i) => {
    return {
      value: i,
      text: `${i}小时`,
      disabled: i < 4 || i >= 24 * 15,
    }
  })
  const allowedMinutesList = new Array(60 / 5).fill(0).map((_, i) => {
    return {
      value: i * 5,
      text: `${i * 5}分钟`,
    }
  })
  // 滚轮的初始选中值取自表单里已有的 dtime(编辑模板时)。Semi Form 在构造时就把 initValues 放进
  // store,首次渲染即可读到,直接作为 useState 初始值,不必挂载后在 effect 里再 setState 一轮
  const [selectedHours, setSelectedHours] = useState(() => delayFromDtime(formApi.getValue('dtime')).hours)
  const [selectedMinutes, setSelectedMinutes] = useState(() => delayFromDtime(formApi.getValue('dtime')).minutes)

  return (
    <>
      <Section text={'基本信息'}>
        <Input
          rules={[{ required: true }]}
          field="template_name"
          label="模板名称"
          style={{ width: '100%', maxWidth: 464 }}
        />
        {accountField ?? (
          <Form.Select
            rules={[{ required: true }]}
            field="user_cookie"
            label={{ text: '投稿账号' }}
            style={{ width: '100%', maxWidth: 176 }}
            optionList={accountOptions}
          />
        )}
      </Section>
      <Section text={'基本设置'}>
        <Input
          field="title"
          label="视频标题"
          style={{ width: '100%', maxWidth: 464 }}
          placeholder="稿件标题"
          extraText={
            <div style={{ fontSize: 14 }}>
              {'\u007B'}streamer{'\u007D'}: 录播备注
              <br />
              {'\u007B'}title{'\u007D'}: 直播标题
              <br />
              %Y-%m-%d %H_%M_%S: 开始录制时的 年-月-日 时_分_秒
            </div>
          }
        />
        <RadioGroup
          field="copyright"
          label="类型"
          direction="vertical"
          initValue={formApi.getValue('copyright') ?? 2}
          extraText={
            <div style={{ fontSize: 14 }}>
              如不填写转载来源默认为直播间地址
              <br />
              转载稿件会带上「内容为转载」标签，不能再声明自制，也没有投币收益
            </div>
          }
        >
          <Radio value={2} style={{ alignItems: 'center', width: '100%' }} addonStyle={{ display: 'flex', alignItems: 'center', flex: 1, minWidth: 0 }}>
            <span style={{ flexShrink: 0 }}>转载</span>
            <Input
              field="copyright_source"
              onClick={() => {
                formApi.setValue('copyright', 2)
                // 转载时声明固定为「内容为转载」，对应的下拉会被禁用，这里清掉旧选择
                formApi.setValue('creation_statement', undefined)
              }}
              placeholder="转载视频请注明来源（例：转自http://www.xx.com/yy）注明来源会更快地通过审核哦"
              noLabel
              fieldStyle={{ padding: 0, marginLeft: 12, flex: 1, minWidth: 0, maxWidth: 560 }}
            />
          </Radio>
          <div
            onClick={() => {
              formApi.setValue('copyright_source', '')
              // 从转载切回自制时，把声明恢复成投稿页的默认项
              if (formApi.getValue('creation_statement') === undefined) {
                formApi.setValue('creation_statement', -1)
              }
            }}
          >
            <Radio value={1}>自制</Radio>
          </div>
        </RadioGroup>
        {plainTid ? (
          <InputNumber
            field="tid"
            label="分区 ID"
            style={{ width: '100%', maxWidth: 272 }}
            placeholder="投稿分区 tid"
            extraText="本机没有可用的 B 站账号，拉不到分区列表，请直接填分区 ID"
            rules={[{ required: true }]}
          />
        ) : (
          <Cascader
            field="tid"
            label="分区"
            style={{ width: '100%', maxWidth: 272 }}
            treeData={treeData}
            placeholder="投稿分区"
            dropdownStyle={{ maxWidth: 670 }}
            rules={[{ required: true }]}
          />
        )}
        <Select
          field="human_type2"
          label="新版分区"
          style={{ width: '100%', maxWidth: 272 }}
          placeholder="选一个一级分区（投稿页实际提交的就是它）"
          extraText="对应投稿页的 human_type2；上面的旧分区仍会一起提交，两者不一致时以这个为准"
          optionList={HUMAN_TYPE2_OPTIONS}
          showClear
        />
        <InputNumber
          field="tid_v2"
          label="分区 tid_v2"
          style={{ width: '100%', maxWidth: 272 }}
          placeholder="可选，新版分区 ID"
          extraText="对应 B 站 tid_v2；不填则仅使用上方分区"
        />
        <Select
          field="creation_statement"
          label="创作声明"
          style={{ width: '100%', maxWidth: 272 }}
          initValue={-1}
          disabled={values.copyright === 2}
          placeholder={values.copyright === 2 ? '转载稿件固定为「内容为转载」' : '不设置（B 站按「内容无需标注」处理）'}
          extraText={
            values.copyright === 2
              ? '转载时 B 站 会自动带上「内容为转载」，不能再选其它声明'
              : '投稿页必选，默认「内容无需标注」'
          }
          showClear
        >
          <Select.Option value={-1}>内容无需标注</Select.Option>
          <Select.Option value={1}>含AI生成内容</Select.Option>
          <Select.Option value={2}>含虚构演绎内容</Select.Option>
          <Select.Option value={3}>内容含营销信息</Select.Option>
          <Select.Option value={4}>个人观点，仅供参考</Select.Option>
        </Select>
        <TagInput
          max={12}
          maxLength={20}
          field="tags"
          label="标签"
          allowDuplicates={false}
          addOnBlur={true}
          separator=","
          placeholder="可用英文逗号分隔以批量输入标签，失焦/Enter 以保存"
          style={{ width: '100%', maxWidth: 560 }}
          rules={[{ required: true, message: 'Tag不能为空' }]}
          onExceed={v => {
            Notification.warning({
              title: '标签输入错误',
              position: 'top',
              content: '标签数量不能超过12个',
              duration: 3,
            })
          }}
          onInputExceed={v => {
            Notification.warning({
              title: '标签输入错误',
              position: 'top',
              content: '单个标签字数不能超过20',
              duration: 3,
            })
          }}
        />
        <Input
          field="cover_path"
          label="视频封面"
          style={{ width: '100%', maxWidth: 464 }}
          placeholder="/cover/up.jpg"
        />
        <TextArea
          style={{ width: '100%', maxWidth: 560 }}
          field="description"
          label="简介"
          placeholder="填写更全面的相关信息，让更多的人能找到你的视频吧"
          autosize
          maxCount={2000}
          showClear
        />
        <TextArea
          style={{ width: '100%', maxWidth: 560 }}
          field="extra_fields"
          label="额外字段"
          placeholder="Json格式，示例：{key: 'value'}"
          autosize
          maxCount={2000}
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

        <div style={{ display: 'flex', alignItems: 'center', color: 'var(--semi-color-tertiary)' }}>
          <Switch
            field="isDtime"
            label={{ text: '定时发布' }}
            checkedText="｜"
            uncheckedText="〇"
            onChange={checked => {
              // 打开时滚轮已显示一个延迟（默认 4 小时），没点「确认」也按它保存；
              // 否则 dtime 为空，保存后定时发布被悄悄丢掉，再打开开关也是关的
              if (checked && !formApi.getValue('dtime')) {
                formApi.setValue('dtime', selectedHours * 3600 + selectedMinutes * 60)
              }
            }}
          />
          <span style={{ paddingLeft: 12, fontSize: 12 }}>
            (当前+2小时 ≤ 可选时间 ≤
            当前+15天，转载稿件撞车判定以过审发布时间为准。上传速度不佳的机器请谨慎开启，或设置更大的延迟时间。)
          </span>
        </div>
        {values.isDtime ? (
          <ScrollList
            style={scrollStyle}
            header={'延迟时间'}
            footer={
              <Button
                size="small"
                type="primary"
                onClick={() => {
                  const delaySeconds = selectedHours * 3600 + selectedMinutes * 60
                  formApi.setValue('dtime', delaySeconds)
                  Notification.success({
                    title: '保存成功',
                    content: `延迟时间：${selectedHours}小时${selectedMinutes}分钟`,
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
              list={allowedHoursList}
              type={1}
              selectedIndex={allowedHoursList.findIndex(item => item.value === selectedHours)}
              onSelect={item => setSelectedHours(item.value)}
            />
            <ScrollItem
              mode="wheel"
              cycled={true}
              list={allowedMinutesList}
              type={2}
              selectedIndex={allowedMinutesList.findIndex(item => item.value === selectedMinutes)}
              onSelect={item => setSelectedMinutes(item.value)}
            />
          </ScrollList>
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
