/** 上传模板表单与接口字段之间的换算，新建 / 编辑 / Fleet 模板共用。 */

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

/** 新建模板时创作声明相关的表单默认值：默认「内容为转载」 */
export function templateFormDefaults() {
  return {
    copyright: 2,
    creation_statement_id: null as number | null,
    no_reprint: 0,
  }
}

/** 已有模板（含老版本模板）→ 创作声明表单回显值 */
export function templateToFormValues(data: {
  copyright?: number | null
  creation_statement_id?: number | null
}) {
  // 缺少版权类型的旧数据按默认「内容为转载」回显
  const copyright =
    data.copyright === 1 ? 1 : data.copyright === 3 ? 3 : 2
  return {
    copyright,
    // 转载由 copyright = 2 表达；其他情况保持原值，空值按内容无需标注处理
    creation_statement_id:
      copyright === 2 ? null : (data.creation_statement_id ?? null),
    no_reprint: copyright === 1 ? 1 : 0,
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
  return {
    copyright,
    no_reprint: copyright === 1 ? 1 : 0,
    copyright_source: isReprint ? (values.copyright_source ?? '') : '',
    creation_statement_id: isReprint ? null : statement,
  }
}
