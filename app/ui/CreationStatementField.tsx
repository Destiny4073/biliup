'use client'
import React from 'react'
import { Select, useFormApi, useFormState } from '@douyinfe/semi-ui'
import { IconTick } from '@douyinfe/semi-icons'
import {
  CREATION_STATEMENT_NONE,
  CREATION_STATEMENT_OPTIONS,
  CREATION_STATEMENT_REPRINT,
} from '@/app/lib/upload-template'
import styles from './creation-statement-field.module.scss'

/**
 * 新版投稿页的「创作声明」：选项使用 Semi Select，底部固定「内容为自制」授权声明行。
 * 授权行直接复用 Semi Select 选项的 DOM class 和勾选图标，保持与上方选项完全一致。
 * 值仍写到表单的 creation_statement_id / copyright / no_reprint 字段里，
 * 转载由 copyright = 2 表达，creation_statement_id 为空。
 */
export default function CreationStatementField() {
  const formApi = useFormApi()
  const { values } = useFormState()
  const copyright = Number(values?.copyright ?? 3)
  const isReprint = copyright === 2
  const isSelfMade = copyright === 1
  const statementId = values?.creation_statement_id
  const selectedValue = isReprint ? CREATION_STATEMENT_REPRINT : (statementId ?? null)
  const selectedOption = CREATION_STATEMENT_OPTIONS.find(
    (option) => option.value === selectedValue
  )
  // 选了「内容无需标注」（或未选）又勾了「内容为自制」时，展示自制授权声明；选了其他声明则照常展示选项文案
  const isUnannotated =
    selectedValue === null ||
    selectedValue === undefined ||
    selectedValue === CREATION_STATEMENT_NONE
  const selfMadeLabel = '内容为自制：未经作者允许，禁止转载'
  const displayLabel =
    isSelfMade && isUnannotated
      ? selfMadeLabel
      : (selectedOption?.label ?? '内容无需标注')

  const selectOption = (value: number | typeof CREATION_STATEMENT_REPRINT) => {
    if (value === CREATION_STATEMENT_REPRINT) {
      formApi.setValue('copyright', 2)
      formApi.setValue('no_reprint', 0)
      formApi.setValue('creation_statement_id', null)
    } else {
      formApi.setValue('creation_statement_id', value)
      if (isReprint) {
        // 从转载切回其他声明：不再按转载提交
        formApi.setValue('copyright', 3)
        formApi.setValue('no_reprint', 0)
      } else if (isSelfMade) {
        formApi.setValue('no_reprint', 1)
      } else {
        formApi.setValue('copyright', 3)
        formApi.setValue('no_reprint', 0)
      }
    }
  }

  const toggleSelfMade = () => {
    if (isReprint) return
    if (isSelfMade) {
      formApi.setValue('copyright', 3)
      formApi.setValue('no_reprint', 0)
    } else {
      formApi.setValue('copyright', 1)
      formApi.setValue('no_reprint', 1)
    }
  }

  const options = CREATION_STATEMENT_OPTIONS.map((option) => ({
    value: option.value,
    label: option.label,
    disabled: option.value === CREATION_STATEMENT_REPRINT && isSelfMade,
  }))

  const authRowClassName = [
    'semi-select-option',
    isSelfMade ? 'semi-select-option-selected' : '',
    isReprint ? 'semi-select-option-disabled' : '',
    styles.authRow,
  ]
    .filter(Boolean)
    .join(' ')

  return (
    // 不设高度上限，选项和底部授权声明有多少显示多少（不传会回落到 Semi 默认 270px）
    <Select
      style={{ width: '100%', maxWidth: 272 }}
      maxHeight={9999}
      value={selectedValue === null ? undefined : selectedValue}
      placeholder={isSelfMade ? selfMadeLabel : '内容无需标注'}
      optionList={options}
      onChange={(value) => {
        if (value === CREATION_STATEMENT_REPRINT) selectOption(CREATION_STATEMENT_REPRINT)
        else selectOption(Number(value))
      }}
      renderSelectedItem={() => displayLabel}
      innerBottomSlot={
        <div className={styles.authBlock} onClick={(event) => event.stopPropagation()}>
          <div className={styles.authHint}>是否添加内容授权声明（非必选）</div>
          <button
            type="button"
            role="checkbox"
            aria-checked={isSelfMade}
            aria-disabled={isReprint}
            disabled={isReprint}
            className={authRowClassName}
            onClick={toggleSelfMade}
          >
            <span className="semi-select-option-icon">
              <IconTick />
            </span>
            <span className="semi-select-option-text">{selfMadeLabel}</span>
          </button>
        </div>
      }
    />
  )
}
