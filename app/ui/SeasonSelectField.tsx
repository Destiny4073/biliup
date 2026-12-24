'use client'
import React, { useEffect, useRef, useState } from 'react'
import { Select, useFormApi, useFormState } from '@douyinfe/semi-ui'
import { useSeasonList } from '@/app/lib/use-streamers'

/**
 * 新版投稿页的「加入合集」下拉：按当前模板所选的投稿账号加载合集列表，
 * 选中后写入 season_id / season_name；清除后同时隐藏「此稿件不生成更新推送」并复位。
 * 每次展开下拉都会重新读取一次列表；未选账号时显示正常的空列表。
 */
export default function SeasonSelectField() {
  const formApi = useFormApi()
  const { values } = useFormState()
  const [open, setOpen] = useState(false)

  const rawMid = values?.account_mid
  const accountMid =
    typeof rawMid === 'number' && Number.isFinite(rawMid) && rawMid > 0
      ? rawMid
      : null
  const rawCookie = values?.user_cookie
  const cookieAccount = typeof rawCookie === 'string' ? rawCookie.trim() : ''
  const accountKey =
    accountMid != null ? `mid:${accountMid}` : cookieAccount ? `cookie:${cookieAccount}` : ''
  const lastAccountKey = useRef(accountKey)
  // 切换投稿账号时清空已选合集，避免把旧账号的合集 ID 提交给新账号
  useEffect(() => {
    if (lastAccountKey.current === accountKey) return
    lastAccountKey.current = accountKey
    formApi.setValue('season_id', null)
    formApi.setValue('season_name', null)
    formApi.setValue('no_disturbance', false)
  }, [accountKey, formApi])

  let seasonQuery: string | null = null
  if (accountMid != null) {
    seasonQuery = new URLSearchParams({ mid: String(accountMid) }).toString()
  } else if (cookieAccount) {
    const params = new URLSearchParams({ account: cookieAccount })
    const rawId = values?.id
    if (cookieAccount === 'account:current' && typeof rawId === 'number') {
      params.set('template_id', String(rawId))
    }
    seasonQuery = params.toString()
  }
  const { seasons, isLoading } = useSeasonList(seasonQuery, open)

  const rawId = values?.season_id
  const selectedId =
    typeof rawId === 'number' && Number.isFinite(rawId) && rawId > 0
      ? rawId
      : null
  const optionList = seasons.map((season) => ({
    value: season.id,
    label: season.title,
  }))
  if (selectedId != null && !optionList.some((option) => option.value === selectedId)) {
    const name =
      typeof values?.season_name === 'string' && values.season_name
        ? values.season_name
        : `合集 ${selectedId}`
    optionList.unshift({ value: selectedId, label: name })
  }

  const clear = () => {
    formApi.setValue('season_id', null)
    formApi.setValue('season_name', null)
    formApi.setValue('no_disturbance', false)
  }

  return (
    <Select
      style={{ width: '100%', maxWidth: 272 }}
      placeholder="请选择合集"
      aria-label="加入合集"
      showClear
      value={selectedId ?? undefined}
      optionList={optionList}
      emptyContent={isLoading ? '加载中...' : '暂无合集'}
      onDropdownVisibleChange={setOpen}
      onClear={clear}
      onChange={(value) => {
        if (value === undefined || value === null) {
          clear()
          return
        }
        const id = Number(value)
        if (!Number.isFinite(id)) {
          clear()
          return
        }
        const season = seasons.find((item) => item.id === id)
        if (selectedId == null) formApi.setValue('no_disturbance', false)
        formApi.setValue('season_id', id)
        formApi.setValue('season_name', season?.title ?? null)
      }}
    />
  )
}
