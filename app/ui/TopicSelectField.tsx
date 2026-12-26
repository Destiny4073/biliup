'use client'
import React, { useCallback, useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useFormApi, useFormState } from '@douyinfe/semi-ui'
import { IconChevronDown, IconClear, IconTick } from '@douyinfe/semi-icons'
import { fetcher } from '@/app/lib/api-streamer'
import {
  tagsAfterTopicRemoved,
  tagsAfterTopicSelected,
} from '@/app/lib/upload-template'
import styles from './topic-select-field.module.scss'

interface TopicOption {
  topic_id: number
  topic_name: string
  mission_id: number
  arc_play_vv: number
  isActivity: boolean
}

/** 关键词搜索的防抖时间：连续输入只发最后一次请求 */
const SEARCH_DEBOUNCE_MS = 300

/** 活动属性的话题排前面；同组内按播放量 arc_play_vv 从高到低排（活动话题的 1 也高于非活动话题的 1 亿）。 */
function sortTopics(topics: TopicOption[]): TopicOption[] {
  return [...topics].sort((a, b) => {
    if (a.isActivity !== b.isActivity) return a.isActivity ? -1 : 1
    return b.arc_play_vv - a.arc_play_vv
  })
}

function toTopicOption(
  topicId: any,
  topicName: any,
  item: any
): TopicOption | null {
  if (typeof topicId !== 'number' || typeof topicName !== 'string') return null
  const missionId = typeof item?.mission_id === 'number' ? item.mission_id : 0
  const arcPlayVv =
    typeof item?.arc_play_vv === 'number' && Number.isFinite(item.arc_play_vv)
      ? item.arc_play_vv
      : 0
  return {
    topic_id: topicId,
    topic_name: topicName,
    mission_id: missionId,
    arc_play_vv: arcPlayVv,
    // B 站接口里活动话题带活动图标 / mission_id；兼容只有其中一个字段的情况
    isActivity: Boolean(item?.show_activity_icon) || missionId > 0,
  }
}

function normalizeTopicList(payload: any): TopicOption[] {
  const list = payload?.data?.topics
  if (!Array.isArray(list)) return []
  const topics = list
    .map((item: any) => toTopicOption(item?.topic_id, item?.topic_name, item))
    .filter((item: TopicOption | null): item is TopicOption => item !== null)
  return sortTopics(topics)
}

function normalizeTopicSearch(payload: any): TopicOption[] {
  const list = payload?.data?.result?.topics
  if (!Array.isArray(list)) return []
  const topics = list
    .map((item: any) => toTopicOption(item?.id, item?.name, item))
    .filter((item: TopicOption | null): item is TopicOption => item !== null)
  return sortTopics(topics)
}

/**
 * 新版投稿页的「参与话题」下拉：可输入关键词搜索，未输入时与 B 站「搜索更多话题」同一份默认列表。
 * 只能从列表中选择话题；关闭后未选中的输入文字自动清空。
 * 选中后把话题名以同名标签插入标签列表最前面（配合标签区的 # 图标展示），
 * 同时把话题对应的活动 ID 写入 mission_id。
 */
export default function TopicSelectField() {
  const formApi = useFormApi()
  const { values } = useFormState()
  const rootRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const dropdownRef = useRef<HTMLDivElement>(null)
  // 本次页面内的默认话题缓存（刷新页面/重新打开页面即丢失），只缓存空输入时打开的下拉列表
  const defaultCacheRef = useRef<Map<string, TopicOption[]>>(new Map())
  const [open, setOpen] = useState(false)
  const [hovering, setHovering] = useState(false)
  const [query, setQuery] = useState('')
  const [composing, setComposing] = useState(false)
  const [topics, setTopics] = useState<TopicOption[]>([])
  const [activeIndex, setActiveIndex] = useState(0)
  const [loading, setLoading] = useState(false)
  const [position, setPosition] = useState<{
    left: number
    width: number
    top?: number
    bottom?: number
    maxHeight: number
  }>({ left: 0, width: 0, top: 0, maxHeight: 270 })

  const selectedName =
    typeof values?.topic_name === 'string' ? values.topic_name.trim() : ''
  const selectedId = values?.topic_id
  const hasSelection = selectedName !== '' && selectedId != null
  const tidChild = Array.isArray(values?.tid)
    ? Number(values.tid[1])
    : Number(values?.tid)
  const tidParent = Array.isArray(values?.tid) ? Number(values.tid[0]) : null
  const titleValue = typeof values?.title === 'string' ? values.title : ''

  const close = useCallback(() => {
    setOpen(false)
    setQuery('')
    setComposing(false)
  }, [])

  // 下拉挂在 body 上（portal）+ fixed 定位，避免被 Semi 表单字段的 overflow: hidden 裁掉，
  // 位置仍与触发框对齐，滚动/缩放时跟随。低于 200px 空间时向上展开。
  const updatePosition = useCallback(() => {
    const rect = rootRef.current?.getBoundingClientRect()
    if (!rect || typeof window === 'undefined') return
    const gap = 4
    // 留出浮层上下 padding / 边框和底部安全距离，内层滚动区最大高度与 Semi Select 默认值 270 一致
    const spaceBelow = window.innerHeight - rect.bottom - gap - 16
    const spaceAbove = rect.top - gap - 16
    const openUp = spaceBelow < 200 && spaceAbove > spaceBelow
    const maxHeight = Math.min(270, Math.max(120, openUp ? spaceAbove : spaceBelow))
    setPosition(
      openUp
        ? {
            left: rect.left,
            width: rect.width,
            bottom: window.innerHeight - rect.top + gap,
            top: undefined,
            maxHeight,
          }
        : {
            left: rect.left,
            width: rect.width,
            top: rect.bottom + gap,
            bottom: undefined,
            maxHeight,
          }
    )
  }, [])

  const openDropdown = useCallback(() => {
    updatePosition()
    setOpen(true)
    setActiveIndex(0)
    setQuery('')
    setComposing(false)
    const focus = () => inputRef.current?.focus()
    if (typeof window !== 'undefined') window.requestAnimationFrame(focus)
  }, [updatePosition])

  useEffect(() => {
    if (!open) return
    updatePosition()
    const onMouseDown = (event: MouseEvent) => {
      const target = event.target as Node
      const inside =
        rootRef.current?.contains(target) || dropdownRef.current?.contains(target)
      if (!inside) close()
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') close()
    }
    const onViewportChange = () => updatePosition()
    document.addEventListener('mousedown', onMouseDown)
    document.addEventListener('keydown', onKeyDown)
    window.addEventListener('resize', onViewportChange)
    window.addEventListener('scroll', onViewportChange, true)
    return () => {
      document.removeEventListener('mousedown', onMouseDown)
      document.removeEventListener('keydown', onKeyDown)
      window.removeEventListener('resize', onViewportChange)
      window.removeEventListener('scroll', onViewportChange, true)
    }
  }, [open, close, updatePosition])

  useEffect(() => {
    if (!open || composing) return
    let cancelled = false
    const controller = new AbortController()
    const keyword = query.trim()
    const defaultKey = `${tidChild}|${tidParent ?? ''}|${titleValue}`

    const load = async () => {
      if (!keyword) {
        const cached = defaultCacheRef.current.get(defaultKey)
        if (cached) {
          setTopics(cached)
          setActiveIndex(0)
          setLoading(false)
          return
        }
      }
      setLoading(true)
      try {
        let options: TopicOption[]
        if (!keyword) {
          const params = new URLSearchParams()
          params.set('title', titleValue)
          if (Number.isFinite(tidChild) && tidChild > 0) {
            params.set('type_id', String(tidChild))
          }
          if (tidParent != null && Number.isFinite(tidParent) && tidParent > 0) {
            params.set('type_pid', String(tidParent))
          }
          options = normalizeTopicList(
            await fetcher(`/bili/archive/topic/list?${params.toString()}`, {
              signal: controller.signal,
            })
          )
          if (!cancelled) defaultCacheRef.current.set(defaultKey, options)
        } else {
          const params = new URLSearchParams({ keywords: keyword })
          options = normalizeTopicSearch(
            await fetcher(`/bili/archive/topic/search?${params.toString()}`, {
              signal: controller.signal,
            })
          )
        }
        if (!cancelled) {
          setTopics(options)
          setActiveIndex(0)
        }
      } catch {
        if (!cancelled) {
          setTopics([])
          setActiveIndex(0)
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    // 输入法组合输入（输入 yuanshen 选词期间）不搜索，等选词落下后再搜。
    // 默认列表打开即取；关键词搜索防抖，连续输入只发最后一次。
    // 关闭下拉或输入变化时中止未完成的请求；旧请求返回时已标记 cancelled，不会覆盖新结果
    const timer = keyword
      ? window.setTimeout(() => {
          void load()
        }, SEARCH_DEBOUNCE_MS)
      : null
    if (timer === null) void load()
    return () => {
      cancelled = true
      if (timer !== null) window.clearTimeout(timer)
      controller.abort()
    }
  }, [open, query, composing, tidChild, tidParent, titleValue])

  const showClear = (hasSelection || (open && query)) && (hovering || open)

  const clear = (event: React.MouseEvent) => {
    event.preventDefault()
    event.stopPropagation()
    if (selectedName) {
      const tags = formApi.getValue('tags')
      formApi.setValue('tags', tagsAfterTopicRemoved(tags, selectedName))
    }
    formApi.setValue('topic_id', null)
    formApi.setValue('topic_name', null)
    formApi.setValue('mission_id', null)
    setQuery('')
    setOpen(false)
  }

  const choose = (topic: TopicOption) => {
    const previousName =
      typeof values?.topic_name === 'string' ? values.topic_name : null
    const tags = formApi.getValue('tags')
    formApi.setValue(
      'tags',
      tagsAfterTopicSelected(tags, previousName, topic.topic_name)
    )
    formApi.setValue('topic_id', topic.topic_id)
    formApi.setValue('topic_name', topic.topic_name)
    formApi.setValue('mission_id', topic.mission_id)
    // 话题名已经作为标签插入，等表单值落到 store 后重新校验标签字段，让「Tag不能为空」立即消失
    window.setTimeout(() => {
      void formApi.validate(['tags']).catch(() => undefined)
    }, 0)
    close()
  }

  return (
    <div ref={rootRef} className={styles.root}>
      <div
        className={`${styles.control} ${open ? styles.controlOpen : ''}`}
        onMouseEnter={() => setHovering(true)}
        onMouseLeave={() => setHovering(false)}
        onClick={() => {
          if (!open) openDropdown()
        }}
      >
        <input
          ref={inputRef}
          className={styles.input}
          value={open ? query : selectedName}
          readOnly={!open}
          placeholder={open ? '输入关键词搜索话题' : '请选择话题'}
          aria-label="参与话题"
          autoComplete="off"
          role="combobox"
          aria-expanded={open}
          aria-haspopup="listbox"
          onChange={(event) => setQuery(event.target.value)}
          onCompositionStart={() => setComposing(true)}
          onCompositionEnd={(event) => {
            setComposing(false)
            const value = event.currentTarget.value
            if (value !== query) setQuery(value)
          }}
          onFocus={() => {
            if (!open) openDropdown()
          }}
          onKeyDown={(event) => {
            if (event.key === 'ArrowDown') {
              event.preventDefault()
              if (topics.length) {
                setActiveIndex((index) => Math.min(topics.length - 1, index + 1))
              }
            } else if (event.key === 'ArrowUp') {
              event.preventDefault()
              if (topics.length) {
                setActiveIndex((index) => Math.max(0, index - 1))
              }
            } else if (event.key === 'Enter') {
              event.preventDefault()
              if (
                !composing &&
                !event.nativeEvent.isComposing &&
                open &&
                topics[activeIndex]
              ) {
                choose(topics[activeIndex])
              }
            }
          }}
        />
        {showClear ? (
          <button
            type="button"
            className={styles.clear}
            aria-label="清除话题"
            onClick={clear}
          >
            <IconClear />
          </button>
        ) : (
          <span className={styles.arrow}>
            <IconChevronDown />
          </span>
        )}
      </div>
      {open && typeof document !== 'undefined'
        ? createPortal(
            <div
              ref={dropdownRef}
              className={styles.dropdown}
              role="listbox"
              aria-label="话题列表"
              style={{
                left: position.left,
                width: position.width,
                top: position.top,
                bottom: position.bottom,
              }}
            >
              <div
                className={styles.listScroll}
                style={{ maxHeight: position.maxHeight }}
              >
                {loading ? (
                  <div className={styles.status}>加载中...</div>
                ) : topics.length === 0 ? (
                  <div className={styles.status}>暂无话题</div>
                ) : (
                  <ul className={styles.list}>
                    {topics.map((topic, index) => {
                      const selected = topic.topic_id === selectedId
                      const focused = index === activeIndex
                      return (
                        <li key={topic.topic_id}>
                          <button
                            type="button"
                            role="option"
                            aria-selected={selected}
                            className={`${styles.option} ${selected ? styles.selected : ''} ${focused ? styles.focused : ''}`}
                            onMouseEnter={() => setActiveIndex(index)}
                            onClick={() => choose(topic)}
                          >
                            <span className={styles.optionIcon}>
                              {selected ? <IconTick /> : null}
                            </span>
                            <span className={styles.optionName}>{topic.topic_name}</span>
                            {topic.isActivity ? (
                              <span className={styles.optionBadge}>活动</span>
                            ) : null}
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>
            </div>,
            document.body
          )
        : null}
    </div>
  )
}
