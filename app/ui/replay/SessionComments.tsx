import { useEffect, useMemo, useRef, useState } from 'react'
import { apiFetch, handleResponse } from '@/app/lib/api-streamer'
import { sessionSegmentMediaPath, type SegmentView } from '@/app/lib/sessions'
import styles from './playback.module.scss'

interface Comment {
  key: string
  at: number
  /** 排队后的实际开始显示时间 */
  start: number
  text: string
  /** 0 滚动；1 顶部固定；2 底部固定 */
  mode: 0 | 1 | 2
  color: string
  /** 占用的轨道 */
  lane: number
}

const SCROLL_MS = 7000
const FIXED_MS = 4000
const MAX_VISIBLE = 120
const SCROLL_LANES = 8
const FIXED_LANES = 3
/** 估算舞台宽度（px），用于计算一条弹幕多久能完全进入画面 */
const ASSUMED_WIDTH = 500
/** 同轨拥挤时最多排队多久，超过就丢弃，避免后续弹幕不断延后 */
const MAX_DELAY_MS = 3000

function comments(xml: string): Comment[] {
  const parse = (text: string) => new DOMParser().parseFromString(text, 'application/xml')
  const preview = parse(xml)
  const source = preview.querySelector('i > biliup-source')
  const data = source ? parse(source.textContent) : preview
  if (data.documentElement.localName !== 'i') throw new Error('弹幕 XML 格式不受支持')
  const rows = Array.from(data.querySelectorAll('i > d[p]'), (node, index) => {
    const parts = node.getAttribute('p')!.split(',')
    const rawMode = Number(parts[1] ?? 1)
    const rawColor = Number(parts[3] ?? 0xffffff)
    const at = Number(parts[0]) * 1000
    return {
      key: `${index}-${node.getAttribute('p')}`,
      at,
      start: at,
      text: node.textContent ?? '',
      mode: (rawMode === 4 ? 2 : rawMode === 5 ? 1 : 0) as Comment['mode'],
      color: Number.isFinite(rawColor)
        ? `#${(rawColor & 0xffffff).toString(16).padStart(6, '0')}`
        : '#ffffff',
      lane: 0,
    }
  })
    .filter(item => Number.isFinite(item.at) && item.at >= 0 && item.text)
    .sort((a, b) => a.at - b.at)

  // 给每条弹幕安排轨道和出现时间。同轨上一条还没完全进入画面时，新弹幕排队等它，避免叠在一起；
  // 同一时刻涌入大量弹幕（如进房补发的历史消息）会按轨道分批错开出现。
  const scrollFree = Array.from({ length: SCROLL_LANES }, () => Number.NEGATIVE_INFINITY)
  const topFree = Array.from({ length: FIXED_LANES }, () => Number.NEGATIVE_INFINITY)
  const bottomFree = Array.from({ length: FIXED_LANES }, () => Number.NEGATIVE_INFINITY)
  const result: Comment[] = []
  for (const row of rows) {
    if (row.mode === 0) {
      let lane = scrollFree.findIndex(free => free <= row.at)
      if (lane < 0) lane = scrollFree.indexOf(Math.min(...scrollFree))
      const start = Math.max(row.at, scrollFree[lane])
      if (start - row.at > MAX_DELAY_MS) continue
      row.lane = lane
      row.start = start
      const width = Math.max(1, [...row.text].length) * 20
      const enterMs = (SCROLL_MS * width) / (ASSUMED_WIDTH + width)
      scrollFree[lane] = start + Math.max(400, enterMs + 100)
    } else {
      const free = row.mode === 1 ? topFree : bottomFree
      let lane = free.findIndex(time => time <= row.at)
      if (lane < 0) lane = free.indexOf(Math.min(...free))
      const start = Math.max(row.at, free[lane])
      if (start - row.at > MAX_DELAY_MS) continue
      row.lane = lane
      row.start = start
      // 固定弹幕显示满 FIXED_MS 才让出轨道，同轨前后两条不会叠在一起
      free[lane] = start + FIXED_MS
    }
    result.push(row)
  }
  return result.sort((a, b) => a.start - b.start || a.at - b.at)
}

export default function SessionComments({
  session,
  segment,
  at,
  playing,
}: {
  session: number
  segment: SegmentView
  at: number
  playing: boolean
}) {
  const [rows, setRows] = useState<Comment[]>([])
  const [error, setError] = useState('')
  const url = sessionSegmentMediaPath(session, segment, 'danmaku')
  const containerRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const controller = new AbortController()
    async function load() {
      const response = await apiFetch(url, { signal: controller.signal })
      await handleResponse(response)
      const rows = comments(await response.text())
      if (!controller.signal.aborted) {
        setRows(rows)
        setError('')
      }
    }
    void load().catch(e => {
      if (!controller.signal.aborted) setError(String(e.message))
    })
    return () => controller.abort()
  }, [url])
  const elapsed = at - segment.start_ms
  const candidates = useMemo(() => {
    if (!rows.length || !Number.isFinite(elapsed)) return []
    const from = elapsed - SCROLL_MS - 1000
    const until = elapsed + 1500
    let lo = 0
    let hi = rows.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (rows[mid].start < from) lo = mid + 1
      else hi = mid
    }
    let end = lo
    hi = rows.length
    while (end < hi) {
      const mid = (end + hi) >> 1
      if (rows[mid].start <= until) end = mid + 1
      else hi = mid
    }
    return rows.slice(Math.max(lo, end - MAX_VISIBLE), end)
  }, [rows, elapsed])
  // 逐帧按播放时间定位，避免依赖 timeupdate 频率和 CSS 过渡造成起步露头、停顿
  useEffect(() => {
    const anchor = { elapsed, wall: performance.now() }
    const draw = (now: number) => {
      const container = containerRef.current
      if (!container) return
      const current = playing ? anchor.elapsed + Math.max(0, now - anchor.wall) : elapsed
      for (const el of Array.from(container.children) as HTMLDivElement[]) {
        const start = Number(el.dataset.start)
        if (!Number.isFinite(start)) continue
        if (el.dataset.mode === '0') {
          const progress = (current - start) / SCROLL_MS
          if (progress < 0 || progress >= 1) {
            el.style.visibility = 'hidden'
            continue
          }
          el.style.visibility = 'visible'
          el.style.left = `${(1 - progress) * 100}%`
          el.style.transform = `translateX(${-progress * 100}%)`
        } else {
          const age = current - start
          el.style.visibility = age >= 0 && age < FIXED_MS ? 'visible' : 'hidden'
        }
      }
    }
    draw(performance.now())
    if (!playing) return
    let raf = requestAnimationFrame(function loop(now) {
      draw(now)
      raf = requestAnimationFrame(loop)
    })
    return () => cancelAnimationFrame(raf)
  }, [playing, elapsed, rows, error])
  return (
    <div className={styles.comments} ref={containerRef}>
      {error ? (
        <div className={styles.commentError}>{error}</div>
      ) : (
        candidates.map(row => (
          <div
            key={row.key}
            className={row.mode === 0 ? styles.comment : `${styles.comment} ${styles.commentFixed}`}
            data-mode={row.mode}
            data-start={row.start}
            style={
              row.mode === 0
                ? {
                    top: `calc(56px + ${row.lane} * min(7%, 40px))`,
                    color: row.color,
                    visibility: 'hidden',
                  }
                : row.mode === 1
                  ? { top: 68 + row.lane * 32, color: row.color, visibility: 'hidden' }
                  : {
                      bottom: `calc(max(18%, 128px) + ${row.lane * 32}px)`,
                      color: row.color,
                      visibility: 'hidden',
                    }
            }
          >
            {row.text}
          </div>
        ))
      )}
    </div>
  )
}
