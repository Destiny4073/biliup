'use client'
import { useEffect } from 'react'

type Axis = 'y' | 'x'

interface Bar {
  axis: Axis
  track: HTMLDivElement
  thumb: HTMLDivElement
  hovered: boolean
  dragging: boolean
  hideTimer: number | null
  fadeTimer: number | null
}

interface Target {
  el: HTMLElement
  bars: Partial<Record<Axis, Bar>>
}

interface Geometry {
  left: number
  top: number
  width: number
  height: number
  thumb: number
  offset: number
}

const targets = new Map<HTMLElement, Target>()
let layer: HTMLDivElement | null = null
let lastScrollInputAt = 0
let scrollInputChainUntil = 0
const HIDE_DELAY = 1000
const FADE_DURATION = 240
const SCROLL_INPUT_GAP = 300
const SCROLLBAR_SIZE = 8

function isRoot(el: HTMLElement) {
  return el === document.documentElement
}

function isScroll(style: CSSStyleDeclaration, axis: Axis) {
  const value = axis === 'y' ? style.overflowY : style.overflowX
  return value === 'auto' || value === 'scroll' || value === 'overlay'
}

function px(value: string) {
  const parsed: number = Number.parseFloat(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function scrollState(el: HTMLElement, axis: Axis) {
  if (isRoot(el)) {
    return axis === 'y'
      ? {
          pos: window.scrollY,
          max: Math.max(0, el.scrollHeight - el.clientHeight),
        }
      : {
          pos: window.scrollX,
          max: Math.max(0, el.scrollWidth - el.clientWidth),
        }
  }
  return axis === 'y'
    ? { pos: el.scrollTop, max: Math.max(0, el.scrollHeight - el.clientHeight) }
    : { pos: el.scrollLeft, max: Math.max(0, el.scrollWidth - el.clientWidth) }
}

function setScroll(el: HTMLElement, axis: Axis, value: number) {
  if (isRoot(el)) {
    if (axis === 'y') window.scrollTo(window.scrollX, value)
    else window.scrollTo(value, window.scrollY)
    return
  }
  if (axis === 'y') el.scrollTop = value
  else el.scrollLeft = value
}

function geometry(el: HTMLElement, axis: Axis): Geometry | null {
  if (isRoot(el)) {
    if (axis === 'y') {
      if (el.scrollHeight <= el.clientHeight + 1) return null
      const width = SCROLLBAR_SIZE
      const height = el.clientHeight
      if (height <= 1) return null
      const thumb = Math.max(24, Math.min(height, (el.clientHeight / el.scrollHeight) * height))
      const state = scrollState(el, axis)
      return {
        left: el.clientWidth - width,
        top: 0,
        width,
        height,
        thumb,
        offset: state.max > 0 ? (state.pos / state.max) * (height - thumb) : 0,
      }
    }
    if (el.scrollWidth <= el.clientWidth + 1) return null
    const height = SCROLLBAR_SIZE
    const width = el.clientWidth
    if (width <= 1) return null
    const thumb = Math.max(24, Math.min(width, (el.clientWidth / el.scrollWidth) * width))
    const state = scrollState(el, axis)
    return {
      left: 0,
      top: el.clientHeight - height,
      width,
      height,
      thumb,
      offset: state.max > 0 ? (state.pos / state.max) * (width - thumb) : 0,
    }
  }

  const style = getComputedStyle(el)
  if (!isScroll(style, axis)) return null
  const rect = el.getBoundingClientRect()
  if (rect.width <= 0 || rect.height <= 0) return null
  const bt = px(style.borderTopWidth)
  const br = px(style.borderRightWidth)
  const bb = px(style.borderBottomWidth)
  const bl = px(style.borderLeftWidth)
  if (axis === 'y') {
    if (el.scrollHeight <= el.clientHeight + 1) return null
    const width = SCROLLBAR_SIZE
    const height = rect.height - bt - bb
    if (height <= 1) return null
    const thumb = Math.max(24, Math.min(height, (el.clientHeight / el.scrollHeight) * height))
    const state = scrollState(el, axis)
    return {
      left: rect.right - br - width,
      top: rect.top + bt,
      width,
      height,
      thumb,
      offset: state.max > 0 ? (state.pos / state.max) * (height - thumb) : 0,
    }
  }
  if (el.scrollWidth <= el.clientWidth + 1) return null
  const height = SCROLLBAR_SIZE
  const width = rect.width - bl - br
  if (width <= 1) return null
  const thumb = Math.max(24, Math.min(width, (el.clientWidth / el.scrollWidth) * width))
  const state = scrollState(el, axis)
  return {
    left: rect.left + bl,
    top: rect.bottom - bb - height,
    width,
    height,
    thumb,
    offset: state.max > 0 ? (state.pos / state.max) * (width - thumb) : 0,
  }
}

function applyGeometry(bar: Bar, g: Geometry) {
  bar.track.style.left = `${g.left}px`
  bar.track.style.top = `${g.top}px`
  bar.track.style.width = `${g.width}px`
  bar.track.style.height = `${g.height}px`
  if (bar.axis === 'y') {
    bar.thumb.style.width = '100%'
    bar.thumb.style.height = `${g.thumb}px`
    bar.thumb.style.transform = `translateY(${g.offset}px)`
  } else {
    bar.thumb.style.width = `${g.thumb}px`
    bar.thumb.style.height = '100%'
    bar.thumb.style.transform = `translateX(${g.offset}px)`
  }
}

function clearTimers(bar: Bar) {
  if (bar.hideTimer !== null) {
    window.clearTimeout(bar.hideTimer)
    bar.hideTimer = null
  }
  if (bar.fadeTimer !== null) {
    window.clearTimeout(bar.fadeTimer)
    bar.fadeTimer = null
  }
}

function showBar(bar: Bar) {
  clearTimers(bar)
  bar.track.classList.remove('fading')
  bar.track.classList.add('visible')
}

function scheduleHide(bar: Bar) {
  if (bar.dragging || bar.hovered) return
  clearTimers(bar)
  bar.hideTimer = window.setTimeout(() => {
    bar.hideTimer = null
    if (bar.dragging || bar.hovered) return
    bar.track.classList.remove('visible')
    bar.track.classList.add('fading')
    bar.fadeTimer = window.setTimeout(() => {
      bar.fadeTimer = null
      bar.track.classList.remove('fading')
    }, FADE_DURATION + 40)
  }, HIDE_DELAY)
}

function disposeBar(bar: Bar) {
  clearTimers(bar)
  bar.track.remove()
}

function updateThumbHot(bar: Bar, clientX: number, clientY: number) {
  if (bar.dragging) {
    bar.thumb.classList.add('hot')
    return
  }
  const rect = bar.thumb.getBoundingClientRect()
  const coord = bar.axis === 'y' ? clientY : clientX
  const start = bar.axis === 'y' ? rect.top : rect.left
  const end = bar.axis === 'y' ? rect.bottom : rect.right
  bar.thumb.classList.toggle('hot', coord >= start && coord <= end)
}

function wire(bar: Bar, target: Target) {
  const { track, thumb, axis } = bar
  const el = target.el

  const scrollToPointer = (coord: number, start: number, size: number, thumbSize: number, offset: number) => {
    const room = size - thumbSize
    const state = scrollState(el, axis)
    if (room <= 0 || state.max <= 0) return
    const pos = Math.min(room, Math.max(0, coord - start - offset))
    setScroll(el, axis, (pos / room) * state.max)
    const g = geometry(el, axis)
    if (g) applyGeometry(bar, g)
  }

  track.addEventListener(
    'wheel',
    (event) => {
      event.preventDefault()
      const raw = axis === 'y' ? event.deltaY : event.deltaX || event.deltaY
      const delta = event.deltaMode === 1 ? raw * 16 : raw
      const state = scrollState(el, axis)
      setScroll(el, axis, state.pos + delta)
      const g = geometry(el, axis)
      if (g) applyGeometry(bar, g)
    },
    { passive: false }
  )

  track.addEventListener('pointerenter', (event) => {
    bar.hovered = true
    showBar(bar)
    updateThumbHot(bar, event.clientX, event.clientY)
  })

  track.addEventListener('pointerleave', () => {
    bar.hovered = false
    thumb.classList.remove('hot')
    if (!bar.dragging) scheduleHide(bar)
  })

  track.addEventListener('pointermove', (event) => {
    updateThumbHot(bar, event.clientX, event.clientY)
  })

  const stop = (event: Event) => event.stopPropagation()
  track.addEventListener('mousedown', (event) => {
    event.preventDefault()
    stop(event)
  })
  track.addEventListener('click', stop)
  track.addEventListener('pointerdown', (event) => {
    if (event.button !== 0) return
    event.preventDefault()
    stop(event)
    const tr = track.getBoundingClientRect()
    const th = thumb.getBoundingClientRect()
    const coord = axis === 'y' ? event.clientY : event.clientX
    const start = axis === 'y' ? tr.top : tr.left
    const size = axis === 'y' ? tr.height : tr.width
    const thumbStart = axis === 'y' ? th.top : th.left
    const thumbSize = axis === 'y' ? th.height : th.width
    const onThumb = coord >= thumbStart && coord <= thumbStart + thumbSize
    const offset = onThumb ? coord - thumbStart : thumbSize / 2
    if (!onThumb) scrollToPointer(coord, start, size, thumbSize, offset)
    const pointerId = event.pointerId
    bar.dragging = true
    track.classList.add('dragging')
    thumb.classList.add('hot')
    showBar(bar)
    try {
      track.setPointerCapture(pointerId)
    } catch {
      // 合成事件没有可捕获指针
    }
    const move = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return
      scrollToPointer(axis === 'y' ? ev.clientY : ev.clientX, start, size, thumbSize, offset)
    }
    const up = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return
      bar.dragging = false
      track.classList.remove('dragging')
      track.removeEventListener('pointermove', move)
      track.removeEventListener('pointerup', up)
      track.removeEventListener('pointercancel', up)
      const rect = track.getBoundingClientRect()
      const inside =
        ev.clientX >= rect.left &&
        ev.clientX <= rect.right &&
        ev.clientY >= rect.top &&
        ev.clientY <= rect.bottom
      const isTouch = ev.pointerType !== 'mouse'
      bar.hovered = !isTouch && inside
      if (bar.hovered) updateThumbHot(bar, ev.clientX, ev.clientY)
      else {
        thumb.classList.remove('hot')
        scheduleHide(bar)
      }
    }
    track.addEventListener('pointermove', move)
    track.addEventListener('pointerup', up)
    track.addEventListener('pointercancel', up)
  })
}

function createBar(target: Target, axis: Axis): Bar | null {
  if (!layer) return null
  const track = document.createElement('div')
  track.className = `biliup-sb-track biliup-sb-${axis}`
  const thumb = document.createElement('div')
  thumb.className = 'biliup-sb-thumb'
  track.append(thumb)
  layer.append(track)
  const bar: Bar = {
    axis,
    track,
    thumb,
    hovered: false,
    dragging: false,
    hideTimer: null,
    fadeTimer: null,
  }
  wire(bar, target)
  return bar
}

function sync(el: HTMLElement) {
  const target = targets.get(el)
  if (!target) return
  for (const axis of ['y', 'x'] as Axis[]) {
    const g = geometry(el, axis)
    const bar = target.bars[axis]
    if (!g) {
      if (bar) {
        disposeBar(bar)
        delete target.bars[axis]
      }
      continue
    }
    const next = bar ?? createBar(target, axis)
    if (!next) continue
    target.bars[axis] = next
    applyGeometry(next, g)
  }
}

function register(el: HTMLElement) {
  if (targets.has(el) || el === document.body || el === layer) return
  if (el.closest('.biliup-sb-layer, .overlay-scrollbars, [data-scrollbars="off"]')) return
  if (!isRoot(el)) {
    const style = getComputedStyle(el)
    if (!isScroll(style, 'y') && !isScroll(style, 'x')) return
  }
  targets.set(el, { el, bars: {} })
  sync(el)
}

function registerTree(root: HTMLElement) {
  if (root instanceof HTMLElement) register(root)
  root.querySelectorAll<HTMLElement>('*').forEach((node) => register(node))
}

function cleanupTarget(target: Target) {
  if (target.bars.y) disposeBar(target.bars.y)
  if (target.bars.x) disposeBar(target.bars.x)
}

export default function ScrollbarFade() {
  useEffect(() => {
    layer = document.createElement('div')
    layer.className = 'biliup-sb-layer'
    document.body.append(layer)
    register(document.documentElement)
    registerTree(document.body)

    const observer = new MutationObserver((records) => {
      for (const record of records) {
        for (const node of record.addedNodes) {
          if (node instanceof HTMLElement) {
            registerTree(node)
            let parent = node.parentElement
            while (parent) {
              if (!targets.has(parent)) register(parent)
              else sync(parent)
              parent = parent.parentElement
            }
          }
        }
        for (const node of record.removedNodes) {
          if (!(node instanceof HTMLElement)) continue
          for (const [el, target] of targets) {
            if (el === node || node.contains(el)) {
              cleanupTarget(target)
              targets.delete(el)
            }
          }
        }
      }
    })
    observer.observe(document.body, { childList: true, subtree: true })

    const onScroll = (event: Event) => {
      const raw = event.target
      const el =
        raw === document
          ? document.documentElement
          : raw instanceof HTMLElement
            ? raw
            : null
      if (!el) return
      if (!targets.has(el)) register(el)
      sync(el)

      // 触摸滑动/鼠标滚轮不经过滚动条轨道，滚动时短暂显示、停止后延迟渐隐
      const now = performance.now()
      if (now - lastScrollInputAt < SCROLL_INPUT_GAP || now < scrollInputChainUntil) {
        scrollInputChainUntil = now + SCROLL_INPUT_GAP
        const target = targets.get(el)
        if (target) {
          for (const bar of [target.bars.y, target.bars.x]) {
            if (!bar) continue
            showBar(bar)
            scheduleHide(bar)
          }
        }
      }
    }
    const onScrollInput = (event: Event) => {
      if (event.type === 'wheel' || (event as PointerEvent).pointerType === 'touch') {
        lastScrollInputAt = performance.now()
      }
    }
    const onResize = () => {
      for (const el of targets.keys()) sync(el)
    }
    document.addEventListener('scroll', onScroll, { capture: true, passive: true })
    document.addEventListener('wheel', onScrollInput, { capture: true, passive: true })
    document.addEventListener('pointerdown', onScrollInput, { capture: true, passive: true })
    document.addEventListener('pointermove', onScrollInput, { capture: true, passive: true })
    document.addEventListener('pointerup', onScrollInput, { capture: true, passive: true })
    document.addEventListener('pointercancel', onScrollInput, { capture: true, passive: true })
    window.addEventListener('scroll', onScroll, { passive: true })
    window.addEventListener('resize', onResize)
    const timer = window.setInterval(() => {
      for (const [el, target] of targets) {
        if (!el.isConnected) {
          cleanupTarget(target)
          targets.delete(el)
          continue
        }
        sync(el)
      }
    }, 250)

    return () => {
      observer.disconnect()
      window.clearInterval(timer)
      document.removeEventListener('scroll', onScroll, true)
      document.removeEventListener('wheel', onScrollInput, true)
      document.removeEventListener('pointerdown', onScrollInput, true)
      document.removeEventListener('pointermove', onScrollInput, true)
      document.removeEventListener('pointerup', onScrollInput, true)
      document.removeEventListener('pointercancel', onScrollInput, true)
      window.removeEventListener('scroll', onScroll)
      window.removeEventListener('resize', onResize)
      for (const target of targets.values()) cleanupTarget(target)
      targets.clear()
      layer?.remove()
      layer = null
      lastScrollInputAt = 0
      scrollInputChainUntil = 0
    }
  }, [])

  return null
}
