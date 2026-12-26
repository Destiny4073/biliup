'use client'
import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react'
import { archiveHref } from '@/app/lib/replay'
import { useSearchParams } from 'next/navigation'
import Link from 'next/link'
import { Checkbox, Select } from '@douyinfe/semi-ui'
import { ChevronRight } from 'lucide-react'
import { apiFetch, fetcher, handleResponse } from '@/app/lib/api-streamer'
import { apiResourceUrl } from '@/app/lib/renders'
import { clipUrl, downloadClip, usePolled, type Clip } from '@/app/lib/clips'
import {
  displayOutput as display,
  outputLabels as labels,
  outputArchive,
  outputClip,
  outputHref,
  outputEditorHref,
  type OutputEntry as Entry,
} from '@/app/lib/outputs'
import { PublishDrawer, type PublishTarget } from '@/app/ui/publish/PublishDrawer'
import { PublishOutput } from './PublishOutput'
import { publishable, publicationLabels } from '@/app/lib/output-publish'
import { MAX_BATCH } from '@/app/lib/publish'
import { formatSpan } from '@/app/lib/sessions'
import { recordingEditorHref } from '@/app/lib/workbench'
import { AutomaticProcessing } from './AutomaticProcessing'
import { useMe } from '@/app/lib/use-me'
import { editorText as t, useEditorLanguage } from '@/app/lib/editor/i18n'
import styles from './outputs.module.css'

/** 切片的时间按入点换算成墙钟时间。 */
function clipTime(entry: Entry, sessionStartedAt?: number | null): number {
  if (entry.kind !== 'clip') return entry.created_at
  const startedAt = entry.started_at ?? sessionStartedAt
  return startedAt != null ? startedAt + entry.job.in_ms : entry.created_at
}

export function isOutputEntryActive(entry: Entry): boolean {
  const state = display(entry).state
  if (state === 'queued' || state === 'running') return true
  const pubState = entry.publication?.state
  return pubState === 'uploading' || pubState === 'submitting'
}

export function outputsPollInterval(
  data: { jobs: Entry[]; total: number } | undefined,
  error?: unknown
): number {
  if (error || !data || data.jobs.length === 0) return 0
  return data.jobs.some(isOutputEntryActive) ? 1500 : 0
}

type OutputUnit =
  | { type: 'entry'; entry: Entry }
  | { type: 'clips'; sessionId: number; entries: Entry[] }

/** 把同一场直播的切片收拢成一个可折叠分组，其他条目保持原顺序。 */
export function groupOutputEntries(entries: Entry[]): OutputUnit[] {
  const clipsBySession = new Map<number, Entry[]>()
  for (const entry of entries) {
    if (entry.kind !== 'clip') continue
    const sessionId = entry.job.session_id
    const group = clipsBySession.get(sessionId)
    if (group) group.push(entry)
    else clipsBySession.set(sessionId, [entry])
  }
  const seen = new Set<number>()
  const units: OutputUnit[] = []
  for (const entry of entries) {
    if (entry.kind !== 'clip') {
      units.push({ type: 'entry', entry })
      continue
    }
    const sessionId = entry.job.session_id
    const group = clipsBySession.get(sessionId) ?? [entry]
    if (group.length < 2) {
      units.push({ type: 'entry', entry })
      continue
    }
    if (seen.has(sessionId)) continue
    seen.add(sessionId)
    units.push({ type: 'clips', sessionId, entries: group })
  }
  return units
}

type ClipRowSelection = {
  selecting: boolean
  pickable: boolean
  selected: boolean
  onToggle: (checked: boolean) => void
}

function ClipSessionGroup({
  entries,
  canEdit,
  canSubmit,
  busy,
  onBatchPublish,
  renderRow,
}: {
  entries: Entry[]
  canEdit: boolean
  canSubmit: boolean
  busy: boolean
  onBatchPublish: (clips: Clip[]) => void
  renderRow: (entry: Entry, selection?: ClipRowSelection) => ReactNode
}) {
  const clips = entries.flatMap((entry) => (entry.kind === 'clip' ? [entry.job] : []))
  const sessionId = clips[0]?.session_id ?? 0
  const sessionTitle = entries[0]?.project_name?.trim() || `场次 #${sessionId}`
  const streamerName = entries[0]?.streamer_name?.trim() || ''
  const titleSource = entries[0]?.project_name?.trim() || streamerName || t('Recording')
  const startedAt = entries[0]?.started_at
  const firstClipTime = entries.reduce<number | null>((earliest, entry) => {
    if (entry.kind !== 'clip') return earliest
    const time = clipTime(entry, entry.started_at ?? startedAt)
    return earliest == null || time < earliest ? time : earliest
  }, null)
  const published = clips.filter((clip) => clip.state === 'published').length
  const metaParts: Array<{ key: string; text: string; href?: string }> = []
  const addMetaPart = (key: string, text: string, href?: string) => {
    if (!text) return
    const last = metaParts[metaParts.length - 1]
    if (last?.text === text) {
      if (href && !last.href) last.href = href
      return
    }
    metaParts.push({ key, text, href })
  }
  addMetaPart('streamer', streamerName)
  addMetaPart('title', titleSource, canEdit ? recordingEditorHref(sessionId) : undefined)
  if (firstClipTime != null) addMetaPart('time', new Date(firstClipTime).toLocaleString())
  addMetaPart('count', `${clips.length} 个切片`)
  if (published) addMetaPart('published', `已发布 ${published}`)
  const [open, setOpen] = useState(false)
  const [selecting, setSelecting] = useState(false)
  const [selected, setSelected] = useState<Set<number>>(() => new Set())

  const pickable = (entry: Entry) => {
    if (entry.kind !== 'clip') return false
    return entry.job.state === 'ready' && entry.local_available !== false
  }
  const pickableEntries = entries.filter(pickable)
  const pickedEntries = entries.filter(
    (entry) => entry.kind === 'clip' && selected.has(entry.job.id) && pickable(entry)
  )
  const pickedClips = pickedEntries
    .flatMap((entry) => (entry.kind === 'clip' ? [entry.job] : []))
    .sort((a, b) => a.in_ms - b.in_ms || a.id - b.id)

  const toggle = (id: number, checked: boolean) =>
    setSelected((current) => {
      const next = new Set(current)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  const stopSelecting = () => {
    setSelecting(false)
    setSelected(new Set())
  }
  const openBatch = () => {
    if (!pickedClips.length || pickedClips.length > MAX_BATCH) return
    onBatchPublish(pickedClips)
    stopSelecting()
  }
  const selectAll = () =>
    setSelected(
      new Set(pickableEntries.flatMap((entry) => (entry.kind === 'clip' ? [entry.job.id] : [])))
    )
  const toggleOpen = () => {
    if (open) stopSelecting()
    setOpen(!open)
  }

  return (
    <article className={styles.clipGroup} aria-label={`同场切片 ${sessionTitle}`}>
      <div className={styles.clipGroupHeader}>
        <div className={styles.clipGroupMain}>
          <button
            type="button"
            className={styles.clipGroupTitle}
            aria-expanded={open}
            aria-label={open ? `收起 ${sessionTitle} 的切片` : `展开 ${sessionTitle} 的切片`}
            onClick={toggleOpen}
          >
            <strong title={sessionTitle}>{sessionTitle}</strong>
          </button>
          <span className={styles.clipGroupInfo}>
            <button
              type="button"
              className={styles.clipGroupChevron}
              aria-expanded={open}
              aria-label={open ? `收起 ${sessionTitle} 的切片` : `展开 ${sessionTitle} 的切片`}
              onClick={toggleOpen}
            >
              <ChevronRight size={16} aria-hidden="true" />
            </button>
            <span className={styles.clipGroupMetaText}>
              {metaParts.map((part, index) => (
                <Fragment key={part.key}>
                  {index > 0 && ' · '}
                  {part.href ? (
                    <Link className={styles.source} href={part.href} title={t('Continue editing')}>
                      {part.text}
                    </Link>
                  ) : (
                    part.text
                  )}
                </Fragment>
              ))}
            </span>
          </span>
        </div>
        {canSubmit && pickableEntries.length > 1 ? (
          selecting ? (
            <div className={styles.clipGroupToolbar}>
              <span className={styles.clipGroupMeta}>
                已选 {pickedEntries.length} 个
                {pickedEntries.length > MAX_BATCH ? `（一次最多 ${MAX_BATCH} 个）` : ''}
              </span>
              <button
                type="button"
                className="btn primary"
                disabled={pickedEntries.length === 0 || pickedEntries.length > MAX_BATCH || busy}
                onClick={openBatch}
              >
                集中发布
              </button>
              <button type="button" className="btn" disabled={busy} onClick={selectAll}>
                全选
              </button>
              <button type="button" className="btn" disabled={busy} onClick={stopSelecting}>
                取消
              </button>
            </div>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => {
                setOpen(true)
                setSelecting(true)
              }}
            >
              选择多个切片集中发布
            </button>
          )
        ) : null}
      </div>
      {open ? (
        <div className={styles.clipGroupRows}>
          {entries.map((entry) => {
            const clip = entry.kind === 'clip' ? entry.job : null
            return renderRow(
              entry,
              clip
                ? {
                    selecting,
                    pickable: pickable(entry),
                    selected: selected.has(clip.id),
                    onToggle: (checked) => toggle(clip.id, checked),
                  }
                : undefined
            )
          })}
        </div>
      ) : null}
    </article>
  )
}

export default function Outputs() {
  useEditorLanguage()
  const { can, isLoading: permissionLoading, error: permissionError } = useMe()
  const [state, setState] = useState('')
  const [page, setPage] = useState(0)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState<string>()
  const [publishing, setPublishing] = useState<PublishTarget | null>(null)
  const working = useRef(false)
  const mounted = useRef(true)
  const [publishingOutput, setPublishingOutput] = useState<Entry>()
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const params = useSearchParams()
  const focus = /^(editor|render|clip)-([1-9]\d*)$/.exec(params.get('output') ?? '')
  const view = JSON.stringify([params.toString(), state, page])
  const currentView = useRef(view)
  useEffect(() => {
    currentView.current = view
  }, [view])
  const processingTask = focus ? null : params.get('task')
  const showExports = !processingTask && (!!focus || state !== 'interrupted')
  const filter = state
  const base = '/outputs'
  const { data, error: loadError, mutate, isValidating } = usePolled<{ jobs: Entry[]; total: number }>(
    can('file.view') && showExports
      ? `/v1/outputs?limit=25&offset=${focus ? 0 : page * 25}${!focus && filter ? `&state=${filter}` : ''}${
          focus ? `&kind=${focus[1]}&id=${focus[2]}` : ''
        }`
      : null,
    outputsPollInterval,
    { refreshWhenHidden: false }
  )
  const maxPage = data ? Math.max(0, Math.ceil(data.total / 25) - 1) : page
  if (data && !focus && page > maxPage) setPage(maxPage)
  const canSubmit = can('upload.submit')
  const canEdit = can('clip.edit')

  const run = async (key: string, work: (current: () => boolean) => Promise<void>) => {
    if (working.current) return
    const current = () => mounted.current && currentView.current === view
    working.current = true
    setBusy(key)
    setError('')
    try {
      await work(current)
    } catch (error) {
      if (current()) setError(error instanceof Error ? error.message : String(error))
    } finally {
      working.current = false
      if (mounted.current) setBusy(undefined)
    }
  }
  const action = (entry: Entry, url: string) =>
    run(url, async (current) => {
      const response = await apiFetch(url, {
        method: 'POST',
        ...(entry.kind === 'clip'
          ? {
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ mode: entry.job.mode ?? 'quick' }),
            }
          : {}),
      })
      await handleResponse(response)
      const body = await response.text()
      const result = body ? JSON.parse(body) : null
      void mutate().catch(() => undefined)
      if (!current()) return
      const retry = /^editor-export-([1-9]\d*)$/.exec(result?.jobId ?? '')
      if (retry) {
        setPage(0)
        setState('')
        window.history.pushState(null, '', outputHref('editor', Number(retry[1])))
      } else if (entry.kind === 'render' && url.endsWith('/retry') && Number.isSafeInteger(result?.id)) {
        setPage(0)
        setState('')
        window.history.pushState(null, '', outputHref('render', result.id))
      }
    })
  const publish = (expected: Clip) =>
    run(`publish:${expected.id}`, async (current) => {
      const clip = (await fetcher(clipUrl(expected.id))) as Clip
      if (clip.updated_at !== expected.updated_at || clip.file_name !== expected.file_name) {
        await mutate()
        throw new Error(t('This output changed. Review it before publishing.'))
      }
      if (current()) setPublishing({ clips: [clip], batch: false })
    })

  const renderRow = (entry: Entry, selection?: ClipRowSelection): ReactNode => {
    const item = display(entry)
    const active = item.state === 'queued' || item.state === 'running'
    const clip = outputClip(entry)
    const archive = archiveHref(outputArchive(entry))
    const source = canEdit ? outputEditorHref(entry) : undefined
    const remark = (entry.kind === 'render' ? entry.job.session_name : entry.kind === 'clip' ? entry.streamer_name : '')?.trim() || ''
    const sourceText =
      entry.kind === 'clip'
        ? entry.project_name?.trim() || entry.streamer_name?.trim() || t('Recording')
        : item.source || t('Recording')
    const time = entry.kind === 'clip' ? clipTime(entry, entry.started_at) : entry.created_at
    return (
      <article className={styles.row} key={`${entry.kind}-${entry.id}`}>
        <div className={styles.name}>
          <div className={styles.nameTitle}>
            {selection?.selecting && clip ? (
              <Checkbox
                className={styles.clipSelect}
                checked={selection.selected}
                disabled={!selection.pickable || !!busy}
                onChange={(event) => selection.onToggle(!!event.target.checked)}
                aria-label={`选择切片 ${item.title}`}
              />
            ) : null}
            <strong title={item.title}>{item.title}</strong>
          </div>
          <span>
            {remark && remark !== sourceText ? `${remark} · ` : ''}
            {source ? (
              <Link className={styles.source} href={source} title={t('Continue editing')}>
                {sourceText}
              </Link>
            ) : (
              sourceText
            )}{' '}
            · {new Date(time).toLocaleString()}
          </span>
        </div>
        <div className={styles.status}>
          <span>
            {active && item.stage && !['queued', 'running', 'preparing'].includes(item.stage)
              ? t(item.stage)
              : t(labels[item.state])}
            {active && item.progress != null ? ` ${Math.round(item.progress * 100)}%` : ''}
          </span>
          {active && (
            <>
              <progress aria-label={t('Progress')} max={1} value={item.progress ?? undefined} />
              {item.processed != null && !!item.total && (
                <span>
                  {formatSpan(item.processed)} / {formatSpan(item.total)}
                </span>
              )}
              {item.eta != null && (
                <span>
                  {t('Remaining')} {formatSpan(item.eta)}
                </span>
              )}
            </>
          )}
        </div>
        <div className={styles.actions}>
          {item.url && entry.local_available !== false && (
            <>
              <Link className="btn" href={'/replay?output=' + entry.kind + '-' + entry.id}>
                本地播放
              </Link>
              {entry.kind === 'clip' ? (
                <button
                  className="btn"
                  disabled={!!busy}
                  onClick={() => void run(`download:${entry.id}`, () => downloadClip(entry.job, 'source'))}
                >
                  {t('Download')}
                </button>
              ) : (
                <a className="btn" download href={apiResourceUrl(item.url) + '?attachment=true'}>
                  {t('Download')}
                </a>
              )}
              {entry.kind === 'editor' && entry.job.subtitlesFile && (
                <a className="btn" download href={apiResourceUrl(item.url) + '?attachment=true&subtitles=true'}>
                  {t('Download subtitles')}
                </a>
              )}
            </>
          )}
          {clip && item.state === 'ready' && entry.local_available !== false && canSubmit && (
            <button className="btn" disabled={!!busy} onClick={() => void publish(clip)}>
              {t(clip.archive_bvid ? 'Publish again' : 'Publish')}
            </button>
          )}
          {publishable(entry) &&
            item.state === 'ready' &&
            entry.local_available !== false &&
            canSubmit && (
              <button
                className="btn"
                disabled={
                  !!busy ||
                  (!!entry.publication && ['uploading', 'submitting'].includes(entry.publication.state))
                }
                onClick={() => setPublishingOutput(entry)}
              >
                {t(entry.publication?.state === 'succeeded' ? 'Publish again' : 'Publish')}
              </button>
            )}
          {entry.publication?.task_id && (
            <Link className="btn" href={'/upload-queue?task=' + encodeURIComponent(entry.publication.task_id)}>
              {t(publicationLabels[entry.publication.state])}
            </Link>
          )}
          {entry.local_available === false && <span>文件不可用</span>}
          {archive && (
            <a className="btn" target="_blank" rel="noreferrer" href={archive}>
              {t('View submission')}
            </a>
          )}
          {active && item.cancel && canEdit && (
            <button className="btn" disabled={!!busy} onClick={() => void action(entry, item.cancel!)}>
              {t('Cancel')}
            </button>
          )}
          {entry.retry_id ? (
            <Link className="btn" href={outputHref(entry.kind, entry.retry_id)}>
              {t('View retry')}
            </Link>
          ) : (
            item.retry &&
            ['failed', 'cancelled'].includes(item.state) &&
            canEdit && (
              <button
                className="btn"
                disabled={!!busy}
                title={t('Retry the saved export version and settings')}
                onClick={() => void action(entry, item.retry!)}
              >
                {t('Retry')}
              </button>
            )
          )}
        </div>
        {item.error && (
          <p className={styles.error} role="alert">
            {item.error}
          </p>
        )}
        {!!item.warnings?.length && item.state !== 'failed' && (
          <details className={styles.warnings}>
            <summary>
              {t('Warnings')} ({item.warnings.length})
            </summary>
            <ul>
              {item.warnings.map((warning, index) => (
                <li key={index}>{warning}</li>
              ))}
            </ul>
          </details>
        )}
        {entry.publication?.error && (
          <p className={styles.error} role="alert">
            {entry.publication.error}
          </p>
        )}
      </article>
    )
  }

  if (permissionLoading || permissionError || !can('file.view'))
    return (
      <div className={styles.root}>
        <div className={styles.content}>
          <header className={styles.header}>
            <h1>{t('Processing tasks')}</h1>
          </header>
          <p role={permissionError ? 'alert' : 'status'}>
            {permissionLoading
              ? t('Loading…')
              : permissionError
                ? String(permissionError)
                : t('You do not have permission to view outputs.')}
          </p>
        </div>
      </div>
    )

  return (
    <div className={styles.root}>
      <div className={styles.content}>
        <header className={styles.header}>
          <h1>{t('Processing tasks')}</h1>
          {focus || processingTask ? (
            <Link
              className="btn"
              href={base}
              onClick={() => {
                setState('')
                setPage(0)
              }}
            >
              {t('Show all')}
            </Link>
          ) : (
            <Select
              className={styles.statusSelect}
              value={state}
              optionList={[
                { value: '', label: t('All') },
                ...Object.entries({ ...labels, running: 'Processing', interrupted: 'Interrupted' }).map(
                  ([value, label]) => ({ value, label: t(label) })
                ),
              ]}
              onChange={(value) => {
                setState(String(value ?? ''))
                setPage(0)
              }}
              aria-label={t('Status')}
            />
          )}
        </header>
        {!focus && <AutomaticProcessing state={processingTask ? '' : state} taskId={processingTask} />}
        {error && (
          <p className={styles.error} role="alert">
            {error}
          </p>
        )}
        {loadError && (
          <div className={styles.loadError}>
            <p role="alert">{String(loadError)}</p>
            <button
              className="btn"
              disabled={isValidating}
              onClick={() => void mutate().catch(() => undefined)}
            >
              {t('Retry')}
            </button>
          </div>
        )}
        {showExports && !focus && <h2 className={styles.sectionTitle}>{t('Video exports')}</h2>}
        {showExports && !data && !loadError && <p role="status">{t('Loading…')}</p>}
        {showExports && data && !data.jobs.length && (
          <p className={styles.empty}>
            {t(
              focus
                ? 'This output is no longer available.'
                : state
                  ? 'No matching video exports'
                  : 'No video exports yet'
            )}
          </p>
        )}
        {showExports &&
          data &&
          groupOutputEntries(data.jobs).map((unit) =>
            unit.type === 'entry' ? (
              renderRow(unit.entry)
            ) : (
              <ClipSessionGroup
                key={`clips-${unit.sessionId}`}
                entries={unit.entries}
                canEdit={canEdit}
                canSubmit={canSubmit}
                busy={!!busy}
                onBatchPublish={(clips) => setPublishing({ clips, batch: true })}
                renderRow={renderRow}
              />
            )
          )}
        {showExports && !focus && !!data?.total && (
          <footer className={styles.pager}>
            <span>
              {page + 1} / {Math.max(1, Math.ceil(data.total / 25))}
            </span>
            <button className="btn" disabled={!page} onClick={() => setPage(page - 1)}>
              {t('Previous')}
            </button>
            <button
              className="btn"
              disabled={(page + 1) * 25 >= data.total}
              onClick={() => setPage(page + 1)}
            >
              {t('Next')}
            </button>
          </footer>
        )}
        <PublishDrawer
          target={publishing}
          onClose={() => {
            setPublishing(null)
            void mutate()
          }}
        />
        {publishingOutput && (
          <PublishOutput
            entry={publishingOutput}
            onClose={() => {
              setPublishingOutput(undefined)
              void mutate()
            }}
            onSubmitted={() => void mutate()}
          />
        )}
      </div>
    </div>
  )
}
