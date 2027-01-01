'use client'
import { useMemo, useState } from 'react'
import useSWR from 'swr'
import { useRouter } from 'next/navigation'
import {
  Button,
  Input,
  Pagination,
  Popconfirm,
  RadioGroup,
  Spin,
  Table,
  Toast,
  Typography,
} from '@douyinfe/semi-ui'
import {
  Ban,
  CheckCircle2,
  CircleAlert,
  Clock3,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import RuntimeHeader from '@/app/ui/runtime/RuntimeHeader'
import dc from '@/app/ui/data-card.module.scss'
import { apiFetch, fetcher } from '@/app/lib/api-streamer'
import { humDate } from '@/app/lib/utils'
import styles from './page.module.scss'

const { Text } = Typography

interface AuditEntry {
  id: number
  /** Unix 秒 */
  at: number
  ip: string
  username: string
  method: 'password' | 'passkey'
  outcome: 'success' | 'failure' | 'blocked'
  reason: string
}

interface AuditResponse {
  items: AuditEntry[]
  total: number
}

interface IpBan {
  ip: string
  created_at: number
  created_by: string
}

type OutcomeFilter = 'all' | AuditEntry['outcome']

const DEFAULT_PAGE_SIZE = 20
const DEFAULT_BAN_PAGE_SIZE = 5
const PAGE_SIZE_OPTS = [10, 20, 50, 100]
const BAN_PAGE_SIZE_OPTS = [5, 10, 20, 50]
const RETENTION_LIMIT_LABEL = '10,000'

const OUTCOME_LABELS: Record<AuditEntry['outcome'], string> = {
  success: '成功',
  failure: '失败',
  blocked: '已拦截',
}

const OUTCOME_ICONS: Record<AuditEntry['outcome'], typeof CheckCircle2> = {
  success: CheckCircle2,
  failure: XCircle,
  blocked: ShieldAlert,
}

const OUTCOME_CLASSNAMES: Record<AuditEntry['outcome'], string> = {
  success: styles.outcomeSuccess,
  failure: styles.outcomeFailure,
  blocked: styles.outcomeBlocked,
}

const METHOD_LABELS: Record<AuditEntry['method'], string> = {
  password: '密码',
  passkey: '通行密钥',
}

const REASON_LABELS: Record<string, string> = {
  invalid_credentials: '账号或密码错误',
  rate_limited: '尝试过于频繁，已被限流',
  busy: '登录请求繁忙',
  error: '服务异常',
  invalid_challenge: '挑战无效或已过期',
  invalid_credential: '凭据数据无效',
  unknown_credential: '未知或已移除的通行密钥',
  assertion_rejected: '通行密钥校验失败',
  user_mismatch: '通行密钥与账号不匹配',
  account_disabled: '账号已禁用',
  session_error: '建立会话失败',
  ip_banned: 'IP 已被封禁',
}

/** 调用管理接口；失败时抛出带服务端中文提示的 Error */
async function call(
  method: string,
  url: string,
  body: unknown,
  onUnauthorized: () => void,
) {
  const res = await apiFetch(url, {
    method,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (res.status === 401) {
    onUnauthorized()
    throw new Error('登录已失效')
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null)
    throw new Error(data?.message || `操作失败（HTTP ${res.status}）`)
  }
  return res
}

function reasonText(reason: string) {
  if (!reason) return null
  return <span className={styles.reasonText} title={reason}>{REASON_LABELS[reason] ?? reason}</span>
}

function OutcomeBadge({ value }: { value: AuditEntry['outcome'] }) {
  const Icon = OUTCOME_ICONS[value] ?? ShieldAlert
  return (
    <span className={`${styles.outcomeBadge} ${OUTCOME_CLASSNAMES[value] ?? ''}`}>
      <Icon size={16} strokeWidth={1.75} aria-hidden="true" />
      {OUTCOME_LABELS[value] ?? value}
    </span>
  )
}

export default function LoginAuditPage() {
  const router = useRouter()
  const request = (method: string, url: string, body?: unknown) =>
    call(method, url, body, () => {
      router.push(`/login?next=${encodeURIComponent(window.location.pathname)}`)
    })

  const [page, setPage] = useState(0)
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE)
  const [banPage, setBanPage] = useState(1)
  const [banPageSize, setBanPageSize] = useState(DEFAULT_BAN_PAGE_SIZE)
  const [outcome, setOutcome] = useState<OutcomeFilter>('all')
  const [ipInput, setIpInput] = useState('')
  const [ipFilter, setIpFilter] = useState('')

  const [banIp, setBanIp] = useState('')
  const [banning, setBanning] = useState(false)
  const [pendingIp, setPendingIp] = useState<string | null>(null)
  const [refreshing, setRefreshing] = useState(false)

  const query = new URLSearchParams({
    limit: String(pageSize),
    offset: String(page * pageSize),
  })
  if (outcome !== 'all') query.set('outcome', outcome)
  if (ipFilter) query.set('ip', ipFilter)
  const auditKey = `/v1/login-audit?${query.toString()}`
  const bansKey = '/v1/login-ip-bans'

  const {
    data: audit,
    error: auditError,
    isLoading: auditLoading,
    mutate: mutateAudit,
  } = useSWR<AuditResponse>(auditKey, fetcher, { keepPreviousData: true })
  const {
    data: bans,
    error: bansError,
    isLoading: bansLoading,
    mutate: mutateBans,
  } = useSWR<IpBan[]>(bansKey, fetcher)

  const bannedSet = useMemo(() => new Set((bans ?? []).map((ban) => ban.ip)), [bans])
  const maxBanPage = Math.max(1, Math.ceil((bans?.length ?? 0) / banPageSize))
  const currentBanPage = Math.min(banPage, maxBanPage)
  const hasActiveFilter = outcome !== 'all' || Boolean(ipFilter)

  const refresh = async () => {
    setRefreshing(true)
    try {
      await Promise.all([
        mutateAudit().catch(() => undefined),
        mutateBans().catch(() => undefined),
      ])
    } finally {
      setRefreshing(false)
    }
  }

  const run = async (action: () => Promise<unknown>, success: string, targetIp?: string) => {
    if (targetIp) setPendingIp(targetIp)
    try {
      await action()
      Toast.success(success)
      refresh()
    } catch (e) {
      Toast.error((e as Error).message)
    } finally {
      if (targetIp) setPendingIp(null)
    }
  }

  const submitBan = async () => {
    const ip = banIp.trim()
    if (!ip || banning) return
    setBanning(true)
    try {
      await request('POST', bansKey, { ip })
      Toast.success(`已封禁 ${ip}`)
      setBanIp('')
      refresh()
    } catch (e) {
      Toast.error((e as Error).message)
    } finally {
      setBanning(false)
    }
  }

  const quickBan = (ip: string) =>
    run(() => request('POST', bansKey, { ip }), `已封禁 ${ip}`, ip)

  const unban = (ip: string) =>
    run(() => request('DELETE', `${bansKey}/${encodeURIComponent(ip)}`), `已解封 ${ip}`, ip)

  const applyFilter = () => {
    setPage(0)
    setIpFilter(ipInput.trim())
  }

  const clearIpFilter = () => {
    setPage(0)
    setIpInput('')
    setIpFilter('')
  }

  const resetFilter = () => {
    setPage(0)
    setOutcome('all')
    setIpInput('')
    setIpFilter('')
  }

  const renderBanAction = (ip: string, withLoading = false) => {
    const isPending = pendingIp === ip
    return (
      <Popconfirm
        title={`解封 ${ip}？`}
        content="解封后，该 IP 可以立即重新尝试登录。"
        okText="解封"
        cancelText="取消"
        onConfirm={() => unban(ip)}
        disabled={isPending}
      >
        <Button
          size="small"
          theme="borderless"
          type="primary"
          loading={withLoading && isPending}
          disabled={isPending}
        >
          解封
        </Button>
      </Popconfirm>
    )
  }

  const banColumns = [
    {
      key: 'ban_ip',
      title: 'IP 地址',
      dataIndex: 'ip',
      width: '30%',
      render: (ip: string) => <span className={styles.ipAddress}>{ip}</span>,
    },
    {
      key: 'ban_created_by',
      title: '来源',
      dataIndex: 'created_by',
      width: '22%',
      render: (name: string) =>
        name === '系统自动' ? (
          <span className={styles.neutralTag}>系统自动</span>
        ) : name ? (
          <span className={styles.operatorName}>{name}</span>
        ) : (
          <span className={styles.mutedDash}>—</span>
        ),
    },
    {
      key: 'ban_created_at',
      title: '封禁时间',
      dataIndex: 'created_at',
      width: '32%',
      render: (t: number) => <span className={styles.timeText}>{humDate(t)}</span>,
    },
    {
      key: 'ban_action',
      title: '操作',
      dataIndex: 'ip',
      width: '16%',
      render: (ip: string) => renderBanAction(ip, true),
    },
  ]

  const auditColumns = [
    {
      key: 'audit_at',
      title: '时间',
      dataIndex: 'at',
      width: '16%',
      render: (t: number) => (
        <span className={styles.timeText} title={new Date(t * 1000).toLocaleString('zh-CN')}>
          {humDate(t)}
        </span>
      ),
    },
    {
      key: 'audit_ip',
      title: 'IP 地址',
      dataIndex: 'ip',
      width: '20%',
      render: (ip: string) => (
        <div className={styles.ipCell}>
          <span className={styles.ipAddress}>{ip || <span className={styles.mutedDash}>未知</span>}</span>
          {ip && bannedSet.has(ip) ? <span className={styles.bannedTag}>已封禁</span> : null}
        </div>
      ),
    },
    {
      key: 'audit_username',
      title: '账户',
      dataIndex: 'username',
      width: '12%',
      render: (name: string) =>
        name ? (
          <Text ellipsis={{ showTooltip: true }} className={styles.accountText}>
            {name}
          </Text>
        ) : (
          <span className={styles.mutedDash}>—</span>
        ),
    },
    {
      key: 'audit_method',
      title: '登录方式',
      dataIndex: 'method',
      width: '11%',
      render: (method: AuditEntry['method']) => (
        <span className={styles.neutralTag}>{METHOD_LABELS[method] ?? method}</span>
      ),
    },
    {
      key: 'audit_outcome',
      title: '结果',
      dataIndex: 'outcome',
      width: '11%',
      render: (value: AuditEntry['outcome']) => <OutcomeBadge value={value} />,
    },
    {
      key: 'audit_reason',
      title: '原因说明',
      dataIndex: 'reason',
      width: '21%',
      render: (reason: string) => reasonText(reason),
    },
    {
      key: 'audit_action',
      title: '操作',
      dataIndex: 'ip',
      width: '9%',
      render: (ip: string) => {
        if (!ip) return null
        if (bannedSet.has(ip)) return renderBanAction(ip)
        const isPending = pendingIp === ip
        return (
          <Popconfirm
            title={`封禁 ${ip}？`}
            content="封禁后该 IP 将无法登录任何账号，可随时在上方解封。"
            okText="封禁"
            cancelText="取消"
            okType="danger"
            onConfirm={() => quickBan(ip)}
            disabled={isPending}
          >
            <Button
              size="small"
              theme="borderless"
              type="danger"
              loading={isPending}
              disabled={isPending}
            >
              封禁
            </Button>
          </Popconfirm>
        )
      },
    },
  ]

  let auditBody
  if (auditLoading && !audit) {
    auditBody = (
      <div className={styles.stateBox}>
        <Spin size="large" />
      </div>
    )
  } else if (auditError) {
    auditBody = (
      <div className={styles.stateBox}>
        <CircleAlert size={36} strokeWidth={1.5} className={styles.errorIcon} aria-hidden="true" />
        <p className={styles.stateTitle}>审计记录加载失败</p>
        <p className={styles.stateDesc}>{(auditError as Error).message || '无法连接后端服务，请稍后重试。'}</p>
        <Button theme="light" type="primary" onClick={() => mutateAudit()}>
          重新加载
        </Button>
      </div>
    )
  } else if (!audit || audit.items.length === 0) {
    auditBody = (
      <div className={styles.stateBox}>
        <Clock3 size={36} strokeWidth={1.5} className={styles.stateIcon} aria-hidden="true" />
        <p className={styles.stateTitle}>{hasActiveFilter ? '没有符合条件的记录' : '暂无登录记录'}</p>
        <p className={styles.stateDesc}>
          {hasActiveFilter
            ? '尝试更换结果类型或 IP 地址后重新查询。'
            : '登录成功、失败或被拦截的记录会显示在这里。'}
        </p>
        {hasActiveFilter ? (
          <Button theme="light" onClick={resetFilter}>
            清除筛选条件
          </Button>
        ) : null}
      </div>
    )
  } else {
    auditBody = (
      <>
        <div className={styles.tableScroll}>
          <Table
            className={`${styles.table} ${styles.auditTable}`}
            columns={auditColumns}
            dataSource={audit.items}
            rowKey="id"
            size="middle"
            loading={auditLoading}
            pagination={false}
          />
        </div>
        <div className={styles.pagerBar}>
          <span className={styles.pagerInfo}>
            显示第 {page * pageSize + 1}-{Math.min((page + 1) * pageSize, audit.total)} 条，共 {audit.total.toLocaleString('zh-CN')} 条
          </span>
          <Pagination
            currentPage={page + 1}
            pageSize={pageSize}
            total={audit.total}
            showSizeChanger
            pageSizeOpts={PAGE_SIZE_OPTS}
            onPageChange={(next: number) => setPage(next - 1)}
            onPageSizeChange={(size: number) => {
              setPageSize(size)
              setPage(0)
            }}
          />
        </div>
      </>
    )
  }

  return (
    <>
      <RuntimeHeader
        active="audit"
        actions={
          <Button
            theme="borderless"
            icon={<RefreshCw size={16} strokeWidth={1.75} aria-hidden="true" />}
            onClick={refresh}
            loading={refreshing}
          >
            刷新
          </Button>
        }
      />
      <div className={dc.content}>
        <section className={styles.summaryStrip} aria-label="登录审计概览">
          <div className={styles.summaryItem}>
            <span className={styles.summaryLabel}>{hasActiveFilter ? '筛选结果' : '累计审计记录'}</span>
            <span className={styles.summaryValue}>{audit ? audit.total.toLocaleString('zh-CN') : '—'}</span>
          </div>
          <div className={styles.summaryItem}>
            <span className={styles.summaryLabel}>已封禁 IP</span>
            <span className={styles.summaryValue}>{bans ? bans.length.toLocaleString('zh-CN') : '—'}</span>
          </div>
          <div className={styles.summaryItem}>
            <span className={styles.summaryLabel}>记录保留上限</span>
            <span className={styles.summaryValue}>
              {RETENTION_LIMIT_LABEL} <small className={styles.summaryUnit}>条</small>
            </span>
          </div>
        </section>

        <section className={`${dc.card} ${styles.sectionCard}`} aria-labelledby="ban-section-title">
          <div className={styles.sectionHeader}>
            <div className={styles.sectionHeading}>
              <h2 id="ban-section-title" className={styles.sectionTitle}>IP 黑名单</h2>
              <p className={styles.sectionDesc}>
                封禁持续生效直至手动解封；同一 IP 跨账户尝试失败达到上限时会自动封禁。
              </p>
            </div>
            {bans ? <span className={styles.sectionMeta}>共 {bans.length} 条</span> : null}
          </div>

          <div className={styles.banToolbar}>
            <Input
              className={styles.banIpInput}
              prefix={<Ban size={16} strokeWidth={1.75} aria-hidden="true" />}
              value={banIp}
              onChange={setBanIp}
              placeholder="输入 IP 地址封禁"
              aria-label="要封禁的 IP 地址"
            />
            <Popconfirm
              title={`封禁 ${banIp.trim() || '该 IP'}？`}
              content="封禁后该 IP 将无法登录任何账号，可随时手动解封。"
              okText="封禁"
              cancelText="取消"
              okType="danger"
              onConfirm={submitBan}
              disabled={!banIp.trim() || banning}
            >
              <Button
                type="danger"
                theme="solid"
                icon={<Ban size={16} strokeWidth={1.75} aria-hidden="true" />}
                loading={banning}
                disabled={!banIp.trim()}
              >
                封禁 IP
              </Button>
            </Popconfirm>
            <p className={styles.toolbarHint}>仅拦截新的登录尝试，不影响该 IP 已登录的会话。</p>
          </div>

          {bansError ? (
            <div className={styles.stateBox}>
              <CircleAlert size={36} strokeWidth={1.5} className={styles.errorIcon} aria-hidden="true" />
              <p className={styles.stateTitle}>黑名单加载失败</p>
              <p className={styles.stateDesc}>{(bansError as Error).message || '无法获取已封禁的 IP。'}</p>
              <Button theme="light" type="primary" onClick={() => mutateBans()}>
                重新加载
              </Button>
            </div>
          ) : bansLoading && !bans ? (
            <div className={styles.stateBox}>
              <Spin size="large" />
            </div>
          ) : !bans || bans.length === 0 ? (
            <div className={styles.stateBox}>
              <ShieldCheck size={36} strokeWidth={1.5} className={styles.okIcon} aria-hidden="true" />
              <p className={styles.stateTitle}>当前没有已封禁的 IP</p>
              <p className={styles.stateDesc}>需要限制异常来源时，可在上方输入 IP 地址封禁。</p>
            </div>
          ) : (
            <>
              <div className={styles.tableScroll}>
                <Table
                  className={`${styles.table} ${styles.banTable}`}
                  columns={banColumns}
                  dataSource={bans.slice(
                    (currentBanPage - 1) * banPageSize,
                    currentBanPage * banPageSize,
                  )}
                  rowKey="ip"
                  size="middle"
                  pagination={false}
                />
              </div>
              <div className={styles.pagerBar}>
                <span className={styles.pagerInfo}>
                  显示第 {(currentBanPage - 1) * banPageSize + 1}-
                  {Math.min(currentBanPage * banPageSize, bans.length)} 条，共 {bans.length} 条
                </span>
                <Pagination
                  currentPage={currentBanPage}
                  pageSize={banPageSize}
                  total={bans.length}
                  showSizeChanger
                  pageSizeOpts={BAN_PAGE_SIZE_OPTS}
                  onPageChange={(next: number) => setBanPage(next)}
                  onPageSizeChange={(size: number) => {
                    setBanPageSize(size)
                    setBanPage(1)
                  }}
                />
              </div>
            </>
          )}
        </section>

        <section className={`${dc.card} ${styles.sectionCard}`} aria-labelledby="audit-section-title">
          <div className={styles.sectionHeader}>
            <div className={styles.sectionHeading}>
              <h2 id="audit-section-title" className={styles.sectionTitle}>登录审计记录</h2>
              <p className={styles.sectionDesc}>查看账号密码与通行密钥的登录尝试，并对异常来源直接封禁。</p>
            </div>
            {audit ? <span className={styles.sectionMeta}>共 {audit.total.toLocaleString('zh-CN')} 条</span> : null}
          </div>

          <div className={styles.filterBar}>
            <RadioGroup
              type="button"
              value={outcome}
              onChange={(e) => {
                setPage(0)
                setOutcome(e.target.value as OutcomeFilter)
              }}
              options={[
                { value: 'all', label: '全部' },
                { value: 'success', label: '成功' },
                { value: 'failure', label: '失败' },
                { value: 'blocked', label: '已拦截' },
              ]}
              aria-label="按登录结果筛选"
            />
            <div className={styles.filterActions}>
              <Input
                className={styles.filterIpInput}
                prefix={<Search size={16} strokeWidth={1.75} aria-hidden="true" />}
                value={ipInput}
                onChange={setIpInput}
                onEnterPress={applyFilter}
                onClear={clearIpFilter}
                placeholder="筛选 IP 地址"
                showClear
                aria-label="按 IP 地址筛选"
              />
              <Button type="primary" onClick={applyFilter}>
                查询
              </Button>
              {hasActiveFilter ? (
                <Button theme="borderless" onClick={resetFilter}>
                  重置
                </Button>
              ) : null}
            </div>
          </div>
          {auditBody}
        </section>
      </div>
    </>
  )
}
