'use client'
import type {ReactNode} from 'react'
import Link from 'next/link'
import {Activity} from 'lucide-react'
import {IconCustomerSupport} from '@douyinfe/semi-icons'
import {useMe} from '@/app/lib/use-me'
import PageHeader from '@/app/(app)/components/PageHeader'
import styles from './runtime.module.scss'

export default function RuntimeHeader({active,actions}:{active:'status'|'logs'|'audit';actions?:ReactNode}){
 const {can}=useMe()
 return <><PageHeader title="运行状态" icon={<Activity size={24}/>} actions={actions}/><nav className={styles.tabs} aria-label="运行状态">
  {can('streamer.view')&&<Link href="/runtime" prefetch={false} aria-current={active==='status'?'page':undefined}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M4 5h16M4 12h16M4 19h10M18 15l3 3-3 3"/></svg>状态信息</Link>}
  {can('log.view')&&<Link href="/runtime/logs" prefetch={false} aria-current={active==='logs'?'page':undefined}><IconCustomerSupport/>实时日志</Link>}
  {can('user.manage')&&<Link href="/runtime/audit" prefetch={false} aria-current={active==='audit'?'page':undefined}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 3l7 3v6c0 4.4-3 8.3-7 9.5C8 20.3 5 16.4 5 12V6l7-3z"/><path d="M9.5 12l1.8 1.8 3.4-3.6"/></svg>登录审计</Link>}
 </nav></>
}
