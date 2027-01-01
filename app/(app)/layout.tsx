import type { Metadata } from 'next'
import type { ReactNode } from 'react'
import AppShell from './AppShell'

// 首页 `/` 使用 default，其余子路由的标题套用 template；子路由由各自的 layout.tsx 提供标题
export const metadata: Metadata = {
  title: {
    default: '概览',
    template: '%s - biliup',
  },
}

export default function Layout({ children }: { children: ReactNode }) {
  return <AppShell>{children}</AppShell>
}
