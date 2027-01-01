import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = { title: '更新日志' }

export default function Layout({ children }: { children: ReactNode }) {
  return <>{children}</>
}
