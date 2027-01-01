import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = {
  title: { default: '直播管理', template: '%s - biliup' },
}

export default function Layout({ children }: { children: ReactNode }) {
  return <>{children}</>
}
