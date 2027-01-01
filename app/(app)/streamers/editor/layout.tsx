import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = { title: '直播间编辑' }

export default function Layout({ children }: { children: ReactNode }) {
  return <>{children}</>
}
