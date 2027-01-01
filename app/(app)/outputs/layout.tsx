import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = { title: '压制与导出' }

export default function Layout({ children }: { children: ReactNode }) {
  return <>{children}</>
}
