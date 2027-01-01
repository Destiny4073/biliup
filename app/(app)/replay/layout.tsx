import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = { title: '观看' }

export default function Layout({ children }: { children: ReactNode }) {
  return <>{children}</>
}
