import type { Metadata } from 'next'
import type { ReactNode } from 'react'

export const metadata: Metadata = {
  title: { default: '空间配置', template: '%s - biliup' },
}

export default function Layout({ children }: { children: ReactNode }) {
  return <>{children}</>
}
