'use client'
import { useEffect } from 'react'
import { Empty } from '@douyinfe/semi-ui'
import { EDITOR_DISABLED_MESSAGE, notifyEditorDisabled } from '@/app/lib/editor-disabled'

/** 直接访问剪辑台页面且功能已被禁用时的占位。 */
export default function EditorDisabled() {
  useEffect(() => {
    notifyEditorDisabled()
  }, [])
  return (
    <div style={{ padding: '64px 0', textAlign: 'center' }}>
      <Empty title="剪辑台已被禁用" description={EDITOR_DISABLED_MESSAGE} />
    </div>
  )
}
