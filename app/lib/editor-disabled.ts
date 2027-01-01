'use client'
import { Notification } from '@douyinfe/semi-ui'

/** 禁用剪辑台时统一的说明文案（后端 403 的 message 与此一致）。 */
export const EDITOR_DISABLED_MESSAGE = '剪辑台已被禁用，请在「空间配置」→「其他设置」中重新启用。'

/** 在页面顶部弹出 Semi Notification 提示（class 含 semi-notification-notice-inner）。 */
export function notifyEditorDisabled() {
  Notification.warning({
    id: 'editor-disabled',
    position: 'top',
    title: '剪辑台已被禁用',
    content: EDITOR_DISABLED_MESSAGE,
    duration: 4,
  })
}

/** 是否为剪辑台前端路由（/workbench 及其子页面）。 */
export function isWorkbenchPath(pathname: string): boolean {
  return pathname === '/workbench' || pathname.startsWith('/workbench/')
}
