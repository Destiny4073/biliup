'use client'
// React 19 移除了 react-dom 上的 render/createRoot，Semi 的 Toast / Notification / Spin 等
// 命令式渲染需要先注入 react-dom/client 的 createRoot。放在独立客户端组件里导入，
// 避免根布局变成客户端组件后无法导出 metadata。
import '@douyinfe/semi-ui/react19-adapter'

export default function SemiAdapter() {
  return null
}
