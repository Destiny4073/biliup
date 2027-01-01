'use client'
import { Suspense } from 'react'
import { useSearchParams } from 'next/navigation'
import dynamic from 'next/dynamic'
import { parseWorkbenchNumber } from '@/app/lib/workbench'
import { useMe } from '@/app/lib/use-me'
import EditorDisabled from '@/app/ui/editor/EditorDisabled'
const WorkbenchEditor=dynamic(()=>import('@/app/ui/editor/WorkbenchEditor'),{ssr:false})
export default function Workbench(){return <Suspense><Workspace/></Suspense>}
function Workspace(){
 const params=useSearchParams()
 const {me}=useMe()
 if(!me)return null
 if(me.editor_disabled)return <EditorDisabled/>
 return <WorkbenchEditor sourceId={parseWorkbenchNumber(params.get('session'),1)} selectionId={parseWorkbenchNumber(params.get('selection'),1)} projectId={parseWorkbenchNumber(params.get('project'),1)} active initialT={parseWorkbenchNumber(params.get('t'))} initialEnd={parseWorkbenchNumber(params.get('end'))}/>
}
