'use client'
import React, { useRef } from 'react'
import { Banner, Form, Spin, Toast, Notification, Typography } from '@douyinfe/semi-ui'
import type { FormApi, FormFCChild } from '@douyinfe/semi-ui/lib/es/form'
import { IconPlusCircle } from '@douyinfe/semi-icons'
import { sendRequest, StudioEntity } from '../../../lib/api-streamer'
import useSWRMutation from 'swr/mutation'
import { useRouter } from 'next/navigation'
import TemplateFields, {
  extractTidFromFormValue,
  resolveTemplateHumanType2Field,
} from '../../../ui/TemplateFields'
import { FormPage, usePageLabelPosition } from '@/app/ui/shell'
import { SubmissionLock } from '@/app/lib/submission-lock'
import { useBiliUsers, useHumanType2List, useTypeTree } from '@/app/lib/use-streamers'
import { errorMessage } from '@/app/lib/use-fleet'
import { templateFormDefaults, templateFormPayload } from '@/app/lib/upload-template'
import {
  finishPendingTemplateCover,
  preparePendingTemplateCover,
} from '@/app/ui/TemplateCoverField'

export default function Add() {
  const { Paragraph } = Typography
  const { trigger } = useSWRMutation('/v1/upload/streamers', sendRequest)
  const router = useRouter()
  const api = useRef<FormApi>(undefined)
  const submissionLock = useRef(new SubmissionLock()).current
  const labelPosition = usePageLabelPosition()
  // 没有可用 B 站账号时 /bili/archive/pre 和 human_type2 列表必然失败，SWR 重试期间会把
  // isLoading 重新置为 true，导致整页在加载态和表单之间反复闪烁；等账号列表有数据后再请求
  const { biliUsers } = useBiliUsers()
  const partitionReady = biliUsers.length > 0
  const {
    typeTree,
    isError: typeTreeError,
    isLoading: typeTreeLoading,
  } = useTypeTree(partitionReady)
  const {
    humanType2List,
    isError: humanType2Error,
    isLoading: humanType2Loading,
  } = useHumanType2List(partitionReady)
  const plainTid = !typeTree || typeTree.length === 0
  const { plainHumanType2 } = resolveTemplateHumanType2Field(undefined, humanType2List)
  // 请求失败后的后台重试会再次进入 isLoading，不应把已展示的表单替换成全屏加载
  const partitionLoading =
    (typeTreeLoading && !typeTreeError) || (humanType2Loading && !humanType2Error)

  const handleCreate = async () => {
    if (!submissionLock.acquire()) return
    try {
      const values = await api.current?.validate()
      if (!values) return
      const template = templateFormPayload(values)
      try {
        const coverUpload = await preparePendingTemplateCover(values)
        const studioEntity: StudioEntity = {
          template_name: values.template_name,
          user_cookie: values.user_cookie,
          id: values.id,
          tid: extractTidFromFormValue(values.tid),
          ...template,
          cover_path: values.cover_path ?? '',
          ...(coverUpload ? { cover_upload: coverUpload } : {}),
          title: values.title ?? '',
          description: values.description ?? '',
          dynamic: values.dynamic ?? '',
          tags: values.tags ?? [],
          dolby: values.sound?.includes('dolby') ? 1 : 0,
          hires: values.sound?.includes('hires') ? 1 : 0,
          up_selection_reply: values.interaction?.includes('up_selection_reply') ? 1 : 0,
          up_close_reply: values.interaction?.includes('up_close_reply') ? 1 : 0,
          up_close_danmu: values.interaction?.includes('up_close_danmu') ? 1 : 0,
          is_only_self: values.is_only_self ? 1 : 0,
          credits: values.credits,
          extra_fields: values.extra_fields ?? '',
        }
        await trigger(studioEntity)
        finishPendingTemplateCover(api.current, values)
        Toast.success('创建成功')
        router.push('/upload-manager')
      } catch (e: unknown) {
        Notification.error({
          title: '创建失败',
          content: <Paragraph style={{ maxWidth: 450 }}>{errorMessage(e) || '创建失败'}</Paragraph>,
          style: { width: 'min-content' },
        })
        throw e
      }
    } finally {
      submissionLock.release()
    }
  }

  return (
    <FormPage
      title="新建投稿模板"
      description="配置投稿模板，保存后可用于上传录制文件"
      back={{ href: '/upload-manager', label: '投稿管理' }}
      okText="创建模板"
      okIcon={<IconPlusCircle />}
      onOk={partitionLoading ? undefined : handleCreate}
    >
      {partitionLoading ? (
        <div style={{ padding: '64px 0', textAlign: 'center' }}>
          <Spin size="large" />
        </div>
      ) : (
        <>
          {typeTreeError ? (
            <Banner
              type="warning"
              fullMode={false}
              closeIcon={null}
              style={{ marginBottom: 16 }}
              description={`分区列表加载失败（${errorMessage(typeTreeError) || '需要至少一个可用的 B 站账号'}），已切换为直接填写分区 ID 模式`}
            />
          ) : null}
          <Form
            initValues={templateFormDefaults()}
            autoScrollToError={{ behavior: 'smooth', block: 'center' }}
            render={(props: FormFCChild<any>) => (
              <TemplateFields
                {...props}
                plainTid={plainTid}
                plainHumanType2={plainHumanType2}
                partitionEnabled={partitionReady}
              />
            )}
            getFormApi={(formApi) => (api.current = formApi)}
            labelWidth="140px"
            labelPosition={labelPosition}
          />
        </>
      )}
    </FormPage>
  )
}
