// Adapted from Uncut, MIT; see licenses/uncut/LICENSE.
import {booleanPreference,useBrowserPreference} from '@/app/lib/editor/browser-preference'

const preference=booleanPreference('preview.proxies')
const disabledPreference=booleanPreference('preview.disableProxies',false)
export const proxiesDisabled=disabledPreference.get
export const setProxiesDisabled=disabledPreference.set
export const useProxiesDisabled=()=>useBrowserPreference(disabledPreference)
export const proxiesOn=()=>preference.get()&&!disabledPreference.get()
export const setProxiesOn=preference.set
export const useProxiesOn=()=>{
  const enabled=useBrowserPreference(preference)
  const disabled=useBrowserPreference(disabledPreference)
  return enabled&&!disabled
}
