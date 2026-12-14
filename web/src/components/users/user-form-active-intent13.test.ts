
import {createElement,type ComponentProps,type ReactNode} from 'react';
import type {UseFormProps,UseFormReturn} from 'react-hook-form';
import {act,create,type ReactTestInstance,type ReactTestRenderer} from 'react-test-renderer';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {afterEach,beforeEach,describe,expect,it,vi} from 'vitest';
import type {User,Node} from '@/types/api';
const io=vi.hoisted(()=>({nodes:vi.fn(),assigned:vi.fn(),submitted:vi.fn(),form:undefined as UseFormReturn<UserFormValues>|undefined}));
vi.mock('react-hook-form',async(importOriginal)=>{const actual=await importOriginal<typeof import('react-hook-form')>();return {...actual,useForm:(options:UseFormProps<UserFormValues>)=>{const form=actual.useForm<UserFormValues>(options);io.form=form;return form}}});
vi.mock('@/lib/api/endpoints',()=>({nodesApi:{list:io.nodes},usersApi:{listNodes:io.assigned}}));
vi.mock('@/hooks/use-reseller-scope',()=>({useResellerScope:()=>({isReseller:false,allowedProtocols:null,scopeReady:true,me:null})}));
vi.mock('@/components/providers/i18n-provider',()=>({useI18n:()=>({t:(key:string)=>key})}));
vi.mock('@/components/ui/button',()=>({Button:'button'}));
vi.mock('@/components/ui/label',()=>({Label:'label'}));
vi.mock('@/components/ui/checkbox',()=>({Checkbox:'checkbox'}));
vi.mock('@/components/ui/badge',()=>({Badge:'span'}));
vi.mock('@/components/ui/dropdown-select',()=>({DialogSelect:'select',DialogSelectGroup:'div'}));
vi.mock('@/components/ui/unit-segment',()=>({QuantityWithUnit:'div',UnitSegment:'select'}));
vi.mock('@/components/ui/display-time-preview',()=>({DisplayTimePreview:'span'}));
vi.mock('@/components/users/shop-catalog-status',()=>({ShopCatalogStatus:()=>null}));
vi.mock('@/components/ui/dialog',()=>({Dialog:({open,children}:{open:boolean;children:ReactNode})=>open?children:null,DialogContent:'dialog',DialogDescription:'p',DialogHeader:'header',DialogTitle:'h2'}));
import {UserFormDialog,type UserFormValues} from '@/components/users/user-form-dialog';
import {formValuesToUserPayload} from '@/lib/user-form-payload';

const node:Node={id:1,name:'fixture-node',region:'fixture',public_endpoint:'192.0.2.1',agent_endpoint:'http://192.0.2.1:8090',status:'online',hmac_key_id:'fixture',last_heartbeat_at:null,created_at:'2025-01-01T00:00:00Z',updated_at:'2025-01-01T00:00:00Z'};
const usedBytes=2000000000;
const inactive:User={id:1,username:'fixture-quota-user',note:'quota exhausted',tags:[],openvpn_enabled:true,wireguard_enabled:false,anyconnect_enabled:false,l2tp_ipsec_enabled:false,data_limit_bytes:1000000000,data_limit_mb:null,speed_limit_kbps:1000,max_connections:1,connection_limit_mode:'strict',start_date:null,expiry_date:null,disabled_until:null,grace_until:null,is_active:false,created_at:'2025-01-01T00:00:00Z',updated_at:'2025-01-01T00:00:00Z',usage_rx_bytes:1000000000,usage_tx_bytes:1000000000,usage_bytes:usedBytes,expiry_on_first_connect:false,expiry_duration_days:null};
let view:ReactTestRenderer|undefined,client:QueryClient,props:ComponentProps<typeof UserFormDialog>;
async function settle(){for(let n=0;n<3;n++)await act(async()=>{await new Promise(resolve=>setTimeout(resolve,0))})}
function tree(){return createElement(QueryClientProvider,{client},createElement(UserFormDialog,props))}
async function render(user:User|undefined=inactive,mode:'create'|'edit'='edit'){
 client=new QueryClient({defaultOptions:{queries:{retry:false},mutations:{retry:false}}});
 for(const id of [1,2])client.setQueryData(['user-form-nodes',id,'default'],[node]);
 props={open:true,onOpenChange:vi.fn(),mode,user:mode==='create'?undefined:user,onSubmit:async(values:UserFormValues)=>{io.submitted(JSON.parse(JSON.stringify(formValuesToUserPayload(values,mode,mode==='create'?undefined:user?.data_limit_bytes))))}};
 await act(async()=>{view=create(tree())});await settle();
 if(mode==='edit')expect(io.form!.getValues('node_ids')).toEqual([1]);
}
function text(n:ReactTestInstance|string):string{return typeof n==='string'?n:n.children.map(text).join('')}
function activeCheckbox(){const label=view!.root.findAllByType('label').find(n=>text(n).includes('users.form.accountActive'));expect(label).toBeDefined();return label!.findByType('checkbox' as unknown as Parameters<ReactTestInstance['findByType']>[0])}
async function toggle(active:boolean){await act(async()=>{activeCheckbox().props.onCheckedChange(active)});await settle()}
async function submit(){const button=view!.root.findAllByType('button').find(n=>n.props.type==='submit');expect(button?.props.disabled).not.toBe(true);await act(async()=>{await view!.root.findByType('form').props.onSubmit({preventDefault(){},persist(){}})});await settle();expect(io.submitted).toHaveBeenCalledTimes(1);return io.submitted.mock.calls[0][0]}
beforeEach(()=>{(globalThis as typeof globalThis & {IS_REACT_ACT_ENVIRONMENT:boolean}).IS_REACT_ACT_ENVIRONMENT=true;vi.clearAllMocks();io.nodes.mockResolvedValue([node]);io.assigned.mockResolvedValue([node])});
afterEach(async()=>{if(view)await act(async()=>{view!.unmount()});view=undefined;client?.clear()});
describe('Quota-only edit preserves explicit activation intent',()=>{
 it('omits untouched inactive=false while increasing quota above used bytes',async()=>{
  await render();await act(async()=>{io.form!.setValue('data_limit_value',3,{shouldDirty:true})});
  const payload=await submit();expect(payload.data_limit_bytes).toBeGreaterThan(usedBytes);expect(payload).not.toHaveProperty('is_active');
 });
 it('retains explicit inactive=false to true then false account intent despite unchanged final value',async()=>{
  await render(inactive);await toggle(true);await toggle(false);const payload=await submit();expect(payload.is_active).toBe(false);
 });
 it('preserves create-mode default active=true',async()=>{
  await render(undefined,'create');await act(async()=>{io.form!.setValue('username','fixture-create13');io.form!.setValue('node_ids',[1]);io.form!.setValue('openvpn_enabled',true)});const payload=await submit();expect(payload.is_active).toBe(true);
 });
 it('switching user resets prior touched activation intent',async()=>{
  await render({...inactive,is_active:true});await toggle(false);props={...props,user:{...inactive,id:2,username:'fixture-current-B'}};
  await act(async()=>{view!.update(tree())});await settle();expect(io.form!.getValues('username')).toBe('fixture-current-B');const payload=await submit();expect(payload).not.toHaveProperty('is_active');
 });
 it('closing and reopening edit context resets prior touched activation intent',async()=>{
  await render({...inactive,is_active:true});await toggle(false);props={...props,open:false};await act(async()=>{view!.update(tree())});await settle();props={...props,open:true,user:{...inactive}};await act(async()=>{view!.update(tree())});await settle();const payload=await submit();expect(payload).not.toHaveProperty('is_active');
 });
});
