<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import type { Action } from '../types'
import { states, useOperations } from '../operations/useOperations'
import type { Document } from '../operations/useOperations'
import type { ConfirmedRecovery } from '../operations/commandRecovery'
import CatalogSelect from '../operations/CatalogSelect.vue'

const props=defineProps<{ factoryId: string; accountId: string; actions: Action[]; confirmedRecovery?: ConfirmedRecovery }>()
const emit=defineEmits<{ sessionExpired: [] }>()
const { read,submit,loading,pending,problem,result }=useOperations(props.factoryId,()=>emit('sessionExpired'),props.accountId)
const orderStates={...states,PARTIAL:'部分发货'} as Record<string,string>
const sales=props.actions.includes('SALES_ORDERS')
const planner=props.actions.includes('PRODUCTION_PLAN')
const warehouse=props.actions.includes('SHIPMENT')
const buyer=props.actions.includes('PURCHASE')
const route=useRoute()
interface Demand { code: string; unit: string; required: string; available: string; inbound: string; shortage: string }
interface SaleLine { id: string; materialId: string; materialCode: string; quantity: string; shipped: string; version: number;
  pending: string; shortfall: string; available: string; awaiting: string; isolated: string;
  bomId?: string; bomRevision?: number; closeReason?: string; unallocated: string; demand?: Demand[]; workId?: string }
interface Shipment { id: string; number: string; quantity: string }
interface Sale extends Document { customerId: string; customerName: string; dueDate: string; lines: SaleLine[]; shipments: Shipment[] }
const list=ref<Sale[]>([])
const current=ref<Sale>()
const page=ref(0)
const draft=ref(false)
const editId=ref('')
const form=reactive({ customerId:'', dueDate:'', lines:[{ materialId:'', quantity:'' }] })
const lineAction=ref<{ kind:'release'|'ship'|'close'; line:SaleLine }>()
const options=reactive({ routeId:'', balance:'', quantity:'', reason:'' })

async function load(next=page.value, id=current.value?.id) {
  const loaded=await read(get=>Promise.all([
    get<Sale[]>('/sales-orders?size=21&offset='+20*next),
    id?get<Sale>('/sales-orders/'+id):undefined,
  ]))
  if(loaded) { [list.value,current.value]=loaded; page.value=next }
}

function select(id:string) {
  current.value=undefined
  draft.value=false
  lineAction.value=undefined
  void load(page.value,id)
}

function edit(record?:Sale) {
  editId.value=record?.id??''
  Object.assign(form,{ customerId:record?.customerId??'',dueDate:record?.dueDate.slice(0,10)??'',
    lines:record?.lines.map(line=>({materialId:line.materialId,quantity:line.quantity}))??[{materialId:'',quantity:''}] })
  lineAction.value=undefined
  draft.value=true
}

async function save() {
  const response=await submit('/sales-orders'+(editId.value?'/'+editId.value:''),{...form,version:editId.value?current.value?.version:0},
    editId.value?'PUT':'POST',false)
  if(response) { draft.value=false; await load(0,response.id) }
}

async function confirm() {
  if(current.value&&await submit('/sales-orders/'+current.value.id+'/confirm',{version:current.value.version})) await load()
}

function open(kind:'release'|'ship'|'close',line:SaleLine) {
  lineAction.value={kind,line}
  Object.assign(options,{routeId:'',balance:'',quantity:'',reason:''})
}

async function act() {
  const action=lineAction.value
  if(!action) return
  const {kind,line}=action
  const path='/sales-lines/'+line.id
  let response
  if(kind==='release') response=await submit(path+'/work-order',{version:line.version,routeId:options.routeId})
  else if(kind==='close') response=await submit(path+'/short-close',{version:line.version,reason:options.reason})
  else {
    const [lotId,locationId]=options.balance.split('|')
    response=await submit(path+'/shipments',{version:line.version,lines:[{lotId,locationId,quantity:options.quantity}]},
      'POST',true,current.value?.number)
  }
  if(response) { lineAction.value=undefined; await load() }
}

async function refreshDemand(line:SaleLine) {
  if(await submit('/sales-lines/'+line.id+'/refresh-demand',{version:line.version})) await load()
}

watch(()=>route.query.order,order=>{
  current.value=undefined
  draft.value=false
  lineAction.value=undefined
  void load(0,typeof order==='string'?order:undefined)
},{immediate:true})
watch(()=>props.confirmedRecovery,recovery=>{
  if(recovery?.kind!=='shipment'||recovery.documentId!==current.value?.id) return
  if(lineAction.value?.kind==='ship'&&lineAction.value.line.id===recovery.subjectId) lineAction.value=undefined
  void load()
})
</script>

<template>
  <section class="panel stack">
    <div class="panel-heading"><h2>客户订单</h2><div class="actions">
      <button :disabled="loading || pending" @click="load()">刷新</button>
      <button v-if="sales" class="primary" :disabled="pending" @click="edit()">新建客户订单</button>
    </div></div>
    <p v-if="problem" class="notice error" role="alert">{{ problem }}</p><p v-if="result" class="notice success" role="status">{{ result }}</p>
    <form v-if="draft" class="member-form stack" @submit.prevent="save">
      <fieldset class="form-fields" :disabled="pending">
        <CatalogSelect v-model="form.customerId" :factory-id="factoryId" path="/production/catalog/customers" label="客户" required @session-expired="emit('sessionExpired')" />
        <label>承诺日期<input v-model="form.dueDate" required type="date"></label>
      </fieldset>
      <fieldset v-for="(line,index) in form.lines" :key="index" class="form-fields" :disabled="pending">
        <CatalogSelect v-model="line.materialId" :factory-id="factoryId" path="/master/materials" label="成品" required @session-expired="emit('sessionExpired')" />
        <label>订单数量<input v-model.trim="line.quantity" pattern="[1-9][0-9]{0,18}" required></label>
        <button v-if="form.lines.length>1" type="button" @click="form.lines.splice(index,1)">移除订单行</button>
      </fieldset>
      <div class="actions"><button type="button" :disabled="pending" @click="form.lines.push({materialId:'',quantity:''})">添加订单行</button>
        <button class="primary" :disabled="pending">保存客户订单</button>
        <button type="button" :disabled="pending" @click="draft=false">取消</button></div>
    </form>
    <p v-if="loading" role="status">正在读取订单…</p>
    <div v-else-if="list.length" class="table-scroll" tabindex="0" aria-label="客户订单列表">
      <table><thead><tr><th>订单</th><th>客户</th><th>承诺日期</th><th>状态</th><th>操作</th></tr></thead><tbody>
        <tr v-for="record in list.slice(0,20)" :key="record.id"><th scope="row">{{ record.number }}</th>
          <td>{{ record.customerName }}</td><td>{{ record.dueDate.slice(0,10) }}</td><td>{{ orderStates[record.state] }}</td>
          <td><button :disabled="pending" @click="select(record.id)">查看{{ record.number }}</button></td></tr>
      </tbody></table>
    </div>
    <p v-else>暂无客户订单。</p>
    <div v-if="page || list.length>20" class="actions">
      <button :disabled="!page || loading" @click="load(page-1)">上一页</button><button :disabled="list.length<=20 || loading" @click="load(page+1)">下一页</button>
    </div>
    <section v-if="current && !draft" class="member-form stack" aria-label="订单详情">
      <h3>{{ current.number }} · {{ orderStates[current.state] }}</h3>
      <div v-if="sales && current.state==='DRAFT'" class="actions"><button :disabled="pending" @click="edit(current)">编辑订单草稿</button>
        <button class="primary" :disabled="pending" @click="confirm">确认客户订单</button></div>
      <section v-for="line in current.lines" :key="line.id" class="panel stack">
        <h3>{{ line.materialCode }}</h3>
        <p>订购 {{ line.quantity }} · 已发 {{ line.shipped }} · 待发 {{ line.pending }}</p>
        <p v-if="line.closeReason">短交关闭 · 未履约 {{ line.shortfall }} · {{ line.closeReason }}</p>
        <p v-else-if="line.pending==='0'">本行已发完</p>
        <p v-if="line.workId && line.pending!=='0'">放行可用 {{ line.available }} · 成品待终检 {{ line.awaiting }} · 成品隔离 {{ line.isolated }}</p>
        <p v-if="line.bomId">冻结 BOM 第 {{ line.bomRevision }} 版 · 未分配生产额度 {{ line.unallocated }}</p>
        <div v-if="line.demand?.length" class="table-scroll" tabindex="0" aria-label="物料需求">
          <p>下表只计算未分配额度的需求。交期调查还计入未完工执行批的剩余需求，共享库存只扣减一次。</p>
          <table><thead><tr><th>物料</th><th>需求</th><th>可用</th><th>缺料</th><th>未结采购</th></tr></thead>
            <tbody><tr v-for="part in line.demand" :key="part.code"><th scope="row">{{ part.code }}</th><td>{{ part.required }} {{ part.unit }}</td>
              <td>{{ part.available }}</td><td>{{ part.shortage }}</td><td>{{ part.inbound }}</td></tr></tbody></table>
        </div>
        <div v-if="line.bomId" class="actions">
          <button v-if="planner && !line.workId && line.pending!=='0'" :disabled="pending" @click="refreshDemand(line)">重算需求版本</button>
          <button v-if="planner && !line.workId && line.pending!=='0'" class="primary" :disabled="pending" @click="open('release',line)">下达工单</button>
          <RouterLink v-if="line.workId && (planner || warehouse)" :to="{ name:'factory', params:{factoryId,section:'production'}, query:{work:line.workId} }">查看关联工单</RouterLink>
          <RouterLink v-if="buyer && line.pending!=='0'" :to="{name:'factory',params:{factoryId,section:'purchase'},query:{demandLine:line.id}}">引用需求申请采购</RouterLink>
          <RouterLink v-if="actions.includes('DELIVERY_INVESTIGATION')" :to="{name:'factory',params:{factoryId,section:'investigations'},query:{scenario:'DELIVERY',target:line.id}}">解释交期风险</RouterLink>
          <button v-if="warehouse && line.workId && line.pending!=='0'" :disabled="pending" @click="open('ship',line)">登记发货</button>
          <button v-if="sales && line.pending!=='0'" :disabled="pending" @click="open('close',line)">短交关闭</button>
        </div>
      </section>
      <form v-if="lineAction" class="stack" @submit.prevent="act">
        <CatalogSelect v-if="lineAction.kind==='release'" v-model="options.routeId" :factory-id="factoryId" path="/production/catalog/routes"
          label="发布路线" :material-id="lineAction.line.materialId" published required @session-expired="emit('sessionExpired')" />
        <template v-else-if="lineAction.kind==='ship'">
          <CatalogSelect v-model="options.balance" :factory-id="factoryId" path="/inventory/balances" label="放行成品批"
            :work-id="lineAction.line.workId" required @session-expired="emit('sessionExpired')" />
          <label>发货数量<input v-model.trim="options.quantity" pattern="[1-9][0-9]{0,18}" required></label>
        </template>
        <label v-else>短交原因<textarea v-model.trim="options.reason" required maxlength="500"></textarea></label>
        <div class="actions"><button class="primary" :disabled="pending">{{ lineAction.kind==='release'?'确认下达':lineAction.kind==='ship'?'确认发货':'确认短交' }}</button>
          <button type="button" :disabled="pending" @click="lineAction=undefined">取消</button></div>
      </form>
      <ul v-if="current.shipments.length" class="role-list" aria-label="发货明细"><li v-for="entry in current.shipments" :key="entry.id">
        <RouterLink v-if="props.actions.includes('TRACE')" :to="{name:'factory',params:{factoryId,section:'trace'},query:{type:'shipment',id:entry.id,forward:'false'}}">{{ entry.number }}</RouterLink>
        <span v-else>{{ entry.number }}</span> · {{ entry.quantity }}</li></ul>
    </section>
  </section>
</template>
