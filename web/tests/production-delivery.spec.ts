import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'

test.use({ actionTimeout: 10_000 })

const memberPassword='stage3-synthetic-fixture-71a'
interface Result {id:string;version:number}
interface Row extends Result {number:string;state:string}
interface Run extends Row { steps:(Row & {finishedAt?:string})[]; reservations:Row[]; issues:Row[]; finishedLotId?:string }

test('从接单和备料到 60 加 40 发货，按第二批发货反查实际来料',async({browser})=>{
  test.setTimeout(180_000)
  const password=process.env.MANULATTICE_E2E_ADMIN_PASSWORD
  if(!password)throw new Error('Use the isolated source fixture.')
  async function login(name:string,secret:string) {
    const page=await (await browser.newContext()).newPage()
    await page.goto('/')
    await page.getByLabel('用户名',{exact:true}).fill(name)
    await page.getByLabel('口令',{exact:true}).fill(secret)
    await page.getByRole('button',{name:'登录',exact:true}).click()
    await expect(page.getByRole('heading',{name:'生产样板厂',exact:true})).toBeVisible()
    return page
  }
  const admin=await login('manufacture-admin',password)
  const factoryId=await admin.getByRole('combobox',{name:'切换工厂'}).inputValue()
  const base='/api/v1/factories/'+factoryId
  async function recoverRunCommand(page:Page,path:string,label:string,submitLabel:string,runNumber:string) {
    await page.route('**'+path,async route=>{
      const response=await route.fetch()
      expect(response.status()).toBe(200)
      await route.abort('internetdisconnected')
    },{times:1})
    const submit=page.getByRole('button',{name:submitLabel,exact:true})
    await submit.click()
    await expect(page.getByRole('alert')).toContainText('提交结果未知')
    const receipt=page.getByRole('region',{name:'操作回执'})
    await expect(receipt.getByRole('listitem')).toContainText(runNumber)
    await receipt.getByRole('button',{name:'查询'+label+'回执',exact:true}).click()
    await expect(receipt).toContainText(label+'已入账 · '+runNumber)
    await expect(submit).toHaveCount(0)
  }
  async function post(page:Page,path:string,data:object,status=200) {
    const csrf=await (await page.request.get('/api/v1/session/csrf')).json()
    const response=await page.request.post(base+path,{headers:{[csrf.headerName]:csrf.token,'Idempotency-Key':crypto.randomUUID()},data})
    expect(response.status(),path+' '+await response.text()).toBe(status)
    return await response.json() as Result
  }
  async function get<T>(page:Page,path:string):Promise<T> {
    const response=await page.request.get(base+path)
    expect(response.status(),path+' '+await response.text()).toBe(200)
    return await response.json() as T
  }
  async function worker(name:string,...roles:string[]) {
    await post(admin,'/members',{username:name,password:memberPassword,subjectType:'INTERNAL',roles},201)
    return login(name,memberPassword)
  }
  const buyer=await worker('web3-buyer','PURCHASER')
  const purchasingApproval=await worker('web3-purchase-review','PURCHASE_APPROVER')
  const warehouse=await worker('web3-warehouse','WAREHOUSE')
  const inspector=await worker('web3-inspector','QUALITY_INSPECTOR','QUALITY_APPROVER')
  const quality=await worker('web3-quality-review','QUALITY_APPROVER')
  const sales=await worker('web3-sales','SALES')
  const planner=await worker('web3-planner','PLANNER')
  const operator=await worker('web3-operator','OPERATOR')
  const {factory:{timeZone}}=await get<{factory:{timeZone:string}}>(planner,'/workspace')
  const factoryTime=new Intl.DateTimeFormat('sv-SE',{timeZone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
  async function runInvestigation(page:Page, scenario:'DELIVERY'|'QUALITY', target:string) {
    await page.goto('/factories/'+factoryId+'/investigations?scenario='+scenario+'&target='+target)
    if(scenario==='DELIVERY') {
      await page.getByRole('button',{name:'查找订单行'}).click()
      const choice=page.getByRole('combobox',{name:'订单行',exact:true})
      await expect(choice).toContainText('WEB3-BRACKET')
      await choice.selectOption({index:1})
      for (const width of [390,768,1280]) {
        await page.setViewportSize({width,height:720})
        await expect(page.getByText('WEB3-BRACKET · 订购 100 · 已发 60',{exact:true})).toBeVisible()
        expect(await choice.evaluate(field => {
          const box=field.getBoundingClientRect()
          const label=field.closest('label')!.getBoundingClientRect()
          return box.right<=label.right+1 && box.right<=window.innerWidth
        })).toBe(true)
      }
    }
    const started=Date.now()
    const pending=page.waitForResponse(response=>response.url().endsWith('/investigations')&&response.request().method()==='POST')
    await page.getByRole('button',{name:'发起调查',exact:true}).click()
    const response=await pending
    const result=await response.json()
    expect(response.status()).toBe(200)
    expect(result.status).toBe('COMPLETED')
    await expect(page.getByRole('heading',{name:'已确认事实',exact:true})).toBeVisible({timeout:25000})
    console.log(scenario+' '+process.env.MANULATTICE_E2E_AGENT+' '+JSON.stringify({
      investigationId:result.investigationId,model:result.model,usageState:result.usageState,
      inputTokens:result.usage?.inputTokens,outputTokens:result.usage?.outputTokens,milliseconds:Date.now()-started,
      cachedInputTokens:result.usage?.cachedInputTokens,cost:result.usage?.estimate?.amount,
      currency:result.usage?.estimate?.tariff.currency,estimateKind:result.usage?.estimate?.kind,
      questions:result.questions.length,suggestions:result.suggestions.length,
    }))
    expect(result.facts.length).toBeGreaterThan(0)
    const sources=new Map<string,string>(result.sources.map((source:{sourceId:string,path:string})=>[source.sourceId,source.path]))
    for (const fact of result.facts) {
      expect(fact.sourceIds.length).toBeGreaterThan(0)
      for (const id of fact.sourceIds) expect(sources.has(id)).toBe(true)
    }
    for (const note of [...result.questions,...result.suggestions]) {
      expect(note.references.length).toBeGreaterThan(0)
      for (const ref of note.references) expect(sources.has(ref.sourceId)).toBe(true)
    }
    for (const path of new Set(sources.values())) {
      const cited=await page.request.get('/api/v1/factories/'+factoryId+path)
      expect(cited.status(),path).toBe(200)
    }
    const links=page.getByRole('link',{name:'查看授权业务记录'})
    await expect(links.first()).toBeVisible()
    for (const reference of await links.all()) {
      const address=await reference.getAttribute('href')
      expect((await page.request.get(address!)).status()).toBe(200)
    }
  }
  function link(page:Page,name:string){return page.getByRole('navigation',{name:'工厂应用'}).getByRole('link',{name,exact:true})}
  async function showQueue(page:Page,category:string) {
    await page.goto('/factories/'+factoryId)
    await page.getByRole('link',{name:'查看全部待办',exact:true}).click()
    await page.getByLabel('待办类别').selectOption(category)
  }
  const raw=await post(buyer,'/master/materials',{code:'WEB3-STEEL',name:'钢坯',unit:'件'})
  const product=await post(buyer,'/master/materials',{code:'WEB3-BRACKET',name:'支架',unit:'件'})
  const depot=await post(buyer,'/master/warehouses',{code:'WEB3-W',name:'样板仓'})
  const location=await post(buyer,'/master/locations',{code:'WEB3-LOC',name:'合成库位',warehouseId:depot.id})
  const supplier=await post(buyer,'/master/suppliers',{code:'WEB3-SUP',name:'样板供应商'})
  const iqc=await post(buyer,'/master/specs',{materialId:raw.id,criteria:'钢坯来料标准'})
  await post(buyer,'/master/specs/'+iqc.id+'/publish',{version:1})
  const customer=await post(sales,'/production/catalog/customers',{code:'WEB3-CUST',name:'样板客户'})
  for(let serial=1;serial<=101;serial++) {
    await post(sales,'/production/catalog/customers',{code:`CATALOG-${String(serial).padStart(3,'0')}`,name:`合成目录客户 ${serial}`})
  }
  await link(planner,'生产资料').click()
  await planner.getByRole('button',{name:'工序',exact:true}).click()
  await planner.getByLabel('编码',{exact:true}).fill('web3-cut')
  await planner.getByLabel('名称',{exact:true}).fill('切割')
  const savedOperation=planner.waitForResponse(response=>response.url()===new URL(base+'/production/catalog/operations',planner.url()).href
    &&response.request().method()==='POST')
  await planner.getByRole('button',{name:'保存工序',exact:true}).click()
  const operation=await savedOperation
  expect(operation.status()).toBe(200)
  const cut=await operation.json() as Result
  await expect(planner.getByRole('row').filter({hasText:'WEB3-CUT'})).toContainText('切割')
  const bend=await post(planner,'/production/catalog/operations',{code:'WEB3-BEND',name:'折弯'})
  const shifts=Array.from({length:7},(_,index)=>({weekday:index+1,start:'00:00',end:'23:59'}))
  const cutter=await post(planner,'/production/catalog/devices',{code:'WEB3-CUTTER',name:'切割机',enabled:true,capabilities:[cut.id],shifts})
  const bender=await post(planner,'/production/catalog/devices',{code:'WEB3-BENDER',name:'折弯机',enabled:true,capabilities:[bend.id],shifts})
  async function versioned(kind:string,data:object) {
    const path='/production/catalog/'+kind
    const row=await post(planner,path,data)
    await post(planner,path+'/'+row.id+'/publish',{version:1})
    return row
  }
  await versioned('boms',{materialId:product.id,components:[{materialId:raw.id,units:'1'}]})
  const processSpec=await versioned('processSpecs',{materialId:product.id,criteria:'工序试片检验标准'})
  const route=await versioned('routes',{materialId:product.id,steps:[cut,bend].map(item=>({
    operationId:item.id,setupMinutes:0,unitMinutes:1,processSpecId:processSpec.id,
  }))})
  await versioned('finalSpecs',{materialId:product.id,criteria:'终检尺寸合格'})

  await link(sales,'客户订单').click()
  await sales.getByRole('button',{name:'新建客户订单'}).click()
  const customerSelect=sales.getByRole('combobox',{name:'客户',exact:true})
  await expect(customerSelect.locator('option')).toHaveCount(21)
  await expect(customerSelect.getByRole('option',{name:/样板客户/})).toHaveCount(0)
  await sales.getByRole('searchbox',{name:'搜索客户',exact:true}).fill('样板客户')
  await sales.getByRole('button',{name:'查询客户',exact:true}).click()
  await customerSelect.selectOption(customer.id)
  const dueDate=new Date(Date.now()+5*86_400_000).toISOString().slice(0,10)
  await sales.getByLabel('承诺日期').fill(dueDate)
  await sales.getByRole('combobox',{name:'成品',exact:true}).selectOption(product.id)
  await sales.getByLabel('订单数量').fill('100')
  await sales.getByRole('button',{name:'保存客户订单'}).click()
  await sales.getByRole('button',{name:'编辑订单草稿',exact:true}).click()
  await expect(sales.getByLabel('承诺日期')).toHaveValue(dueDate)
  await sales.getByRole('button',{name:'取消',exact:true}).click()
  await sales.getByRole('button',{name:'确认客户订单'}).click()
  await expect(sales.getByRole('heading',{name:/^SO-.*已确认$/})).toBeVisible()
  const [order]=await get<Row[]>(sales,'/sales-orders')
  if(!order)throw new Error('Missing confirmed order')
  const detail=await get<{lines:Result[]}>(sales,'/sales-orders/'+order.id)
  const [line]=detail.lines
  if(!line)throw new Error('Missing confirmed demand')
  await buyer.goto('/factories/'+factoryId+'/purchase?demandLine='+line.id)
  await buyer.getByRole('combobox',{name:'申请供应商',exact:true}).selectOption(supplier.id)
  await buyer.getByLabel('申请原因').fill('钢坯需求 100，加购 10')
  await buyer.getByRole('combobox',{name:'采购物料',exact:true}).selectOption(raw.id)
  await buyer.getByLabel('申请数量').fill('110')
  await buyer.getByLabel('单价').fill('5.00')
  await buyer.getByRole('button',{name:'保存采购申请'}).click()
  await buyer.getByRole('button',{name:'提交采购审批'}).click()
  await expect(buyer.getByRole('heading',{name:/^PR-.*待审批$/})).toBeVisible()
  const [request]=await get<Row[]>(purchasingApproval,'/purchase-applications?pendingOnly=true')
  if(!request)throw new Error('Missing pending purchase')
  await post(purchasingApproval,'/purchase-applications/'+request.id+'/approve',{version:request.version})
  const {id:po}=await post(buyer,'/purchase-applications/'+request.id+'/order',{version:request.version+1})
  await post(buyer,'/purchase-orders/'+po+'/send',{version:1})
  const [purchaseLine]=(await get<{lines:Row[]}>(warehouse,'/purchase-orders/'+po)).lines
  if(!purchaseLine)throw new Error('Missing purchase line')
  const purchaseLineId=purchaseLine.id
  const rawLots:string[]=[]
  const receipts:string[]=[]
  const parents:string[]=[]
  async function receivePart(index:number,amount:string,good:string,bad:string) {
    const {id:receipt}=await post(warehouse,'/purchase-orders/'+po+'/receipts',{version:index+2,
      lines:[{orderLineId:purchaseLineId,locationId:location.id,supplierLot:'WEB3-RAW-'+index,quantity:amount}]})
    receipts.push(receipt)
    const rows=await get<(Row&{supplierLot:string;lotId:string})[]>(inspector,'/inspections')
    const report=rows.find(row=>row.supplierLot==='WEB3-RAW-'+index)
    if(!report)throw new Error('Missing inspection')
    parents.push(report.lotId)
    if(index===0) {
      await inspector.goto('/factories/'+factoryId)
      const task=inspector.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:new RegExp(report.number)})
      await expect(task).toContainText('待录入检验')
      expect((await buyer.request.get(base+'/work-queue')).status()).toBe(403)
      await task.click()
      await expect(inspector.getByLabel('检验详情')).toContainText(report.number)
    }
    await post(inspector,'/inspections/'+report.id+'/submit',{version:1,released:good,isolated:bad,evidence:'合成来料证据'})
    await post(quality,'/inspections/'+report.id+'/approve',{version:2})
    const balances=await get<{lotId:string;onHand:string}[]>(warehouse,'/inventory/balances?state=RELEASED')
    const lot=balances.find(row=>row.onHand===good)
    if(!lot)throw new Error('Missing released raw lot')
    rawLots.push(lot.lotId)
  }
  await receivePart(0,'60','60','0')

  const work=await post(planner,'/sales-lines/'+line.id+'/work-order',{version:line.version,routeId:route.id})
  const shipments:string[]=[]
  for(const [index,quantity] of [[0,'60'],[1,'40']] as const) {
    const run=await post(planner,'/work-orders/'+work.id+'/executions',{version:index===0?1:4,quantity})
    const baseRun='/executions/'+run.id
    const readRun=()=>get<Run>(operator,baseRun)
    if(index===0) {
      const ready=await readRun()
      await planner.goto('/factories/'+factoryId)
      const task=planner.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:new RegExp(ready.number)})
      await expect(task).toContainText('待预约')
      await planner.screenshot({path:test.info().outputPath('pilot-workbench.png'),fullPage:true})
      await task.click()
      await expect(planner.getByLabel('执行批详情')).toContainText(ready.number)
    }
    await post(warehouse,baseRun+'/reservations',{lines:[{lotId:rawLots[index],locationId:location.id,quantity}]})
    const [reservation]=(await readRun()).reservations
    if(!reservation)throw new Error('Missing material reservation')
    const issuePath=baseRun+'/reservations/'+reservation.id+'/issue'
    const runUrl='/factories/'+factoryId+'/production?work='+work.id+'&run='+run.id
    if(index===0) {
      await warehouse.goto(runUrl)
      await warehouse.getByRole('button',{name:'领料',exact:true}).click()
      await recoverRunCommand(warehouse,issuePath,'领料','提交领料',(await readRun()).number)
      await expect(warehouse.getByLabel('线边领料').getByRole('cell',{name:'60 / 0 / 0',exact:true})).toBeVisible()
    } else await post(warehouse,issuePath,{quantity})
    const selected=await readRun()
    const [first,last]=selected.steps
    const [issue]=selected.issues
    if(!first||!last||!issue)throw new Error('Missing process or material')
    async function inspectProcess(operation:string,blockedAction:string,blockedPath:string,blockedBody:object) {
      const processRows=await get<(Row&{executionId:string;operation:string})[]>(inspector,'/production/quality')
      const record=processRows.find(row=>row.executionId===run.id&&row.operation===operation)
      if(!record)throw new Error('Missing process inspection for '+operation)
      const path='/production/quality/'+record.id
      const evidence='按工序标准检查合格'
      if(index!==0) {
        await post(inspector,path+'/submit',{version:record.version,passed:true,evidence})
        await post(quality,path+'/approve',{version:record.version+1})
        return
      }

      await showQueue(operator,'production')
      const runTask=operator.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:new RegExp(selected.number)})
      await expect(runTask).toContainText('待过程检验')
      await expect(runTask).toContainText(operation)
      await runTask.click()
      await expect(operator.getByLabel('执行批详情')).toContainText('待过程检验 · '+operation)
      await expect(operator.getByRole('button',{name:blockedAction,exact:true})).toHaveCount(0)
      expect((await operator.request.get(base+path)).status()).toBe(403)
      expect((await quality.request.get(base+path)).status()).toBe(404)

      const task=(page:Page)=>page.getByRole('list',{name:'待办与异常'})
        .getByRole('link',{name:new RegExp(selected.number+'.*'+operation)})
      const inspection=(page:Page)=>page.getByRole('table',{name:'过程检验详情'})
      await showQueue(inspector,'processInspection')
      await expect(task(inspector)).toContainText('待录入过程检验')
      await task(inspector).click()
      await expect(inspector).toHaveURL(new RegExp('inspection='+record.id+'$'))
      await expect(inspection(inspector)).toContainText(operation)
      await inspection(inspector).getByRole('button',{name:'录入',exact:true}).click()
      await inspector.getByLabel('检验依据',{exact:true}).fill(evidence)
      await inspector.getByRole('button',{name:'提交过程检验',exact:true}).click()
      await expect(inspection(inspector)).toContainText('待审批')
      expect(await post(operator,blockedPath,blockedBody,409)).toMatchObject({code:'PROCESS_INSPECTION_REQUIRED'})

      await showQueue(quality,'processInspection')
      await expect(task(quality)).toContainText('待审批过程检验')
      await task(quality).click()
      await expect(inspection(quality)).toContainText(evidence)
      await inspection(quality).getByRole('button',{name:'批准判定',exact:true}).click()
      await expect(inspection(quality)).toContainText('已批准 · 合格')
      await showQueue(quality,'processInspection')
      await expect(quality.getByText('共 0 条',{exact:true})).toBeVisible()
    }
    async function operate(step:Row,deviceId:string,start:Date,firstStep=false) {
      const endpoint='/production-steps/'+step.id
      if(firstStep&&index===0) {
        const {number}=await readRun()
        await planner.getByRole('region',{name:'执行工序'}).getByRole('button',{name:'预约设备',exact:true}).first().click()
        await planner.getByRole('button',{name:'手动选择时段',exact:true}).click()
        await planner.getByRole('combobox',{name:'设备',exact:true}).selectOption(deviceId)
        const minute=new Date(Math.floor(start.getTime()/60_000)*60_000)
        await planner.getByLabel('预约开始',{exact:true}).fill(factoryTime.format(minute).replace(' ','T'))
        await planner.getByLabel('预约结束',{exact:true}).fill(factoryTime.format(new Date(minute.getTime()+Number(quantity)*60_000)).replace(' ','T'))
        await planner.getByRole('button',{name:'提交确认预约',exact:true}).click()
        await expect(planner.getByLabel('执行批详情')).toContainText(number)
        await expect(planner.getByRole('button',{name:'重排工序',exact:true})).toBeVisible()
      } else {
        const end=new Date(start.getTime()+Number(quantity)*60_000)
        await post(planner,endpoint+'/book',{version:step.version,deviceId,start:start.toISOString(),end:end.toISOString()})
      }
      const startBody={version:step.version+1}
      if(!firstStep) await inspectProcess('切割','工序开工',endpoint+'/start',startBody)
      if(!firstStep&&index===0) {
        await operator.getByRole('button',{name:'刷新',exact:true}).click()
        await operator.getByRole('button',{name:'工序开工',exact:true}).click()
        await expect(operator.getByRole('button',{name:'分次报工',exact:true})).toBeVisible()
      } else await post(operator,endpoint+'/start',startBody)
      if(firstStep)await post(operator,baseRun+'/issues/'+issue!.id+'/consume',{version:issue!.version,quantity})
      if (firstStep && index===0) {
        await operator.goto(runUrl)
        await operator.getByRole('button',{name:'分次报工',exact:true}).click()
        await operator.getByLabel('本次好品').fill(quantity)
        await recoverRunCommand(operator,endpoint+'/report','报工','提交分次报工',selected.number)
        await expect(operator.getByRole('region',{name:'执行工序'})).toContainText('60 / 0')
      } else await post(operator,endpoint+'/report',{version:step.version+2,good:quantity,bad:'0'})
      await post(operator,endpoint+'/complete',{version:step.version+3})
    }
    await operate(first,cutter.id,new Date(Date.now()-1500),true)
    const complete=(await readRun()).steps[0]?.finishedAt
    if(!complete)throw new Error('Missing actual finish')
    await operate(last,bender.id,new Date(Date.parse(complete)+1))
    const ready=await readRun()
    await inspectProcess('折弯','完工入待检',baseRun+'/finish',{version:ready.version,locationId:location.id})
    if(index===0) {
      await showQueue(operator,'production')
      const task=operator.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:new RegExp(ready.number)})
      await expect(task).toContainText('待完工入库')
    }
    await operator.setViewportSize({width:390,height:844})
    await operator.goto('/factories/'+factoryId+'/production?work='+work.id)
    await operator.getByRole('button',{name:new RegExp('^查看'+ready.number)}).click()
    const steps=operator.getByRole('region',{name:'执行工序'})
    await expect(steps).toContainText('WEB3-BENDER')
    expect(await steps.evaluate(element=>element.scrollWidth<=element.clientWidth)).toBe(true)
    await operator.getByRole('button',{name:'完工入待检',exact:true}).click()
    await operator.getByRole('combobox',{name:'成品库位',exact:true}).selectOption(location.id)
    await operator.getByRole('button',{name:'提交完工入待检',exact:true}).click()
    await expect(operator.getByRole('heading',{name:new RegExp('^'+ready.number+' .*已完工')})).toBeVisible()
    if (index===1) {
      expect(await operator.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
      await operator.evaluate(()=>window.scrollTo({top:0,behavior:'instant'}))
      await operator.screenshot({path:test.info().outputPath('pilot-mobile-operation.png'),fullPage:true})
    }
    const finished=(await readRun()).finishedLotId
    if(!finished)throw new Error('Missing finished lot')
    const finals=await get<(Row&{executionId:string})[]>(inspector,'/final-inspections')
    const final=finals.find(item=>item.executionId===run.id)
    if(!final)throw new Error('Missing final inspection')
    const finalPath='/final-inspections/'+final.id
    const finalTask=(page:Page)=>page.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:new RegExp(final.number)})
    const shippingQueue='/work-queue/shipping'
    expect((await get<{items:Row[]}>(warehouse,shippingQueue)).items).not.toContainEqual(expect.objectContaining({id:order.id}))
    await inspector.goto('/factories/'+factoryId)
    await expect(finalTask(inspector)).toContainText('待录入终检')
    if(index===0) {
      expect((await quality.request.get(base+finalPath)).status()).toBe(404)
      expect((await warehouse.request.get(base+finalPath)).status()).toBe(403)
      expect((await warehouse.request.get(base+'/work-queue/finalInspection')).status()).toBe(403)
      expect((await quality.request.get(base+shippingQueue)).status()).toBe(403)
    }
    await finalTask(inspector).click()
    const inspection=inspector.getByRole('region',{name:'终检详情'})
    await expect(inspection).toContainText(final.number)
    const previous=finals.find(item=>item.id!==final.id)
    if(previous) {
      await inspector.route('**/final-inspections/'+previous.id,route=>route.fulfill({status:503}),{times:1})
      await inspector.getByRole('button',{name:'查看'+previous.number,exact:true}).click()
      await expect(inspector.getByRole('alert')).toBeVisible()
      await expect(inspection).toHaveCount(0)
      await inspector.getByRole('button',{name:'查看'+final.number,exact:true}).click()
    }
    await inspection.getByLabel('终检结果与证据').fill('终检合格')
    await inspection.getByRole('button',{name:'提交终检审批',exact:true}).click()
    await expect(inspection).toContainText('待审批')
    await expect(inspection.getByRole('button',{name:'批准终检',exact:true})).toHaveCount(0)
    await showQueue(inspector,'finalInspection')
    await expect(inspector.getByText('共 0 条',{exact:true})).toBeVisible()

    await showQueue(quality,'finalInspection')
    await expect(finalTask(quality)).toContainText('待审批终检')
    await finalTask(quality).click()
    const approval=quality.getByRole('region',{name:'终检详情'})
    await expect(approval).toContainText(final.number)
    await approval.getByRole('button',{name:'批准终检',exact:true}).click()
    await expect(approval).toContainText('已批准')
    await showQueue(quality,'finalInspection')
    await expect(quality.getByText('共 0 条',{exact:true})).toBeVisible()
    const shipmentPath='/sales-lines/'+line.id+'/shipments'
    {
      await showQueue(warehouse,'shipping')
      const task=warehouse.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:new RegExp(order.number)})
      await expect(task).toContainText('有放行成品可发货')
      await task.click()
      await warehouse.getByRole('button',{name:'登记发货',exact:true}).click()
      await warehouse.getByRole('combobox',{name:'放行成品批',exact:true}).selectOption(finished+'|'+location.id)
      await warehouse.getByLabel('发货数量',{exact:true}).fill(quantity)
      const outcome:{committed?:Result;recoveryKey?:string}={}
      await warehouse.route('**'+shipmentPath,async route=>{
        outcome.recoveryKey=route.request().headers()['idempotency-key']
        const response=await route.fetch()
        expect(response.status()).toBe(200)
        outcome.committed=await response.json() as Result
        await route.abort('internetdisconnected')
      },{times:1})
      await warehouse.getByRole('button',{name:'确认发货',exact:true}).click()
      await expect(warehouse.getByRole('alert')).toContainText('提交结果未知')
      const receipt=warehouse.getByRole('region',{name:'操作回执'})
      if(index===1) {
        await warehouse.reload()
        await warehouse.getByRole('button',{name:'退出登录',exact:true}).click()
        await warehouse.getByLabel('用户名',{exact:true}).fill('web3-warehouse')
        await warehouse.getByLabel('口令',{exact:true}).fill(memberPassword)
        await warehouse.getByRole('button',{name:'登录',exact:true}).click()
      } else {
        await expect(warehouse.getByRole('button',{name:'确认发货',exact:true})).toBeVisible()
      }
      await expect(receipt.getByRole('button',{name:'查询发货回执',exact:true})).toBeVisible()
      await receipt.getByRole('button',{name:'查询发货回执',exact:true}).click()
      const { committed,recoveryKey }=outcome
      if(!committed || !recoveryKey) throw new Error('Expected the shipment to have reached the database')
      await expect(receipt).toContainText('发货已入账')
      await expect(receipt).toContainText(order.number)
      await expect(receipt).toContainText(committed.id)
      await expect(warehouse.getByRole('button',{name:'确认发货',exact:true})).toHaveCount(0)
      if(index===0) {
        await expect(warehouse.getByText('订购 100 · 已发 60 · 待发 40',{exact:true})).toBeVisible()
        expect((await sales.request.get(base+'/command-receipts/shipment/'+recoveryKey)).status()).toBe(403)
        const otherWarehouse=await worker('web3-warehouse-other','WAREHOUSE')
        const otherReceipt=await get<{receipt:Result|null}>(otherWarehouse,'/command-receipts/shipment/'+recoveryKey)
        expect(otherReceipt.receipt).toBeNull()
      }
      const persisted=await get<{shipments:{id:string;quantity:string}[]}>(sales,'/sales-orders/'+order.id)
      expect(persisted.shipments).toHaveLength(index+1)
      expect(persisted.shipments).toContainEqual(expect.objectContaining({id:committed.id,quantity}))
      expect((await get<{items:Row[]}>(warehouse,shippingQueue)).items).not.toContainEqual(expect.objectContaining({id:order.id}))
      shipments.push(committed.id)
    }
    if(index===0) {
      if(process.env.MANULATTICE_E2E_AGENT) {
        await runInvestigation(planner,'DELIVERY',order.number)
        await expect(planner.getByText(/已发 60；待发 40.*尚未超过承诺日/).first()).toBeVisible()
        await expect(planner.getByText(/缺料 40/).first()).toBeVisible()
        await planner.screenshot({path:test.info().outputPath('investigation.png'),fullPage:true})
        await planner.getByLabel('客户订单号或订单行 ID').fill(line.id)
        await expect(planner.getByRole('heading',{name:'已确认事实'})).toHaveCount(0)
        await expect(planner.getByRole('combobox',{name:'订单行',exact:true})).toHaveCount(0)
      }
      await receivePart(1,'50','40','10')
    }
  }
  await sales.reload()
  await sales.getByRole('button',{name:new RegExp('^查看'+order.number)}).click()
  await expect(sales.getByRole('heading',{name:/^SO-.*已发完$/})).toBeVisible()
  await sales.screenshot({path:test.info().outputPath('sales-order.png'),fullPage:true})
  const delivery=await get<{shipments:{id:string;number:string}[]}>(sales,'/sales-orders/'+order.id)
  const secondNumber=delivery.shipments.find(row=>row.id===shipments[1])!.number
  await warehouse.goto('/factories/'+factoryId+'/trace?type=shipment&forward=false&number='+secondNumber)
  await expect(warehouse.getByLabel('本页追溯关系')).toContainText('执行批')
  const trace=warehouse.locator('[aria-label="追溯结果"] table')
  await expect(trace.getByRole('row').filter({hasText:'发货明细'})).toContainText('40')
  await expect(trace.getByRole('row').filter({has:warehouse.getByRole('rowheader',{name:'收货',exact:true})})).toHaveCount(1)
  const proof=trace.getByRole('row').filter({has:warehouse.getByRole('rowheader',{name:'执行批',exact:true})})
  await proof.getByText('查看追溯记录').click()
  await expect(proof.getByText(/WEB3-CUTTER/)).toBeVisible()
  await expect(proof.getByText(/WEB3-BENDER/)).toBeVisible()
  await warehouse.screenshot({path:test.info().outputPath('shipment-trace.png'),fullPage:true})
  const reverse=await get<{nodes:{id:string}[]}>(warehouse,'/trace/shipment/'+shipments[1]+'?forward=false')
  expect(reverse.nodes.map(node=>node.id)).toContain(receipts[1])
  expect(reverse.nodes.map(node=>node.id)).not.toContain(receipts[0])
  const firstNumber=delivery.shipments.find(row=>row.id===shipments[0])!.number
  const query=warehouse.getByLabel('单号、批号或对象 ID')
  await query.fill(firstNumber)
  await expect(trace).toBeHidden()
  await warehouse.getByRole('button',{name:'查询追溯'}).click()
  await expect(trace.getByRole('row').filter({hasText:'发货明细'})).toContainText('60')
  await expect(warehouse.getByRole('heading',{name:`发货 ${firstNumber} · 反查来源`})).toBeVisible()
  await query.fill('SHIP-MISSING')
  await warehouse.getByRole('button',{name:'查询追溯'}).click()
  await expect(warehouse.getByRole('alert')).toBeVisible()
  await expect(trace).toBeHidden()
  const {targetNumber}=await get<{targetNumber:string}>(inspector,'/trace/lot/'+rawLots[0])
  await inspector.goto('/factories/'+factoryId+'/trace?type=lot&id='+rawLots[0])
  const rawTrace=inspector.getByLabel('追溯结果').getByRole('row')
    .filter({has:inspector.getByRole('rowheader',{name:'批次',exact:true})})
    .filter({has:inspector.getByRole('cell',{name:targetNumber,exact:true})})
  await rawTrace.getByText('查看追溯记录').click()
  await expect(rawTrace.getByRole('link',{name:`调查${targetNumber}影响`})).toBeVisible()
  await rawTrace.getByRole('link',{name:`查看${targetNumber}处置`}).click()
  await expect(inspector.getByRole('heading',{name:`${targetNumber} · 影响和处置记录`})).toBeVisible()
  await expect(inspector.getByRole('button',{name:'再隔离批次',exact:true})).toBeVisible()
  if(process.env.MANULATTICE_E2E_AGENT) {
    const correction=await post(inspector,'/supplier-corrections',{
      lotId:parents[1],title:'合成整改调查',problem:'复核隔离批次的样板材料',
    })
    const csrf=await (await inspector.request.get('/api/v1/session/csrf')).json()
    const uploaded=await inspector.request.post(base+'/supplier-corrections/'+correction.id+'/attachments',{
      headers:{[csrf.headerName]:csrf.token,'Idempotency-Key':crypto.randomUUID()},
      multipart:{version:'1',share:'false',allowModel:'true',file:{
        name:'合成抽检记录.txt',mimeType:'text/plain',buffer:Buffer.from('合成材料。第二笔收货包含 10 件隔离样品，建议复核留样。'),
      }},
    })
    expect(uploaded.status(),await uploaded.text()).toBe(200)
    await post(inspector,'/supplier-corrections/'+correction.id+'/publish',{version:2})
    await runInvestigation(inspector,'QUALITY',parents[1]!)
    await expect(inspector.getByText(/相关成品 40 件，已发货 40 件，追溯范围内隔离在库 10 件/)).toBeVisible()
    await expect(inspector.getByText(/获准用于本次调查的整改 TXT 摘录/)).toBeVisible()
    await inspector.getByLabel('批号或批次 ID').fill(targetNumber)
    await expect(inspector.getByRole('heading',{name:'已确认事实'})).toHaveCount(0)
    expect((await inspector.request.get(base+'/audit/investigation-usage')).status()).toBe(403)
    await admin.goto('/factories/'+factoryId+'/audit')
    await admin.getByText('Agent 调查用量与费用',{exact:true}).click()
    const usage=admin.getByRole('region',{name:'Agent 调查用量汇总'})
    await expect(usage).toContainText('质量异常')
    await expect(usage).toContainText('交期风险')
    if(process.env.MANULATTICE_E2E_AGENT==='stub') await expect(usage).toContainText('输入 200')
  }
  await inspector.goto('/factories/'+factoryId+'/lot-quality?lot='+parents[1])
  await inspector.getByRole('link',{name:'从此批次发起召回',exact:true}).click()
  await inspector.getByLabel('召回原因',{exact:true}).fill('复核第二笔来料的隔离和发货影响')
  await inspector.getByRole('button',{name:'发起召回',exact:true}).click()
  const recallPanel=inspector.getByLabel('召回详情')
  await expect(recallPanel).toContainText('已发货明细')
  await expect(recallPanel).toContainText('发现时 40 件')
  await expect(recallPanel).toContainText('发现时 10 件')
  const recallId=new URL(inspector.url()).searchParams.get('recall')
  if(!recallId)throw new Error('Missing recall detail route')
  const itemList=recallPanel.getByRole('list',{name:'召回影响项'})
  const shipmentItem=itemList.getByRole('listitem').filter({hasText:'已发货明细'})
  const lotItem=itemList.getByRole('listitem').filter({hasText:'在库批次'})
  for(const [item,owner] of [[shipmentItem,'web3-sales'],[lotItem,'web3-inspector']] as const) {
    await item.getByRole('button',{name:'分派',exact:true}).click()
    await item.getByLabel('本厂负责人用户名').fill(owner)
    await item.getByRole('button',{name:'保存分派',exact:true}).click()
    await expect(item).toContainText('负责人 '+owner)
  }
  await sales.goto('/factories/'+factoryId)
  await sales.getByRole('link',{name:'查看全部待办',exact:true}).click()
  await sales.getByLabel('待办类别').selectOption('recalls')
  const myRecall=sales.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:/RECALL-/})
  await expect(myRecall).toContainText('1 项待处置')
  await myRecall.click()
  const salesItems=sales.getByRole('list',{name:'召回影响项'}).getByRole('listitem')
  await expect(salesItems).toHaveCount(1)
  await salesItems.getByRole('button',{name:'记录处置结果',exact:true}).click()
  await salesItems.getByLabel('处置凭据').fill('已核对合成客户通知回执和发货数量 40 件')
  await salesItems.getByRole('button',{name:'保存处置结果',exact:true}).click()
  await expect(salesItems).toContainText('已处置')
  await lotItem.getByRole('button',{name:'记录处置结果',exact:true}).click()
  await lotItem.getByLabel('处置凭据').fill('已核对隔离库位 10 件')
  await lotItem.getByRole('button',{name:'保存处置结果',exact:true}).click()
  await expect(recallPanel.getByRole('button',{name:'提交结案审批',exact:true})).toBeEnabled()
  await recallPanel.getByRole('button',{name:'提交结案审批',exact:true}).click()
  await expect(recallPanel.getByRole('heading',{name:/RECALL-.*待审批/})).toBeVisible()
  const recallPath='/recalls/'+recallId
  const pendingRecall=await get<Result>(inspector,recallPath)
  await post(quality,recallPath+'/withdraw',{version:pendingRecall.version,note:'由审批人尝试撤回'},403)
  await post(inspector,recallPath+'/withdraw',{version:pendingRecall.version-1,note:'前一版本不能撤回'},409)
  await recallPanel.getByLabel('撤回原因').fill('客户响应凭据需补充')
  await recallPanel.getByRole('button',{name:'撤回结案申请',exact:true}).click()
  await expect(recallPanel.getByRole('heading',{name:/RECALL-.*处置中/})).toBeVisible()
  const saleRecall=await get<{items:Result[]}>(sales,recallPath)
  const [saleItem]=saleRecall.items
  if(!saleItem) throw new Error('Missing assigned recall item')
  const itemPath=recallPath+'/items/'+saleItem.id+'/reopen'
  await post(sales,itemPath,{version:saleItem.version,reason:'销售岗尝试重开'},403)
  await shipmentItem.getByRole('button',{name:'重新处置',exact:true}).click()
  await shipmentItem.getByLabel('重新处置原因').fill('补录客户签收证明')
  await shipmentItem.getByRole('button',{name:'确认重新处置',exact:true}).click()
  await expect(shipmentItem).toContainText('待处置')
  await expect(recallPanel.getByRole('button',{name:'提交结案审批',exact:true})).toBeDisabled()
  await sales.reload()
  await salesItems.getByRole('button',{name:'记录处置结果',exact:true}).click()
  await salesItems.getByLabel('处置凭据').fill('已核对客户签收证明和受影响 40 件')
  await salesItems.getByRole('button',{name:'保存处置结果',exact:true}).click()
  await expect(salesItems).toContainText('已处置')
  await inspector.getByRole('button',{name:'刷新召回单',exact:true}).click()
  await expect(shipmentItem).toContainText('已核对客户签收证明和受影响 40 件')
  await recallPanel.getByRole('button',{name:'提交结案审批',exact:true}).click()
  await expect(recallPanel.getByRole('heading',{name:/RECALL-.*待审批/})).toBeVisible()
  await quality.goto('/factories/'+factoryId+'/recalls?recall='+recallId)
  await quality.getByLabel('审批意见').fill('核对两条处置凭据，批准结案')
  await quality.getByRole('button',{name:'批准结案',exact:true}).click()
  await expect(quality.getByRole('heading',{name:/RECALL-.*已结案/})).toBeVisible()
  const audit=await get<{action:string; objectId:string; summary:string}[]>(admin,'/audit?size=30')
  const reopened=audit.find(event=>event.objectId===saleItem.id && event.action==='QUALITY_RECALL_ITEM_REOPENED')
  expect(JSON.parse(reopened?.summary??'null')).toMatchObject({
    reason:'补录客户签收证明', previousEvidence:'已核对合成客户通知回执和发货数量 40 件',
  })
  const withdrawn=audit.find(event=>event.objectId===recallId && event.action==='QUALITY_RECALL_WITHDRAW')
  expect(JSON.parse(withdrawn?.summary??'null')).toMatchObject({note:'客户响应凭据需补充'})

  const soon=new Date(Date.now()+3*86_400_000).toISOString().slice(0,10)
  for(let i=0;i<21;i++) {
    const risk=await post(sales,'/sales-orders',{customerId:customer.id,dueDate:soon,lines:[{materialId:product.id,quantity:'1'}]})
    await post(sales,'/sales-orders/'+risk.id+'/confirm',{version:risk.version})
  }
  await planner.goto('/factories/'+factoryId+'/work-queue')
  await planner.getByLabel('待办类别').selectOption('deliveries')
  await expect(planner.getByText('共 21 条',{exact:true})).toBeVisible()
  const riskRows=planner.getByRole('list',{name:'待办与异常'}).getByRole('listitem')
  await expect(riskRows).toHaveCount(20)
  await planner.getByRole('button',{name:'下一页',exact:true}).click()
  await expect(riskRows).toHaveCount(1)
  await expect(riskRows).toContainText('排产或停机风险')

  const maintainer=await worker('web3-maintenance','MAINTENANCE')
  await post(maintainer,'/maintenance',{deviceId:cutter.id,kind:'SERVICE',description:'切割设备周期保养',dueDate:soon,intervalDays:7})
  await post(maintainer,'/maintenance',{deviceId:cutter.id,kind:'REPAIR',description:'检查切割设备'})
  const otherTask=await post(maintainer,'/maintenance',{deviceId:bender.id,kind:'REPAIR',description:'检查折弯设备'})
  await maintainer.goto('/factories/'+factoryId)
  await maintainer.getByRole('list',{name:'待办与异常'}).getByRole('link',{name:/检查切割设备/}).click()
  await expect(maintainer.getByRole('row').filter({hasText:'切割设备周期保养'}).getByRole('cell',{name:soon,exact:true})).toBeVisible()
  await expect(maintainer.getByRole('heading',{name:/检查切割设备/})).toBeVisible()
  await expect(maintainer.getByRole('button',{name:'领取维护',exact:true})).toBeVisible()
  await maintainer.route('**/maintenance/'+otherTask.id,route=>route.fulfill({status:503}),{times:1})
  await maintainer.getByRole('button',{name:/检查折弯设备/}).click()
  await expect(maintainer.getByRole('alert')).toBeVisible()
  await expect(maintainer.getByRole('button',{name:'领取维护',exact:true})).toHaveCount(0)
})
