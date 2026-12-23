'use strict'

const reviewModel=()=>investigation.read(r)
const viewOf=id=>reviewModel().items[id]
const workflow=['Не просмотрено','В работе','Требует разбора','Закрыто']
const priorityHelp='Сначала ручной разбор, затем событие в сеансе игры, независимые подтверждения и более новые отметки. Время сбора не заменяет время события.'
const rowHeight=78
let extraFilters=new Set(),sortMode='priority',listOffset=0,compactView=false
const workState=i=>admin?files[idx].states.get(i)||0:0
function resetReview(){
 extraFilters.clear()
 sortMode='priority'
 listOffset=0
 compactView=false
 document.body.classList.remove('concentrate')
}
const facets=[
 ['deleted','Удаление',x=>!!x.deletion],['renamed','Переименование',x=>x.rename],
 ['during','Запуск в игре',x=>x.during],['before','За 10 мин до проверки',x=>x.before],
 ['verified','Только подтверждённые события',x=>x.direct&&!x.warnings.length&&x.events.every(v=>v.certainty==='direct')],['gaps','Ограничения',x=>x.limits.length>0],
 ['strong','Высокая уверенность',x=>x.high],['dll','DLL',x=>x.events.some(y=>/\.dll$/i.test(y.object))],
 ['reg','Реестр',x=>registryEvidence(x.e)],['conflict','Расхождения',x=>x.warnings.length>0],
 ['untouched','Не просмотрены',x=>workState(x.i)===0]
]
function filterIDs(){
 const m=reviewModel()
 const list=m.items.filter(x=>{
  const e=x.e
  return (!run||String(e.Run||0)===run)&&
   (kind==='all'||kind===e.Kind||kind===e.Tag||kind==='reg'&&registryEvidence(e)||kind==='new'&&workState(x.i)===0)&&
   facets.every(([k,,test])=>!extraFilters.has(k)||test(x))
 })
 return list.sort(({time:m.recent,name:(a,b)=>(a.name||a.e.Title).localeCompare(b.name||b.e.Title,'ru'),
  sources:(a,b)=>Number(b.independent)-Number(a.independent)||m.recent(a,b)})[sortMode]||m.priority).map(x=>x.i)
}
function controls(){
 const base=[['all','Все'],['review','Для разбора'],['info','Сведения'],['cleanup','Очистка'],['reg','Реестр']]
 if(r.Mode==='dma')base.push(['hw','DMA'])
 if(admin)base.push(['new','Не просмотрены'])
 const more=facets.filter(([k])=>admin||k!=='untouched')
 return `<div class="filters reviewFilters">${base.map(([k,t])=>btn('filter:'+k,t,kind===k?'on':'')).join('')}
 ${runSelect()}<select id="sortMode" aria-label="Сортировка" title="${priorityHelp}">${Object.entries({priority:'По приоритету',time:'По времени',name:'По имени',sources:'Независимые сначала'}).map(([k,t])=>`<option value="${k}" ${sortMode===k?'selected':''}>${t}</option>`).join('')}</select>
 ${btn('filterMenu','Фильтры'+(extraFilters.size?' · '+extraFilters.size:''),extraFilters.size?'on':'','settings')}
 ${admin?'':btn('rankHelp','Порядок','flat')}</div>
 ${extraFilters.size?'<div class="filters">'+more.filter(([k])=>extraFilters.has(k)).map(([k,t])=>btn('facet:'+k,t+' ×','on')).join('')+'</div>':''}`
}
const statusText=x=>x.warnings.length?'Есть расхождения':x.deletion?'Удаление подтверждено':x.recycled?'Перемещение в Корзину':x.missing?'Не найден по прежнему пути':x.rename?'Переименование':x.start?'Запуск подтверждён':'Состояние файла неизвестно'
const confidence=x=>x.high?'Высокая':x.direct?'Есть прямые наблюдения':x.events.some(v=>v.certainty==='inferred')?'Косвенные данные':'Недостаточно данных'
const certaintyLabel=x=>({direct:'Прямая запись',inferred:'Выведено',unknown:'Не установлено'})[x.certainty]
const minuteFormats=[false,true].map(useUTC=>new Intl.DateTimeFormat('ru-RU',{...(useUTC?{timeZone:'UTC'}:{}),dateStyle:'short',timeStyle:'short'}))
function eventTime(x){
 if(!Number.isFinite(x.from))return 'Время неизвестно'
 const value=t=>minuteFormats[utc?1:0].format(t)
 if(x.precision==='interval')return time(x.at)+' — '+time(x.end)
 if(x.precision==='approximate')return '≈ '+value(x.from)
 return time(x.at)
}
function rowHTML(i){
 const x=viewOf(i),e=x.e
 const title=x.name||e.Title
 const meta=x.deletion||x.recycled||x.missing?statusText(x):x.name?e.Title:e.Source
 return `<button type="button" class="item reviewRow ${i===sel?'on':''}" data-a="item:${i}" aria-current="${i===sel}" title="${esc(e.Title)}">
 <i class="dot ${e.Kind==='review'?'orange':'muted'}"></i><span><b>${esc(title)}</b><small>${esc(meta)}</small>
 <small>${esc(eventTime(x.keyEvent))}${admin&&workState(i)?' · '+workflow[workState(i)]:''}</small></span></button>`
}
let visibleIDs=[]
function drawRows(force=false){
 const box=$('#reviewList')
 if(!box)return
 const ids=visibleIDs
 const first=Math.max(0,Math.floor(box.scrollTop/rowHeight)-4)
 const end=Math.min(ids.length,first+Math.ceil(box.clientHeight/rowHeight)+9)
 const stamp=first+'-'+end
 if(box.dataset.slice===stamp&&!force)return
 box.dataset.slice=stamp
 const inside=box.firstElementChild
 const active=box.contains(document.activeElement)?document.activeElement.dataset.a:null
 inside.style.paddingTop=first*rowHeight+'px'
 inside.innerHTML=ids.slice(first,end).map(rowHTML).join('')
 if(active)Array.from(inside.children).find(b=>b.dataset.a===active)?.focus({preventScroll:true})
}
function mountRows(){
 const list=$('#reviewList')
 if(!list)return
 const position=visibleIDs.indexOf(sel)*rowHeight
 if(position<listOffset||position+rowHeight>listOffset+list.clientHeight)listOffset=Math.max(0,position-rowHeight)
 list.scrollTop=listOffset
 drawRows(true)
 list.onscroll=()=>{listOffset=list.scrollTop;drawRows()}
}
window.addEventListener('resize',()=>drawRows())
function field(title,value,source){
 return `<div class="datum"><small>${esc(title)}</small><b>${esc(value)}</b><small>${esc(source)}</small></div>`
}
// Preserve actual event time on the X axis even when several events share a pixel.
function positionMarkers(track){
 const markers=Array.from(track.querySelectorAll('button'),b=>({b,x:b.offsetLeft}))
 const lanes=[]
 for(const m of markers){
  let lane=0
  while(lanes[lane]?.some(x=>Math.abs(x-m.x)<15))lane++
  ;(lanes[lane]??=[]).push(m.x)
  m.b.style.top=20*lane-4+'px'
 }
 track.style.marginBottom=18+20*Math.max(0,lanes.length-1)+'px'
}
const trackObserver=new ResizeObserver(entries=>entries.forEach(e=>positionMarkers(e.target)))
function layoutTracks(){
 trackObserver.disconnect()
 document.querySelectorAll('.track').forEach(t=>{positionMarkers(t);trackObserver.observe(t)})
}
function band(x){
 const g=x.game
 if(!g)return '<p class="hint">Нет однозначной привязки к сеансу. Шкала игры недоступна.</p>'
 const a=Date.parse(g.Start),b=Date.parse(g.End)
 if(!Number.isFinite(a)||!Number.isFinite(b)||b<=a)return `<p class="hint">${esc(g.Source)} · ${time(g.Start)} · нет обеих границ сеанса для шкалы.</p>`
 const points=x.events.filter(v=>Number.isFinite(v.from))
 const lo=Math.min(a,...points.map(v=>v.from)),hi=Math.max(b,...points.map(v=>Math.max(v.from,v.to||0)))
 const pct=t=>100*(t-lo)/(hi-lo)
 return `<div class="sessionStrip"><div class="row"><small>${esc(g.Game)} · №${g.Record}</small><small>${esc(g.Source)}</small></div>
 <div class="track"><i style="left:${pct(a)}%;width:${pct(b)-pct(a)}%"></i>${points.map(v=>`<button data-a="jumpEvent:${x.events.indexOf(v)}" style="left:${pct(v.from)}%" title="${esc(investigation.label(v.type)+' · '+eventTime(v))}" aria-label="${esc(investigation.label(v.type)+` · `+eventTime(v))}"></button>`).join('')}</div>
 <div class="row"><small>Вход · ${time(g.Start)}</small><small>Выход · ${time(g.End)}</small></div></div>`
}
function timelineCard(x){
 return `<div class="row"><small>${esc(utc?'UTC':Intl.DateTimeFormat().resolvedOptions().timeZone)} · время источника в подробностях</small>${btn('utc',utc?'Местное время':'UTC','flat','time')}</div>`+band(x)+
 [...x.events].sort((a,b)=>(a.from||Infinity)-(b.from||Infinity)).map(v=>`<details id="event-${x.events.indexOf(v)}" class="traceEvent ${v.certainty==='direct'?'':'inferred'}">
 <summary>${esc(investigation.label(v.type))} · ${esc(v.object||'Объект не указан')}<small>${esc(eventTime(v))} · ${esc(v.source)} · ${certaintyLabel(v)}</small></summary>
 <p>${v.precision==='approximate'?'Отметка источника · ':''}${esc(v.at||'Время не указано')}${v.end&&v.end!==v.at?' — '+esc(v.end):''} · ${esc(v.zone==='Z'?'UTC':v.zone||'Пояс неизвестен')}</p>
 <p>${esc(v.key?'Ключ в отчёте · '+v.key:'Идентификатор файла не передан')}</p>${v.limits.map(s=>'<p class="orange">'+esc(s.Name+' · '+(s.Detail||sourceLabel[s.State]))+'</p>').join('')}
 ${btn('raw:'+x.events.indexOf(v),'Исходная запись','flat','list')}</details>`).join('')
}
function proofCard(x){
 return x.events.map((v,j)=>`<div class="line"><div><b>${esc(v.source)}</b><p>${esc(investigation.label(v.type))} · ${esc(v.object||'Нет объекта')} · ${certaintyLabel(v)}</p>
 <small>${esc(eventTime(v))} · ${esc(v.ref||'Evidence/'+x.i)}</small></div>${btn('raw:'+j,'Запись','flat','list')}</div>`).join('')+
 (x.e.Critical?.length?'<p>Без одного из этих классов правило теряет подтверждение · '+x.e.Critical.map(k=>esc(Object.hasOwn(labels,k)?labels[k]:k)).join(', ')+'</p>':'')
}
function overviewCard(x){
 const e=x.e
 const main=x.keyEvent
 const load=x.events.find(v=>v.type==='load'||v.type==='module')
 const source=v=>v.source+' · '+certaintyLabel(v)
 const why=x.independent?'Правило подтверждено независимыми наблюдениями.':'Показано для сверки с другими данными.'
 return `<div class="proofline synopsis">
 ${load&&!x.start?field('Модуль',eventTime(load),source(load)):field('Запуск',x.start?eventTime(x.start):'Нет данных',x.start?source(x.start):'Нет записи запуска этого процесса')}
 ${field(x.recycled&&!x.deletion?'Корзина':'Удаление',x.deletion||x.recycled?eventTime(x.deletion||x.recycled):'Нет данных',x.deletion||x.recycled?source(x.deletion||x.recycled):'Нет прямой записи удаления')}
 ${field('Связь с игрой',x.linked?'Действие в сеансе':x.during?'Совпадение по времени':x.game?'Указан сеанс':'Не установлена',x.game?x.game.Source:'Нет однозначной связи')}</div>
 <div class="why"><b>${esc(e.Title)}</b><p>${esc(e.Fact&&e.Fact!==x.name?e.Fact:why)}</p></div>
 <small>Уверенность · ${esc(confidence(x))} · ${esc(x.sources.join(' · '))}</small>
 ${x.start&&x.deletion&&!x.rename?'<p class="hint">Запуск и удаление показаны в рамках одной находки. Тождество файлов не установлено.</p>':''}
 ${x.start&&x.rename?'<p class="caution">Процесс и цепочка USN имеют разные ключи. Их связь предположительна.</p>':''}
 ${x.limits.length?`<div class="caution">${x.limits.slice(0,3).map(v=>`<p>${esc(v.Name)} · ${esc(v.Detail||sourceLabel[v.State])}</p>`).join('')}${btn('scopeGaps','Покрытие','flat')}</div>`:''}
 <details><summary>Что проверить дальше</summary><p>${esc(e.Alternative)}</p><p>${e.Tag==='hw'?'Сверьте модель, назначение и историю установки платы.':'Сверьте имя, время и источники события. Уточните обновления, карантин и разрешённые оверлеи.'}</p></details>
 <details><summary>Дополнительные сведения</summary>${field('Ключевое событие',investigation.label(main.type)+' · '+eventTime(main),source(main))}
 ${field('Объект',x.name||'Нет имени файла','Имя из наблюдения. Полный путь не передаётся.')}
 ${field('Длительность работы','Нет данных','Нет пары запуска и выхода. Удаление файла не означает завершение процесса.')}
 ${field('Проверка пути',x.missing?'Не найден · '+eventTime(x.missing):'Не установлено',x.missing?source(x.missing):'Историческая запись не проверяет наличие файла сейчас.')}</details>`
}
function detailCard(x){
 const e=x.e,note=admin?files[idx].notes.get(sel):''
 const head=x.name||e.Title
 const hash=e.Fact.match(/\b[a-fA-F0-9]{64}\b/)?.[0]
 const body=tab===0?overviewCard(x):tab===1?proofCard(x):tab===2?timelineCard(x):
 `<div class="box mono">${esc(e.Rule)} · ${esc(r.Engine)} · JSON v${r.schema_version||1}<p>${esc(e.Fact)}</p><p>${esc(e.Source)}</p></div>${hash?btn('hash','Скопировать SHA-256','','copy'):''}${btn('raw:0','Показать запись','','list')}`
 const state=admin?`<select id="work" aria-label="Статус разбора">${workflow.map((t,i)=>`<option value="${i}" ${workState(sel)===i?'selected':''}>${t}</option>`).join('')}</select>`:''
 return `<div class="panel stack casePanel"><div class="row">${tag(e.Kind==='review'?'Ручной разбор':'Сведения',e.Kind==='review'?'orange':'muted')}${state}${btn('expand',compactView?'К списку':'Развернуть','flat','apps')}</div>
 <h2>${esc(head)}</h2><p class="caseStatus">${esc(x.name?statusText(x):confidence(x))} · ${x.verdict==='insufficient'?'Недостаточно данных для вывода':'Нарушение не подтверждено'}</p>
 ${x.warnings.map(t=>'<div class="caution">'+esc(t)+'</div>').join('')}
 <div class="tabs">${['Обзор','Доказательства','История','Детали'].map((t,i)=>btn('tab:'+i,t,i===tab?'on':'')).join('')}</div>${body}
 ${note?'<div class="note"><small>Моя заметка</small><p>'+esc(note)+'</p></div>':''}
 <div class="actions">${moduleLink(e)}${btn('related','Хронология','','time')}${admin?btn('mark',workState(sel)===3?'Открыть снова':'Закрыть разбор','primary','yes')+btn('note',note?'Заметка •':'Заметка','flat','copy'):''}</div></div>`
}
function findings(){
 visibleIDs=filterIDs()
 if(!visibleIDs.includes(sel))sel=visibleIDs[0]
 if(!visibleIDs.length){
  compactView=false;document.body.classList.remove('concentrate')
  return controls()+blank('Подходящих находок нет')+btn('page:find','Сбросить фильтры')
 }
 const q=admin?queue(visibleIDs):''
 return controls()+q+`<div class="split cases"><div id="reviewList" aria-label="Список находок"><div style="height:${visibleIDs.length*rowHeight}px"></div></div>
 <div class="divider" role="separator" aria-label="Ширина списка" aria-orientation="vertical" tabindex="0"></div>
 ${detailCard(viewOf(sel))}</div>`
}
function setWork(n){
 if(!admin||!workflow[n]||sel==null)return
 const f=files[idx]
 f.states.set(sel,n)
 if(n===3)f.marks.add(sel)
 else f.marks.delete(sel)
 paint()
}
function reviewAction(k,v){
 switch(k){
 case 'copyName':{const x=viewOf(+v);clip(x.name||x.e.Title);break}
 case 'inspectHistory':sel=+v;tab=2;paint();break
 case 'filterMenu':
  pop('Фильтры',facets.filter(([key])=>admin||key!=='untouched').map(([key,title])=>`<label><input type="checkbox" name="facet" value="${key}" ${extraFilters.has(key)?'checked':''}>${title}</label>`).join('')+'<p>Все выбранные условия действуют одновременно. Временной фильтр использует только события запуска.</p><div class="actions">'+btn('applyFilters','Применить','primary')+btn('clearFilters','Сбросить')+'</div>')
  break
 case 'clearFilters':case 'applyFilters':
  extraFilters=new Set(k==='clearFilters'?[]:Array.from(dlg.querySelectorAll('input:checked'),x=>x.value))
  dlg.close();listOffset=tab=0;paint();break
 case 'facet':extraFilters.delete(v);listOffset=tab=0;paint();break
 case 'rankHelp':
  pop('Порядок разбора','<p>'+priorityHelp+'</p><p>Высокая уверенность означает, что правило ручного разбора прошло проверку независимости, все события прямые и датированы, связанных пробелов и расхождений не выявлено. Это оценка данных в отчёте. Подлинность самого файла не установлена.</p>');break
 case 'expand':compactView=!compactView;document.body.classList.toggle('concentrate',compactView);paint();break
 case 'mark':setWork(workState(sel)===3?1:3);break
 case 'raw':{
  const x=viewOf(page==='time'?focus.index:sel),a=x.events[+v],parts=a.ref.split('/')
  const item=a.ref?x.e[parts[0]][+parts[1]]:x.e
  const summary=a.summary?`<p class="mono">Сводка · Evidence/${x.i}/${esc(a.summary)}</p><pre>${esc(JSON.stringify(x.e.Facts[+a.summary.slice(6)],null,2))}</pre>`:''
  pop('Первичные данные',`<p class="mono">Evidence/${x.i}/${esc(a.ref)}</p><pre>${esc(JSON.stringify(item,null,2))}</pre>${summary}<p>Запись из отчёта. Исходный журнал Windows сюда не входит.</p>`)
  break
 }
 case 'jumpEvent':{
  const el=$('#event-'+Number(v));if(el){el.open=true;el.scrollIntoView({block:'nearest'})}
  break
 }
 case 'reportData':pop('Данные отчёта','<textarea readonly rows="16"></textarea>');$('dialog textarea').value=JSON.stringify(r,null,2);break
 case 'original':{
  if(!admin)break
  const link=document.createElement('a')
  link.download='Nova-'+r.ID+'.json';link.href=URL.createObjectURL(files[idx].file);link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href),20000)
  break
 }
 case 'collapse':document.body.classList.toggle('folded');break
 default:return false
 }
 return true
}
function resizeList(w){
 const split=$('.cases')
 if(!split)return
 const width=Math.min(Math.max(240,w),Math.max(240,split.clientWidth-450))
 document.documentElement.style.setProperty('--shelf',width+'px')
}
document.addEventListener('pointerdown',e=>{
 const handle=e.target.closest('.divider')
 if(!handle||e.button!==0)return
 const left=$('.cases').getBoundingClientRect().left
 handle.setPointerCapture(e.pointerId)
 handle.onpointermove=t=>resizeList(t.clientX-left)
 handle.onlostpointercapture=()=>{handle.onpointermove=null}
})
document.addEventListener('keydown',e=>{
 if(e.target.matches('.divider')&&['ArrowLeft','ArrowRight'].includes(e.key)){
  e.preventDefault();resizeList($('#reviewList').offsetWidth+(e.key==='ArrowRight'?16:-16))
 }
 if(e.key==='Escape'&&compactView&&!dlg.open&&!term){e.stopImmediatePropagation();reviewAction('expand')}
})
document.addEventListener('change',e=>{
 if(e.target.id==='work')setWork(+e.target.value)
 if(e.target.id==='sortMode'){sortMode=e.target.value;listOffset=0;sel=undefined;tab=0;paint()}
})

// Scope shortcuts to the report. Leave native copy and text selection intact.
function closeContext(){document.querySelector('.rowMenu')?.remove()}
document.addEventListener('contextmenu',e=>{
 const row=e.target.closest('.reviewRow')
 closeContext()
 if(!row||dlg.open)return
 e.preventDefault()
 const i=Number(row.dataset.a.split(':')[1]),x=viewOf(i)
 const menu=document.createElement('div')
 menu.className='rowMenu'
 menu.innerHTML=btn('item:'+i,'Обзор','flat','home')+btn('inspectHistory:'+i,'История','flat','time')+
  btn('copyName:'+i,x.name?'Скопировать имя':'Скопировать заголовок','flat','copy')
 document.body.append(menu)
 menu.style.left=Math.max(0,Math.min(e.clientX,innerWidth-menu.offsetWidth-6))+'px'
 menu.style.top=Math.max(0,Math.min(e.clientY,innerHeight-menu.offsetHeight-6))+'px'
 menu.querySelector('button').focus({preventScroll:true})
})
document.addEventListener('pointerdown',e=>{if(!e.target.closest('.rowMenu'))closeContext()})
document.addEventListener('click',closeContext)
window.addEventListener('resize',closeContext)
document.addEventListener('keydown',e=>{
 if(document.querySelector('.rowMenu')&&e.key==='Escape'){closeContext();e.stopImmediatePropagation();return}
 if(dlg.open||screen!=='desk'||page!=='find'||term||sel==null||e.altKey||e.metaKey||e.target.matches('input,textarea,select'))return
 if(e.ctrlKey&&e.code==='KeyC'&&!getSelection().toString()){
  e.preventDefault();const x=viewOf(sel);clip(x.name||x.e.Title)
 }else if(!e.ctrlKey&&e.code==='KeyT'){
  e.preventDefault();tab=2;paint()
 }else if(admin&&!e.ctrlKey&&!e.repeat&&e.code==='Space'&&e.target.matches('.reviewRow,body')){
  e.preventDefault();setWork(workState(sel)===3?1:3)
 }
})
