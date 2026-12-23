'use strict'

let showGraph=false
let dllIndex=0,dllCategory=0,dllQuery='',dllZoom=100,inspector=0,timeZoom=0,timeCenter=0
function resetStudio(){
 showGraph=false
 dllIndex=-1;dllCategory=inspector=timeZoom=timeCenter=0
 dllZoom=100;dllQuery=''
}
const hashKey=h=>/^[a-f0-9]{64}$/i.test(h||'')?h.toLowerCase():''
const identity=(name,h)=>hashKey(h)&&JSON.stringify([String(name).toLowerCase(),hashKey(h)])
const atlasCache=new WeakMap()
function moduleData(report){
 if(atlasCache.has(report))return atlasCache.get(report)
 const index=new Map(),list=[]
 function add(m,live){
  const key=identity(m.Name,m.Hash)
  // The key describes equal content only. Never collapse individual rows.
  const item={...m,id:list.length,live,logs:[],links:new Set(),key}
  list.push(item)
  if(key)index.set(key,index.has(key)?null:item)
  return item
 }
 for(const v of report.Modules||[])add(v,true)
 for(const v of report.Chain||[]){
  if(/\.dll$/i.test(v.Object)&&hashKey(v.Hash))add({Name:v.Object,Hash:v.Hash},false).logs.push(v)
 }
 for(const [i,e] of (report.Evidence||[]).entries()){
  for(const f of e.Facts||[])index.get(identity(f.Object,f.SHA256))?.links.add(i)
 }
 const data={index,list}
 atlasCache.set(report,data)
 return data
}
const sigLabel=v=>new Map([['Valid','Подпись проверена'],['NotSigned','Подпись не найдена'],['HashMismatch','Ошибка подписи']]).get(v.Signature)||'Нет данных о подписи'
function moduleLink(e){
 for(const f of e.Facts||[]){
  const v=moduleData(r).index.get(identity(f.Object,f.SHA256))
  if(v)return btn('dll:'+v.id,'Сравнить DLL','','dll')
 }
 return ''
}
function dllRow(v){
 const line=v.live?sigLabel(v):'История загрузки'
 return btn('dll:'+v.id,`<i class="dot ${v.links.size?'orange':v.Signature==='Valid'?'green':'muted'}"></i><span>${esc(v.Name)}<small>${line}</small><code>${hashKey(v.Hash).slice(0,12)||'Без SHA-256'}</code></span>${ic('arrow',15)}`,'item dllrow'+(page==='dll'&&!term&&dllIndex===v.id?' on':''))
}
function moduleResults(){
 const a=moduleData(r).list.filter(v=>match([v.Name,v.Hash,v.Code,v.Signature,v.Signer,sigLabel(v)]))
 return section('Модули игры · '+a.length,a.slice(0,limit).map(dllRow).join('')+(a.length>limit?btn('more','Показать ещё'):''))
}
function atlas(){
 const all=moduleData(r).list
 if(!all.length)return blank('В отчёте нет снимков модулей или связанных загрузок DLL.')+btn('page:list','Посмотреть покрытие','','list')
 return `<div class="filters atlasControls"><input id="dllQuery" type="search" aria-label="Поиск модулей" placeholder="Имя, SHA-256 или издатель" value="${esc(dllQuery)}">${['Все','С находками','Подпись проверена','Без подтверждения'].map((t,i)=>btn('dllFilter:'+i,t,i===dllCategory?'on':'')).join('')}</div><div id="atlas">${atlasBody()}</div>`
}
function atlasBody(){
 const q=dllQuery.trim().toLowerCase()
 const all=moduleData(r).list
 const a=all.filter(v=>[true,v.links.size,v.Signature==='Valid',v.Signature!=='Valid'][dllCategory]&&(!q||[v.Name,v.Hash,v.Signer,v.Code].some(s=>s&&s.toLowerCase().includes(q))))
 a.sort((a,b)=>b.links.size-a.links.size||a.Name.localeCompare(b.Name,'ru')||a.id-b.id)
 if(!a.length)return blank()+btn('page:dll','Сбросить фильтры')
 let v=all[dllIndex]
 if(!a.includes(v)){v=a[0];dllIndex=v.id;inspector=0}
 const n=Math.max(a.indexOf(v)+1,limit)
 if(!showGraph)return `<div class="panel dllTable">
 <div class="row"><h3>Модули · ${a.length}</h3><small>Выберите строку, чтобы открыть связи</small></div>
 <div class="dllHeaders"><span>Имя</span><span>Подпись</span><span>SHA-256</span><span>Источник</span></div>
 ${a.slice(0,limit).map(m=>btn('dll:'+m.id,`<b>${esc(m.Name)}</b><span>${esc(m.live?sigLabel(m):'Нет сведений')}</span><code>${hashKey(m.Hash).slice(0,12)||'Нет хеша'}</code><span>${m.live?'Снимок':'Журнал'}</span>${ic('arrow',15)}`,'item dllrow')).join('')}
 ${a.length>limit?btn('more','Показать ещё'):''}</div>`
 return `<div class="moduleShelf"><div class="row"><b>Модули</b>${tag(a.length+' из '+all.length)}</div><div class="shelfRows">${a.slice(0,n).map(dllRow).join('')}${n<a.length?btn('more','Показать ещё'):''}</div></div>
 <div class="panel atlasPanel"><div class="row"><div class="actions">${btn('table','К таблице','flat','list')}<h3>Карта связей</h3></div><div class="filters"><button data-a="zoom:-1" aria-label="Уменьшить" ${dllZoom===100?'disabled':''}>−</button>
 <button data-a="zoom:0" title="Сбросить масштаб">${dllZoom}%</button>
 <button data-a="zoom:1" aria-label="Увеличить" ${dllZoom===200?'disabled':''}>+</button></div></div>
 <div id="viewport" tabindex="0" aria-label="Схема модуля, перетащите для перемещения"><div class="mapSpace" style="--zoom:${dllZoom/100}">
 <div class="diagram">
 <svg viewBox="0 0 600 270" preserveAspectRatio="none" aria-hidden="true">
  <path class="p1" pathLength="1" d="M294 135H102"/>
  <path class="p2" pathLength="1" d="M294 135L492 67.5"/>
  <path class="p3" pathLength="1" d="M294 135L492 202.5"/>
 </svg>
 ${graphNode(0,'dll','Модуль',v.Name)}
 ${graphNode(1,'shield','Наблюдения',[v.live?'Снимки · '+(v.Samples??'нет данных'):'',v.logs.length?'События · '+v.logs.length:''].filter(Boolean).join(' / '))}
 ${graphNode(2,'yes','Подпись',sigLabel(v))}
 ${graphNode(3,'find','Связанные находки',String(v.links.size))}
 </div></div></div><div class="inspector">${inspectNode(v)}</div></div>`
}
function graphNode(i,k,label,value){
 return btn('node:'+i,ic(k,20)+`<small>${label}</small><b title="${esc(value)}">${esc(value)}</b>`,'node n'+i+(inspector===i?' active':''))
}
function inspectNode(v){
 if(inspector===1)return (v.live?recordLine('Снимки игры · '+(v.Samples??'нет данных'),time(v.First)+' – '+time(v.Last)):'')+v.logs.map(z=>recordLine(z.Action,time(z.At)+' · '+z.Origin,z.Actor)+(z.Run&&r.Runs?.some(t=>t.Record===z.Run)?btn('session:'+Number(z.Run),'Сеанс №'+Number(z.Run),'flat','time'):'')).join('')
 if(inspector===2)return recordLine(sigLabel(v),v.Signer||'Издатель не указан','Локальная проверка файла. Отсутствие результата само по себе не указывает на нарушение.')
 if(inspector===3)return [...v.links].map(i=>entry(ev()[i],i)).join('')||blank('Нет наблюдений с тем же именем и SHA-256.')
 return `<div class="row"><b>${esc(v.Name)}</b>${hashKey(v.Hash)?btn('copyDLL','Скопировать SHA-256','flat','copy'):tag('Нет SHA-256')}</div><code>${hashKey(v.Hash)}</code><p>${v.key?'Совпадение имени и SHA-256 описывает содержимое. Идентичность файлов не установлена.':'Хеш неизвестен. Объединение с другими источниками отключено.'}</p>`
}
function zoomGraph(step){
 const box=$('#viewport'),canvas=$('.diagram')
 if(!box)return
 const from=dllZoom/100,oldX=box.scrollLeft,oldY=box.scrollTop
 const cx=box.clientWidth/2,cy=box.clientHeight/2
 dllZoom=step?Math.min(200,Math.max(100,dllZoom+step*25)):100
 const to=dllZoom/100
 if(to===from)return
 // Reserve the final scroll area once. Only the inner drawing moves.
 canvas.parentNode.style.setProperty('--zoom',to)
 box.scrollLeft=(oldX+cx)*to/from-cx
 box.scrollTop=(oldY+cy)*to/from-cy
 motion.zoom(canvas,box.scrollLeft-oldX,box.scrollTop-oldY,from,to)
 $('[data-a="zoom:0"]').textContent=dllZoom+'%'
 $('[data-a="zoom:-1"]').disabled=dllZoom===100
 $('[data-a="zoom:1"]').disabled=dllZoom===200
}
document.addEventListener('pointerdown',e=>{
 const box=e.target.closest('#viewport')
 if(!box||e.target.closest('button')||e.button!==0||e.pointerType==='touch')return
 const x=e.clientX+box.scrollLeft,y=e.clientY+box.scrollTop
 box.setPointerCapture(e.pointerId)
 box.onpointermove=t=>{box.scrollLeft=x-t.clientX;box.scrollTop=y-t.clientY}
 box.onlostpointercapture=()=>{box.onpointermove=null}
})
document.addEventListener('input',e=>{
 if(e.target.id!=='dllQuery')return
 const before=motion.capture()
 dllQuery=e.target.value;limit=80;dllZoom=100;inspector=0;$('#atlas').innerHTML=atlasBody()
 motion.present(before,'dll')
})
function timeView(){
 let a=timeline().filter(v=>!run||String(v[4]||0)===run)
 const anchor=a[timeCenter]&&Number.isFinite(Date.parse(a[timeCenter][0]))?a[timeCenter]:a.find(v=>Number.isFinite(Date.parse(v[0]))),t=Date.parse(anchor?.[0])
 const controls=`<div class="filters">${runSelect()+btn('utc',utc?'UTC':'Местное время')}${[0,30,10,1].map(m=>btn('window:'+m,m?'± '+m+' мин':'Всё время',timeZoom===m?'on':'')).join('')}</div>`
 const points=a.map((v,i)=>[v,i]).filter(([v])=>!timeZoom||Math.abs(Date.parse(v[0])-t)<=timeZoom*60000)
 const header=anchor?`<div class="row"><small>${timeZoom?'Центр окна · '+time(anchor[0]):'Выберите время события для приближения'}</small>${tag(points.length+' из '+a.length)}</div>`:''
 return controls+header+section('События и наблюдения',points.slice(0,limit).map(([[at,name,src,id],i])=>`<div class="tick" style="--step:${Math.min(i,9)}">${Number.isFinite(Date.parse(at))?btn('pin:'+i,time(at),i===timeCenter&&timeZoom?'selected':'flat','time'):tag('Нет времени')}${id!=null?entry(ev()[id],id):recordLine(name,src)}</div>`).join('')+(points.length>limit?btn('more','Показать ещё'):''))
}
function coverageBar(items){
 const states=['checked','empty','partial','unavailable','na']
 return `<div class="panel"><div class="meter">${states.map(k=>`<i class="c-${k}" style="flex:${items.filter(x=>x.State===k).length}"></i>`).join('')}</div><div class="legend">${states.map(k=>`<small><i class="dot c-${k}"></i> ${sourceLabel[k]} · ${items.filter(x=>x.State===k).length}</small>`).join('')}</div></div>`
}
function registryView(search=false){
 const z=r.Registry
 if(!z)return search?'':blank('В этом отчёте нет снимков реестра.')
 const start=z.Start?.Counts||{},end=z.End?.Counts||{}
 const stores=[...new Set([...Object.keys(start),...Object.keys(end),...(z.Changes||[]).map(d=>d.Store)])]
 const matches=k=>!search||match(['Реестр',k])
 const rows=(z.Changes||[]).filter(v=>matches(v.Store)).map(v=>`<div class="sourceRow registryRow"><div><b>${esc(v.Store)}</b><small> · ${v.Before} → ${v.After}</small><p>${time(v.From)} – ${time(v.To)}</p></div><div>${tag('Появилось '+v.Added)} ${tag('Исчезло '+v.Missing,v.Missing?'orange':'')}</div></div>`).join('')
 const totals=stores.filter(k=>matches(k)&&(Object.hasOwn(start,k)||Object.hasOwn(end,k))).map(k=>recordLine(k,`До проверки · ${start[k]??'нет данных'}    После · ${end[k]??'нет данных'}`)).join('')
 if(search&&!rows&&!totals)return ''
 const info=rows?'<p>Уникальные пути EXE в двух полных снимках. Исчезновение записи не устанавливает причину или время удаления.</p>'+rows:blank('Нет сопоставимых снимков имён. Отсутствие данных не означает очистку.')
 return section('Реестр · изменения за проверку',info+(totals?`<details ${search||!rows?'open':''}><summary>Общие счётчики разделов</summary>${totals}</details>`:'')+btn('scopeGaps','Пробелы в покрытии','flat','list'))
}
function compareDetails(a,b){
 const set=x=>new Set(moduleData(x).index.keys()),x=set(a),y=set(b)
 function line(data,other){
  const list=[...data].filter(k=>!other.has(k))
  return list.length?`<details><summary>Отличающиеся модули · ${list.length}</summary>${list.map(k=>recordLine(...JSON.parse(k))).join('')}</details>`:''
 }
 function row(z,d,other){
  const c=z.Registry?.Changes||[]
  return `<h3>${esc(z.ID.slice(0,8))} · ${time(z.Start)}</h3><p>${d.size} модулей с хешем · ${c.length?'исчезло записей за проверку '+c.reduce((a,b)=>a+b.Missing,0):'нет сравнения реестра'}</p>${line(d,other)}`
 }
 return '<p>Отчёты могут относиться к разным компьютерам. Состав зависит от доступных источников.</p>'+row(a,x,y)+row(b,y,x)
}
function studioAct(k,i){
 switch(k){
 case 'scopeGaps':go('list',{scope:'miss'});return true
 case 'table':showGraph=false;paint();return true
 case 'dll':
  showGraph=true
  if(page!=='dll'||term){
   go('dll',{dll:i,graph:true})
   $('.dllrow.on')?.scrollIntoView({block:'nearest'})
   if(innerWidth<=970)$('#viewport')?.scrollIntoView({block:'nearest'})
   return true
  }
  dllIndex=i;inspector=0;dllZoom=100
  break
 case 'dllFilter':showGraph=false;dllCategory=i;dllIndex=-1;inspector=0;dllZoom=100;limit=80;break
 case 'zoom':zoomGraph(i);return true
 case 'node':
  inspector=i
  document.querySelectorAll('.node').forEach(el=>{
   const active=el.classList.toggle('active',el.dataset.a==='node:'+i)
   el.setAttribute('aria-pressed',String(active))
  })
  $('.inspector').innerHTML=inspectNode(moduleData(r).list[dllIndex])
  motion.detail($('.inspector'))
  return true
 case 'copyDLL':clip(hashKey(moduleData(r).list[dllIndex].Hash));return true
 case 'pin':timeCenter=i;timeZoom=timeZoom||10;limit=80;break
 case 'window':timeZoom=i;limit=80;break
 default:return false
 }
 paint()
 if(k==='dll'){$('.dllrow.on')?.scrollIntoView({block:'nearest'});if(innerWidth<=970)$('#viewport')?.scrollIntoView({block:'nearest'})}
 return true
}
