'use strict'

// Projection only. Events are scoped to one finding. No indexing by display
// name, content hash, translated title or formatted date.
const investigation=(()=>{
 const cache=new WeakMap()
 const labels=new Map(Object.entries({
  missing:'Нет файла по прежнему пути',creation:'Создание файла',old_name:'Прежнее имя',rename:'Новое имя',deletion:'Удаление файла',
  execution:'Запуск программы',recycled:'Перемещение в Корзину',delete:'Сведения об удалении',
  thread:'Создание потока',load:'Загрузка модуля',module:'Наблюдение модуля',
  presence:'Наличие записи',activity:'Активность',alert:'Оповещение',hash:'Хеш файла',
  'reg-gap':'Запись исчезла между снимками','reg-delete':'Удаление записи реестра',
  'private-image':'Область памяти',game:'Сборка игры',content:'Содержимое архива',
  configuration:'Конфигурация',setup:'Установка',context:'Сведения отчёта'
 }))
 const label=type=>labels.get(type)||'Наблюдение'
 const stamp=s=>typeof s==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(s)?Date.parse(s):NaN
 const validName=n=>typeof n==='string'&&n.length<=1024&&/\.(exe|asi|dll|sys|com|bat|cmd|ps1)$/i.test(n)&&!/[\\/:]/.test(n)
 const security=/^(Security\b|Безопасность|Аудит Windows)/i
 function build(report){
  const runs=new Map()
  for(const g of report.Runs||[]){
   if(Number.isSafeInteger(g.Record)&&g.Record>0)runs.set(g.Record,runs.has(g.Record)?null:g)
  }
  const limits=(report.Sources||[]).filter(s=>['partial','unavailable'].includes(s.State))
  const audit=limits.filter(s=>security.test(s.Name)||/\bSecurity\b/.test(s.Name))
  const sys=limits.filter(s=>/^Sysmon\b/.test(s.Name)).slice(0,8)
  const bySource=new Map(limits.map(s=>[s.Name,s]))
  const items=(report.Evidence||[]).map((e,i)=>{
   const facts=e.Facts||[],raw=e.History||[],events=[],warnings=new Set()
   const file=raw.filter(x=>x.Source==='USN')
   const used=new Set()
   function push(source,type,object,at,end,certainty,key,ref,rawRef,approx=false){
    const from=stamp(at),to=stamp(end||at)
    if(from>to)warnings.add('Конец интервала предшествует началу.')
    const precision=!Number.isFinite(from)?'unknown':end&&end!==at?'interval':approx?'approximate':'second'
    const zone=typeof at==='string'?at.match(/(Z|[+-]\d\d:\d\d)$/)?.[0]||'':''
    const gap=bySource.get(source)
    if(gap)used.add(gap)
    events.push({source,type,object,at,end,from,to,zone,precision,certainty,key,ref,rawRef,limit:gap})
   }
   for(const [j,h] of raw.entries()){
    if(j&&h.Key===raw[j-1].Key&&stamp(h.At)<stamp(raw[j-1].At))warnings.add('Порядок USN расходится со временем записей.')
    push(h.Source,h.Type,h.Object,h.At,'','direct',h.Key,'History/'+j,h.Record)
   }
   for(const [j,f] of facts.entries()){
    let type=f.Axis
    const observed=f.Action==='observed'&&!!f.Source&&!!f.ID&&!!f.Object
    const approximate=['registry','execution_cache','setup'].includes(f.Class)||f.Precision==='approximate'
    let certainty=observed?'direct':'unknown'
    if(type==='reg-gap'||approximate&&type==='activity')certainty=observed?'inferred':'unknown'
    if(observed&&validName(f.Object)&&Number.isFinite(stamp(f.Start))&&
      (type==='process-start'&&f.Class==='evtx'&&/^Sysmon 1 · №[1-9]\d*$/.test(f.Source)||
       type==='activity'&&f.Class==='security'&&f.Source==='Security 4688'))type='execution'
    else if(observed&&type==='path-missing'&&f.Class==='filesystem'&&f.Source==='Проверка пути')type='missing'
    else if(type==='delete'){
     const confirmed=observed&&validName(f.Object)&&Number.isFinite(stamp(f.Start))&&(
       f.Class==='evtx'&&/^Sysmon (23|26) · №[1-9]\d*$/.test(f.Source)||
       f.Class==='security'&&/^Security 4663 №[1-9]\d* \+ 4660 №[1-9]\d*$/.test(f.Source)||
       f.Class==='ntfs'&&f.Source==='USN'&&e.Rule==='contact-removed')
     if(confirmed)type='deletion'
     else if(observed&&f.Class==='recycle')type='recycled'
     else certainty='unknown'
    }else if(!labels.has(type)||['missing','execution','creation','deletion','old_name','rename','recycled'].includes(type)){
     type='context';certainty='unknown'
    }
    if(f.Class==='ntfs'&&file.length&&type==='deletion'){
     const last=file.at(-1)
     if(last.Object.toLowerCase()!==f.Object.toLowerCase()||Math.floor(stamp(last.At)/1000)!==Math.floor(stamp(f.Start)/1000))warnings.add('Сводка и исходная запись USN расходятся. Сверьте обе отметки.')
     else if(e.Rule==='contact-removed'&&last.Type==='deletion'&&!events[raw.indexOf(last)].summary){
      // This rule serializes a second-resolution projection of its own last USN.
      // Keep both references without adding a second observation.
      events[raw.indexOf(last)].summary='Facts/'+j
      continue
     }
    }
    push(f.Source||e.Source,type,f.Object,f.Start,f.End,certainty,'','Facts/'+j,f.ID,approximate)
   }
   if(!events.length)push(e.Source,'context','',e.TimeInferred?'':e.Time,'','unknown','','','',true)
   const start=events.find(x=>x.type==='execution'),thread=events.find(x=>x.type==='thread')
   if(start&&thread&&start.from>thread.from)warnings.add('Запуск указан позже создания потока.')
   const deletion=events.find(x=>x.type==='deletion')
   const recycled=events.find(x=>x.type==='recycled')
   const name=start?.object||events.find(x=>validName(x.object))?.object||''
   const missing=events.find(x=>x.type==='missing')
   if(start&&deletion&&deletion.from<start.from)warnings.add('Удаление датировано раньше запуска. Файл по пути мог измениться.')
   const game=runs.get(e.Run)
   const a=stamp(game?.Start),b=stamp(game?.End)
   if(e.Run&&runs.has(e.Run)&&!game)warnings.add('Идентификатор сеанса повторяется.')
   if(game&&b<a)warnings.add('Окончание игры указано раньше запуска.')
   if(e.Run&&!Number.isSafeInteger(e.Run))warnings.add('Номер сеанса за пределами точности. Связь не установлена.')
   const linked=!!game&&Number.isFinite(a)&&events.some(x=>x.certainty==='direct'&&['thread','load'].includes(x.type)&&x.from>=a&&(!game.End||x.from<=b))
   const during=!!start&&start.from>=a&&start.from<=b
   const before=!!start&&start.from<stamp(report.Start)&&stamp(report.Start)-start.from<=600000
   if(name||e.Tag==='cleanup')for(const s of audit.slice(0,8))used.add(s)
   if(events.some(x=>x.source?.startsWith('Sysmon')))for(const s of sys)used.add(s)
   if(file.length)used.add(bySource.get('Журнал USN · '+file[0].Key.slice(0,2)))
   if(facts.some(f=>f.Class==='registry'))used.add(bySource.get('Реестр · снимки'))
   used.delete(undefined)
   for(const v of events){
    v.limits=[...used].filter(s=>s===v.limit||
     (v.source?.startsWith('Sysmon')&&sys.includes(s))||
     (security.test(v.source)&&audit.includes(s))||
     (v.source==='USN'&&s.Name==='Журнал USN · '+v.key.slice(0,2))||
     (v.ref.startsWith('Facts/')&&facts[+v.ref.slice(6)].Class==='registry'&&s.Name==='Реестр · снимки'))
   }
   const direct=events.some(x=>x.certainty==='direct')
   const independent=e.Kind==='review'&&new Set(facts.map(f=>f.Class)).size>=2
   const high=independent&&direct&&!warnings.size&&!used.size&&events.every(x=>x.certainty==='direct'&&x.precision==='second')&&!report.Cancelled
   const keyEvent=deletion||recycled||start||events[0]
   const when=e.TimeInferred?NaN:stamp(e.Time)
   const verdict=report.Cancelled||warnings.size||!direct?'insufficient':'unconfirmed'
   return {i,e,events,name,game,linked,during,before,high,direct,independent,verdict,when,start,deletion,recycled,missing,
    keyEvent,rename:file.length===4,warnings:[...warnings],limits:[...used],sources:[...new Set(events.map(x=>x.source))]}
  })
  // Priority is lexicographic. Missing event time always sorts last.
  const recent=(a,b)=>(b.when||-Infinity)-(a.when||-Infinity)||a.i-b.i
  const priority=(a,b)=>Number(b.e.Kind==='review')-Number(a.e.Kind==='review')||
    Number(b.linked)-Number(a.linked)||Number(b.independent)-Number(a.independent)||recent(a,b)
  return {items,priority,recent,order:[...items].sort(priority).map(x=>x.i)}
 }
 function read(report){
  if(!cache.has(report))cache.set(report,build(report))
  return cache.get(report)
 }
 return {read,label,stamp}
})()
if(typeof module!=='undefined')module.exports=investigation
