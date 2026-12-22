'use strict'
const $=q=>document.querySelector(q), main=$('main'),dlg=$('dialog'),token=location.hash.slice(1)||history.state?.nova||''
history.replaceState({nova:token},'','/')
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])).replace(/[\u202a-\u202e\u2066-\u2069]/g,'')
const paths={
 dll:'M3 3h7v7H3zM14 14h7v7h-7zM14 6h4v4M10 18H6v-4M10 10l4 4',
 home:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 find:'M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0m-2 6 6 6',
 time:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2',
 apps:'M3 4h18v13H3zM8 21h8m-4-4v4M3 9h18',
 trash:'M3 6h18M9 6V3h6v3m-10 0 2 15h10l2-15M10 10v7m4-7v7',
 chip:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
 shield:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6',
 list:'M9 5h12M9 12h12M9 19h12M3 5h1m-1 7h1m-1 7h1',
 settings:'M3 6h3m4 0h11M3 18h11m4 0h3M3 12h8m4 0h6M10 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m5 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m3 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
 arrow:'M4 12h16m-7-7 7 7-7 7',save:'M12 3v12m-5-5 5 5 5-5M4 15v6h16v-6',
 folder:'M2 6h8l2 3h10v11H2z',x:'M5 5l14 14M19 5 5 19',yes:'M4 12l5 5L20 6',
 warn:'M12 2 1 21h22zM12 9v5m0 3v.2',wait:'M22 12a10 10 0 1 1-10-10',dot:'M18 12a6 6 0 1 1-12 0 6 6 0 1 1 12 0',
 copy:'M8 8h13v13H8zM4 16H3V3h13v1',history:'M2 4v6h6M2 10a10 10 0 1 1 2 9M12 6v6l3 2'}
const ic=(k,n=18)=>k?`<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[k]}"/></svg>`:''
const btn=(a,t,c='',k='')=>{
 const toggle=/^(filter|tab|scope|window|dllFilter|node):/.test(a)
 const state=toggle?` aria-pressed="${/(^| )(on|active)$/.test(c)}"`:''
 return `<button data-a="${a}" class="${c}"${state}>${ic(k)}${t}</button>`
}
const tag=(t,c='')=>`<span class="tag ${c}">${esc(t)}</span>`
let focus=null,scope='all',loading=false
let st,admin=false,r,screen,mode,timer,toastTimer,files=[],idx=0,page='home',term='',kind='all',sel=0,tab=0,run='',limit=80,utc=false
const clockFormat=['local','UTC'].map(zone=>new Intl.DateTimeFormat('ru-RU',{...(zone==='UTC'?{timeZone:zone}:{}),dateStyle:'short',timeStyle:'medium'}))
const time=s=>s&&!isNaN(Date.parse(s))?clockFormat[Number(utc)].format(new Date(s)):'Время не установлено'
const duration=x=>{let s=Math.max(0,Math.floor(((Date.parse(x.End)||Date.now())-Date.parse(x.Start))/1000));return Math.floor(s/60)+':'+String(s%60).padStart(2,'0')}
const warn=m=>{if(dlg.open){$('#err').textContent=m;return}$('#toast').textContent=m;$('#toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('#toast').hidden=true,5000)}
async function api(path,body=null,headers={}){
 const x=await fetch('/'+path,{method:'POST',headers:{'X-Nova':token,...headers},body})
 if(x.status===403)throw Error('Сеанс недоступен. Запустите приложение заново.')
 const d=await x.json();if(!x.ok)throw Error(d.error||'Ошибка чтения');return d
}
function pop(title,html){dlg.innerHTML=`<div class="row"><h2>${title}</h2>${btn('close','Закрыть','flat','x')}</div>${html}<p id="err" class="orange" role="alert"></p>`;if(!dlg.open)dlg.showModal()}
const brand=()=>`<div class="brand"><img src="/nova.svg" alt="">Nova Sentinel${admin?'<span>Admin</span>':''}</div>`
function frame(content,note='Локальный сеанс'){
 main.removeAttribute('aria-busy');main.innerHTML=`<header>${brand()}<div class="push">${btn('settings','Настройки','flat','settings')}</div></header>${content}<footer><span><i class="dot green"></i>  ${note}</span><span>Данные обрабатываются на этом компьютере</span>v${esc(st.Build)}</footer>`
}
function home(){
 screen='home'
 const tile=(a,k,title,sub,c)=>btn(a,`${ic(k,25)}<span>${title}<small>${sub}</small></span>${ic('arrow')}`,c)
 frame(`<section class="stage landing"><div class="hero">
  <div class="eyebrow">NOVA RP</div>
  <h1>${admin?'Разбор отчётов':'Выберите проверку'}</h1>
  <p>${admin?'Перетащите JSON в это окно или выберите файл.':'Перед запуском можно посмотреть список источников и настроить проверку.'}</p>
  <div class="launch">${admin?
   tile('open','folder','Открыть отчёт','Файл JSON с компьютера','featured')+tile('history','history','История','Отчётов в этом окне · '+files.length,''):
   tile('game','shield','Проверка игры','Игра, файлы и история Windows','featured')+tile('dma','chip','Проверка DMA','Оборудование и драйверы','')}</div>
  ${!admin&&st.Result?btn('last','Последний результат','flat','history'):''}
 </div></section>`)
}
function consent(m){
 mode=m
 pop(m==='game'?'Проверка игры':'Проверка DMA',`<p>${m==='game'?'История запусков, реестр, события Windows, Prefetch, NTFS, метаданные сбоев и Корзины, программы и скрипты из загрузок. Профили браузеров и переписка исключены.':'Свойства PCI, защита платформы, драйверы, следы установки и программ диагностики. Эта проверка не устанавливает использование DMA.'}</p><label>Период<select id="days"><option value="1">Сутки</option><option value="7" selected>7 дней</option><option value="30">30 дней</option></select></label>${m==='game'?'<label><input id="memory" type="checkbox"> Разрешаю чтение памяти и модулей запущенной игры</label><label><input id="disks" type="checkbox"> Расширить на локальные диски и архивы (дольше)</label>':''}<p>Правила v${st.Version} · эталонов игры ${st.Games} · файлов ${st.Files}</p><p>Без установки драйверов и отправки данных. В отчёт могут попасть имена программ, время, хеши и характеристики ПК. Экспорт вручную.</p><label><input type="checkbox" id="agree"> Даю согласие на эту проверку</label><div class="actions">${btn('start','Начать','primary','arrow')}${btn('close','Отмена','flat')}</div>`)
}
let began
async function start(){
 if(!$('#agree').checked)return warn('Для запуска необходимо согласие игрока.')
 const disks=!!$('#disks')?.checked,g=mode==='game'
 const q={Mode:mode,Days:+$('#days').value,Memory:!!$('#memory')?.checked,Drives:disks,Archives:disks,Analyze:g,Journal:g,Deep:g,Save:true,Consent:true}
 st=await api('start',JSON.stringify(q));dlg.close();began=Date.now();scan()
}
function scan(){
 screen='scan';began=began||Date.now()
 frame(`<section class="stage"><div class="scan"><div class="center"><div class="ring" role="progressbar" aria-label="Ход проверки" aria-valuenow="0"><svg viewBox="0 0 240 240" fill="none"><circle cx="120" cy="120" r="115" stroke="#484638" stroke-width="5" stroke-dasharray="1 6.225"/><circle cx="120" cy="120" r="104" stroke="#29292b" stroke-width="9"/><circle id="arc" cx="120" cy="120" r="104" pathLength="100" stroke="var(--y)" stroke-dasharray="100" stroke-dashoffset="100" stroke-linecap="round" stroke-width="9"/></svg><div id="pct">0%</div></div><b id="message" aria-live="polite"></b><p id="elapsed"></p></div><div><h2>${st.Mode==='dma'?'Проверка DMA':'Проверка игры'}</h2><br><div id="steps"></div><br><div class="actions">${btn('logs','Подробнее')}${btn('stop','Остановить','flat')}</div></div></div></section>`,'Можно свернуть окно')
 update()
}
function update(){
 if(!st.Running){if(dlg.open)dlg.close();began=null;return result(st.Result)}
 if(dlg.open&&$('#liveLog'))$('#liveLog').innerHTML=liveLog()
 const p=st.Progress,d=st.Mode==='dma',stage=(d?[14,77,98]:[16,35,56,85,98]).filter(v=>v<=p).length
 $('.ring').setAttribute('aria-valuenow',String(p))
 $('#arc').style.strokeDashoffset=100-p;$('#pct').textContent=p+'%';$('#message').textContent=st.Message;$('#elapsed').textContent=duration({Start:new Date(began).toISOString()})
 if($('#steps').dataset.step!==String(stage)){
 $('#steps').dataset.step=stage
 $('#steps').innerHTML=(d?['Платформа','Контроллеры PCI','Драйверы и установка','Сопоставление']:['Подготовка','История активности','Игровые компоненты и NTFS','Журналы Windows','Проверка связей','Формирование отчёта']).map((v,i)=>`<div class="step ${i<stage?'done':i===stage?'on':''}">${ic(i<stage?'yes':i===stage?'wait':'dot')}${v}</div>`).join('')
 }
 clearTimeout(timer);timer=setTimeout(async()=>{try{st=await api('state');update()}catch(e){warn(e.message);timer=setTimeout(update,2500)}},650)
}
const ev=()=>r.Evidence||[],issues=()=>r.Constraints||[],reviews=()=>ev().filter(e=>e.Kind==='review'),cov=()=>r.Coverage||{}
const ratio=()=>{const c=cov(),a=(c.Checked||0)+(c.Empty||0);return a+'/'+(a+(c.Partial||0)+(c.Unavailable||0))}
function verdict(){return r.Cancelled?'Проверка остановлена':reviews().length?'Требуется ручной разбор':r.Limited||issues().length?'Проверка ограничена':'В доступных данных признаков не найдено'}
const metric=(a,n,t,c='')=>btn(a,`<span><b class="number ${c}">${n}</b><small>${t}</small></span>`,'metric')
function result(x){
 if(!x)return home()
 screen='result';r=x
 frame(`<section class="stage"><div class="summary stack"><div class="row"><h1 class="${reviews().length||r.Limited||r.Cancelled||issues().length?'orange':'green'}">${verdict()}</h1>${tag(r.Mode==='game'?'Игра':'DMA')}</div><p>${esc(r.GameState||r.Scope)} · ${reviews().length?'Нарушение не установлено.':esc(r.Outcome)}</p><div class="metrics">${metric('openFindings',reviews().length,'Для разбора','orange')+metric('sources',ratio(),'Источники')+metric('logs',duration(r),'Время проверки')}</div><div class="panel"><h3>Ограничения · ${issues().length}</h3>${issues().slice(0,2).map(c=>`<p>${esc(c.Name)} · ${esc(c.Reason)}</p>`).join('')}${issues().length>2?btn('sources','Все ограничения →','flat'):''}</div><div class="panel"><h3>Что войдёт в отчёт</h3><p>События, программы, хеши, сведения об источниках и оборудовании. Можно просмотреть все поля до сохранения.</p></div><div class="actions">${btn('save','Сохранить отчёт','primary','save')+btn('details','Посмотреть данные')+btn('home','На главную','flat')}</div></div></section>`,'Локальный отчёт')
 motion.metrics($('.summary'))
}
async function load(file){
 if(!file||loading)return
 if(file.size>12582912)throw Error('Максимальный размер — 12 МиБ.')
 loading=true;main.setAttribute('aria-busy','true')
 try{
 const data=await api('inspect',file);if(dlg.open)dlg.close()
 const previous=files.findIndex(v=>v.data.ID===data.ID)
 if(previous>=0){
 if(JSON.stringify(files[previous].data)!==JSON.stringify(data))throw Error('Этот номер уже открыт с другими данными. Проверьте происхождение файла.')
 return show(previous)
 }
 if(files.length===6){if(files[5].notes.size||files[5].marks.size)throw Error('В памяти шесть отчётов. Закройте один в разделе «История», чтобы сохранить остальные заметки.');files.pop()}
 files.unshift({data,notes:new Map(),marks:new Set()});show(0)
 }finally{loading=false;main.removeAttribute('aria-busy')}
}
function show(i,target='home'){idx=i;r=files[i].data;desk(target)}
async function save(data,name,reduced=false){
 const response=await fetch('/export',{method:'POST',headers:{'X-Nova':token,'X-Report':data.ID,'X-Compact':reduced?'1':'0'}})
 if(response.status===422&&!reduced)return pop('Полный отчёт не прошёл проверку импорта','<p>Можно исключить карточки программ, дополнительные строки хронологии и журнал проверки. Находки, факты, модули, запуски и покрытие сохранятся. Полный результат останется в окне.</p><div class="actions">'+btn('compact','Сохранить сокращённый','primary')+btn('close','Отмена')+'</div>')
 if(!response.ok){if(response.status===403)throw Error('Локальный сеанс недоступен.');throw Error((await response.json()).error)}
 const b=await response.blob()
 if(reduced){dlg.close();name+='-compact'}
 const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='Nova-'+name+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),20000)
}
const nav=[['home','Обзор'],['find','Находки'],['time','Хронология'],['apps','Программы'],['trash','Реестр и очистка'],['shield','Игра'],['dll','Модули DLL'],['chip','DMA'],['list','Покрытие'],['history','История']]
function navCount(key){
 const n=key==='find'?reviews().length:key==='dll'?moduleData(r).list.length:key==='list'?issues().length:0
 return n?`<b class="count">${n}</b>`:''
}
function desk(p,options){
 screen='desk';main.removeAttribute('aria-busy');main.innerHTML=`<header>${brand()}${tag('№ '+r.ID.slice(0,8))}<input class="push" id="search" type="search" placeholder="Поиск по отчёту     Ctrl K" aria-label="Поиск по отчёту">${btn(admin?'open':'back',admin?'Открыть':'Результат','','folder')}${btn('settings','Настройки','flat','settings')}</header><div class="shell"><nav aria-label="Разделы отчёта">${nav.filter(([k])=>admin||k!=='history').map(([k,t],i)=>(i===3||i===8?'<div class="sep"></div>':'')+`<button data-a="page:${k}" title="${t}" aria-label="${t}">${ic(k)}<span>${t}</span>${navCount(k)}</button>`).join('')}<small>${admin?'Версия отчёта':'Просмотр отчёта'}<br>${esc(r.Build)}</small></nav><section id="desk"></section></div>`
 go(p,options)
}
function go(p,options={}){
 clearTimeout(delay)
 resetStudio()
 term='';$('#search').value='';tab=0;limit=80;page=p
 scope=options.scope??'all';focus=options.focus??null
 kind=options.kind??'all';run=options.run??'';sel=options.sel??0
 dllIndex=options.dll??-1
 window.scrollTo(0,0)
 paint()
 if(options.sel!=null)$('.split .item.on')?.scrollIntoView({block:'nearest'})
}
const blank=(t='Нет записей по выбранным условиям')=>`<div class="empty">${esc(t)}</div>`
function entry(e,i){return btn('item:'+i,`<i class="dot ${e.Kind==='review'?'orange':'muted'}"></i><span>${esc(e.Title)}${term?"<p>"+esc(e.Fact)+"</p>":""}<small>${esc(e.Source)} · ${e.TimeInferred?'при сборе ':''}${time(e.Time)}${e.Run?' · №'+e.Run:''}${admin&&files[idx].marks.has(i)?' · просмотрено':''}</small></span>`,'item'+(page==='find'&&i===sel?' on':''))}
const order=()=>ev().map((e,i)=>i).sort((a,b)=>Number(ev()[b].Kind==='review')-Number(ev()[a].Kind==='review'))
const timeline=()=>{
 let a=ev().map((e,i)=>[e.Time,(e.TimeInferred?'При сборе · ':'')+e.Title,e.Source,i,e.Run])
 for(const v of r.Runs||[]){a.push([v.Start,'Запуск · '+v.Game,v.Source,null,v.Record]);if(v.End)a.push([v.End,'Выход · '+v.Game,v.Source,null,v.Record])}
 for(const v of r.Chain||[])a.push([v.At,v.Action+' · '+v.Object,[v.Origin,v.Actor,v.Hash].filter(Boolean).join(' · '),null,v.Run])
 for(const v of [...(r.Session?.Before||[]),...(r.Session?.Activity||[])])a.push([v.Time,v.Name,v.Source+' · '+v.Detail])
 return a.sort((a,b)=>Date.parse(a[0])-Date.parse(b[0]))
}
function overview(){
 const n=reviews().length,lim=issues().length,limited=lim||r.Limited||r.Cancelled
 return `<div class="banner ${!n&&!limited?'quiet':''}"><span class="${n||limited?'orange':'green'}">${ic(n||limited?'warn':'shield',33)}</span><div><h2>${verdict()}</h2><p>${r.Limited?'Охват ограничен. ':''}Автоматических санкций нет.</p></div>${btn(n?'review':limited?'page:list':'page:find',n?'Начать разбор':limited?'К ограничениям':'К находкам','primary push','arrow')}</div>
 <div class="row"><small>${time(r.Start)} · ${duration(r)} · ${esc(r.Scope)} · правила v${r.Version}</small>${btn('copy','Скопировать сводку','flat','copy')}</div>
 <div class="metrics">${metric('review',n,'Требуют разбора','orange')+metric('info',ev().length-n,'Для сведения')+metric('page:list',lim,'Ограничения','yellow')+metric('page:list',ratio(),'Проверено источников')}</div>
 <div class="columns"><div class="panel"><div class="row"><h3>Приоритетные находки</h3>${btn('page:find','Все →','flat')}</div>${order().slice(0,4).map(i=>entry(ev()[i],i)).join('')||blank('Находок в отчёте нет')}</div>
 <div class="panel"><div class="row"><h3>Ограничения</h3>${btn('page:list','Все →','flat')}</div>${issues().slice(0,3).map(v=>`<div class="line"><b>${esc(v.Name)}</b><small>${esc(v.Reason)}</small></div>`).join('')||blank('Ограничений не отмечено')}</div></div>
 <div class="panel"><div class="row"><h3>Хронология · ${utc?'UTC':'местное время'}</h3>${btn('page:time','Все события →','flat')}</div><div class="axis">${timeline().slice(0,7).map(([at,t,d,i])=>btn(i==null?'page:time':'item:'+i,`<b>${time(at)}</b>${esc(t)}`)).join('')||blank('Время событий не установлено')}</div></div>`
}

const match=v=>!term||JSON.stringify(v).toLowerCase().includes(term)
function section(t,content){return `<div class="panel"><h3>${esc(t)}</h3>${content||blank()}</div>`}
function rows(a,render){let v=a.filter(match);return v.slice(0,limit).map(render).join('')+(v.length>limit?btn('more','Показать ещё · '+(v.length-limit),'flat'):'')}
function recordLine(x,y,z=''){return `<div class="line"><div><b>${esc(x)}</b><p>${esc(y)}</p>${z?'<small>'+esc(z)+'</small>':''}</div></div>`}
function historyView(){
 return section('Открытые отчёты · до 6 в памяти',files.map(({data:v},i)=>btn('show:'+i,esc(v.ID)+' · '+time(v.Start)+' · '+(v.Mode==='dma'?'DMA':'Игра'),'item'+(idx===i?' on':''))+btn('forget:'+i,'Закрыть отчёт','flat')).join(''))+(files.length>1?section('Сравнить с текущим отчётом',files.map(({data:v},i)=>idx!==i&&v.Mode===r.Mode?btn('diff:'+i,esc(v.ID)+' · '+time(v.Start),'item'): '').join('')):'')
}
const labels={evtx:'Журнал Windows',memory:'Снимок памяти',archive:'Архив',ntfs:'Файловая система',wer:'Сбой игры',registry:'Реестр',hardware:'Устройство',setup:'Установка',execution_cache:'Кеш запусков',defender:'Антивирус',security:'Аудит Windows',recycle:'Корзина',fs_content:'Файл на диске'}
const registryEvidence=e=>e.Rule==='registry-gap'||e.Rule==='thread-registry-removal'||(e.Facts||[]).some(f=>f.Class==='registry'||f.Axis==='reg-delete')||/реестр|UserAssist|MUICache|\b(?:BAM|DAM|PCA)\b/i.test(e.Source)
const filterIDs=()=>order().filter(i=>{let e=ev()[i];return (!run||String(e.Run||0)===run)&&(kind==='all'||kind===e.Kind||kind===e.Tag||kind==='reg'&&registryEvidence(e)||kind==='new'&&!files[idx].marks.has(i))})
function runSelect(){return `<select id="run" aria-label="Игровой сеанс"><option value="">Все сеансы</option><option value="0" ${run==='0'?'selected':''}>Без привязки</option>${(r.Runs||[]).filter(v=>v.Record).map(v=>`<option value="${v.Record}" ${String(v.Record)===run?'selected':''}>№${v.Record} · ${time(v.Start)}</option>`).join('')}</select>`}
function findings(){
 let a=filterIDs()
 if(!a.includes(sel))sel=a[0]
 const e=ev()[sel],f=e?.Facts||[],notes=admin?files[idx].notes:null
 const filters=[['all','Все'],['review','Для разбора'],['info','Сведения'],['cleanup','Очистка'],['reg','Реестр'],['hw','DMA']]
 if(r.Mode==='game')filters.pop()
 if(admin)filters.push(['new','Не просмотрены'])
 let html=`<div class="filters">${filters.map(([k,t])=>btn('filter:'+k,t,kind===k?'on':'')).join('')}${runSelect()}</div>`
 if(!e)return html+blank()
 const hash=e.Fact.match(/\b[a-fA-F0-9]{64}\b/)?.[0]
 const sorted=f.slice().sort((x,y)=>Date.parse(x.Start)-Date.parse(y.Start))
 const facts=sorted.map(x=>`<div class="log"><b>${esc(x.Source)}</b> · ${esc(labels[x.Class]||x.Class)}<p>${esc(x.Object)}</p>${x.SHA256?`<small class="mono">${esc(x.SHA256)}</small><br>`:''}<small>${time(x.Start)}${x.End&&x.Start!==x.End?' – '+time(x.End):''} · ${x.Attribution==='account'?'Текущая учётная запись':x.Attribution==='computer'?'Уровень ПК':'Не установлено'}</small></div>`).join('')
 const required=(e.Critical||[]).map(c=>labels[c]||c)
 const strip=sorted.length?`<div class="proofline">${sorted.map(x=>`<div><small>${esc(labels[x.Class]||x.Class)}</small><b>${esc(axes[x.Axis]||'Наблюдение')}</b><small>${time(x.Start)}</small></div>`).join('')}</div>`:''
 const q=admin?queue(a):''
 let content=[
 `${strip}<div class="box">${esc(e.Fact)}</div><h3>Что ещё это может означать</h3><p>${esc(e.Alternative)}</p><h3>Что проверить</h3><p>${e.Tag==='hw'?'Сверьте модель, слот и историю установки. Исключите диагностику и обновления драйверов.':e.Tag==='cleanup'?'Сверьте время выхода, карантин и обновления. Совпадение имени не устанавливает идентичность файла.':'Сопоставьте время с нужным сеансом, проверьте версию файла и разрешённые оверлеи.'}</p>`,
 `<p>${esc(e.Source)}</p>${facts||blank('Нет раздельных подтверждений')}<p>${required.length?'При исключении любого из следующих источников правило перестаёт выполняться. '+esc(required.join(' · ')):e.Kind==='review'?'Связь требует проверки администратором.':'Этих данных недостаточно для вывода о нарушении.'}</p>`,
 [...(f.map(x=>[x.Start,x.Source,x.Object])),...((r.Chain||[]).filter(v=>v.Run===e.Run&&(f.some(z=>identity(z.Object,z.SHA256)&&identity(z.Object,z.SHA256)===identity(v.Object,v.Hash))||(!f.some(z=>hashKey(z.SHA256))&&hash&&v.Hash===hash&&f.some(z=>z.Object.toLowerCase()===v.Object.toLowerCase())))).map(v=>[v.At,v.Action,v.Object]))].sort((a,b)=>Date.parse(a[0])-Date.parse(b[0])).map(([t,name,obj])=>recordLine(time(t),name,obj)).join('')||recordLine(time(e.Time),e.Title,e.Source),
 `<div class="box mono">${esc(e.Rule)} · ${esc(r.Engine)}<p>${esc(e.Fact)}</p><p>${esc(e.Source)}</p></div>${hash?btn('hash','Скопировать SHA-256','','copy'):''}`
 ][tab]
 return html+q+`<div class="split"><div>${a.map(i=>entry(ev()[i],i)).join('')}</div><div class="panel stack"><div class="row">${tag(e.Kind==='review'?'Ручной разбор':'Сведения',e.Kind==='review'?'orange':'muted')}<small>${time(e.Time)} · ${e.Run?'Сеанс №'+e.Run:'Без номера сеанса'}</small></div><h2>${esc(e.Title)}</h2><div class="tabs">${['Обзор','Доказательства','События','Детали'].map((t,i)=>btn('tab:'+i,t,i===tab?'on':'')).join('')}</div>${content}${notes?.has(sel)?'<div class="note"><small>Моя заметка</small><p>'+esc(notes.get(sel))+'</p></div>':''}<div class="actions">${moduleLink(e)}${btn('related','На хронологию','primary','time')}${admin?btn('mark',files[idx].marks.has(sel)?'Просмотрено':'Отметить просмотренным')+btn('note',notes.has(sel)?'Заметка •':'Заметка'):''}</div></div></div>`
}
const programs=()=>section('Связанные программы',rows(r.Cases||[],v=>`<details><summary>${esc(v.Name)} · ${v.Sessions} сеанс.</summary><p class="mono">${esc(v.Hash)}</p>${(v.Observations||[]).map(o=>recordLine(o.Source,o.Detail,time(o.Time))).join('')}</details>`))
const modules=()=>moduleResults()
const devices=()=>section(r.Board||'Устройства PCI',rows(r.Devices||[],v=>`<details><summary>${esc(v.Name||v.ID)} · ${esc(v.Group||v.Class)}</summary>${recordLine(v.ID,v.Location,v.Parent)+recordLine('Драйвер',[v.Provider,v.Driver].filter(Boolean).join(' '),v.Signer)+recordLine('Состояние',[v.Status,v.Problem].filter(x=>x!=null&&x!=='').join(' · '),'DMA Remapping · '+(v.Remapping||'нет данных'))}</details>`))
const sourceLabel={checked:'Проверено',empty:'Пусто',partial:'Частично',unavailable:'Недоступно',na:'Неприменимо'}
function sources(){
 const items=r.Sources||[],open=items.filter(v=>['partial','unavailable'].includes(v.State))
 const nav=page==='list'&&!term?`<div class="filters">${btn('scope:all','Все · '+items.length,scope==='all'?'on':'')+btn('scope:miss','Пробелы · '+open.length,scope==='miss'?'on':'')+btn('scope:ok','Прочитано · '+items.filter(v=>v.OK).length,scope==='ok'?'on':'')}</div>`:''
 const data=!nav||scope==='all'?items:scope==='miss'?open:items.filter(v=>v.OK)
 return (nav?coverageBar(items):'')+nav+(nav&&scope==='ok'?'':section('Ограничения',rows(issues(),v=>recordLine(v.Name,v.Reason,v.Action))))+section('Источники · '+ratio(),rows(data,v=>`<div class="sourceRow"><div><b>${esc(v.Name)}</b><p>${esc(v.Detail)}</p></div>${tag(sourceLabel[v.State],v.State==='na'?'muted':v.OK?'green':'orange')}</div>`))
}
const marks=(predicate)=>section('Находки',order().filter(i=>predicate(ev()[i])&&match(ev()[i])).map(i=>entry(ev()[i],i)).join(''))
const runs=()=>section('Сеансы игры',rows(r.Runs||[],v=>btn('gameRun:'+(r.Runs||[]).indexOf(v),`<span>${esc(v.Game)} · ${time(v.Start)} <small>${esc(v.Source)} · ${Number.isInteger(v.Loads)?'загрузок '+v.Loads+' · ':''}${v.End?time(v.End):'выход не установлен'}</small></span>`,'item')))
function queue(ids){
 const marked=files[idx].marks,seen=ids.filter(i=>marked.has(i)).length
 const left=ids.length-seen
 return `<div class="queue"><span>Просмотрено <b>${seen} из ${ids.length}</b></span><progress value="${seen}" max="${ids.length}"></progress>${left>Number(!marked.has(sel))?btn('next','Следующая','flat','arrow'):left===0?tag('Готово','green'):''}</div>`
}
const axes={'reg-gap':'Между снимками','reg-delete':'Удаление записи',hash:'Хеш модуля',game:'Сборка игры',module:'Модуль игры',delete:'Удаление',activity:'Активность',thread:'Создание потока',load:'Загрузка',alert:'Обнаружение',setup:'Установка',configuration:'Свойства PCI',content:'Содержимое',presence:'Присутствие','private-image':'Образ в памяти'}
function focusView(){
 const e=ev()[focus.index],v=r.Runs?.[focus.session]
 const controls=`<div class="filters">${btn('unfocus',e?'К находке':'К сеансам')+btn('page:time','Вся хронология','flat')+btn('utc',utc?'UTC':'Местное время','flat')}</div>`
 if(v)return controls+section(v.Game,recordLine('Запуск',time(v.Start),v.Source)+recordLine('Выход',time(v.End))+`<p>Известны только границы, указанные источником. Без идентификатора Sysmon события по времени к этому запуску не присоединяются.</p>`)
 const events=(e.Facts||[]).slice().sort((x,y)=>Date.parse(x.Start)-Date.parse(y.Start))
 return controls+section(e.Title,events.map(x=>recordLine(time(x.Start)+' · '+(axes[x.Axis]||'Наблюдение'),x.Object,x.Source)).join('')||recordLine(time(e.Time),e.Fact,e.Source))+(e.Run?btn('session:'+e.Run,'Сеанс №'+e.Run,'flat','time'):'')
}
function dmaView(){
 const ghosts=Object.entries(r.GhostPCI||{})
 return section('Проверка оборудования','<p>Сверьте модель со слотом и назначением платы. Уточните обновления драйверов и использование диагностики. Наличие устройства не доказывает чтение памяти.</p>')+devices()+(ghosts.length?section('Записи PCI без текущего совпадения',rows(ghosts,([model,n])=>recordLine(model,'Записей в истории · '+n,'Возможны замена платы и переустановка.'))):'')+sources()
}
function liveLog(){
 const lines=(screen==='result'?r.Log:st.Log)||[]
 return lines.slice(-50).reverse().map(t=>'<p>'+esc(t)+'</p>').join('')||'<p>Ожидание первого этапа</p>'
}
function paint(){
 if(screen!=='desk')return
 const before=motion.capture()
 document.querySelectorAll('nav button').forEach(b=>{
  const active=b.classList.toggle('on',b.dataset.a==='page:'+page&&!term)
  if(active)b.setAttribute('aria-current','page')
  else b.removeAttribute('aria-current')
 })
 const nextPage=term?'search':page
 let x=''
 if(term)x=registryView(true)+marks(()=>true)+modules()+programs()+devices()+runs()+sources()
 else switch(page){
 case 'home':x=overview();break
 case 'find':x=findings();break
 case 'time':x=focus?focusView():timeView();break
 case 'dll':x=atlas();break
 case 'apps':x=programs()+section('Файлы и программы',marks(e=>!e.Tag&&!e.Run));break
 case 'trash':x=registryView()+marks(v=>v.Tag==='cleanup'||registryEvidence(v));break
 case 'shield':x=runs()+marks(v=>v.Run)+modules();break
 case 'chip':x=marks(e=>e.Tag==='hw')+(r.Mode==='dma'?dmaView():blank('Для сведений об устройствах откройте отчёт DMA'));break
 case 'list':x=sources();break
 case 'history':x=historyView()
 }
 if(before.page&&before.page!==nextPage)motion.outgoing($('#desk h2'),false)
 else if(page==='find'&&!term&&before.selected&&(before.selected!=='item:'+sel||before.tab!=='tab:'+tab))motion.outgoing($('.split .panel h2'),true)
 $('#desk').innerHTML=`<div class="stack"><div class="row"><h2>${term?'Результаты поиска':nav.find(v=>v[0]===page)[1]}</h2><small>${admin?'Отчёт игрока · подлинность не проверена':'Текущий отчёт'} · ${utc?'UTC':'местное время'}</small></div>${x}</div>`
 motion.present(before,nextPage)
}
function settings(){
 pop('Настройки',`<label><input id="lite" type="checkbox" ${document.body.classList.contains('lite')?'checked':''}> Упростить оформление</label><label><input id="motion" type="checkbox" ${document.body.classList.contains('reduce')?'checked':''}> Сократить анимации</label><label><input id="clock" type="checkbox" ${utc?'checked':''}> Время UTC</label><p>Nova Sentinel ${esc(st.Build)} · данные в памяти до закрытия сеанса.</p>${admin?'<p>Заметки видны только в этом окне.</p><div class="actions">'+btn('reset','Очистить историю')+'</div>':`<details><summary>Подписанный каталог · v${st.Version}</summary><p>Игра · ${st.Games}   Файлы · ${st.Files}</p><label><input type="file" id="packet"></label><input id="key" placeholder="SHA-256 ключа от администратора"><br><br>${btn('install','Проверить и применить')}</details>`}`)
}
async function clip(s){try{const origin=document.activeElement;await navigator.clipboard.writeText(s);motion.copied(origin);warn('Скопировано')}catch{pop('Скопируйте текст вручную','<textarea rows="7">'+esc(s)+'</textarea>');$('textarea').select()}}
async function act(a){
 const [k,v]=a.split(':'),i=+v
 if(studioAct(k,i))return
 if(k==='close')return dlg.close()
 if(k==='settings')return settings()
 if(k==='open')return $('#open').click()
 if(k==='game'||k==='dma')return consent(k)
 if(k==='start')return start()
 if(k==='home')return home()
 if(k==='back'||k==='last')return result(st.Result)
 if(k==='logs')return pop('Ход проверки','<div id="liveLog">'+liveLog()+'</div>')
 if(k==='stop')return pop('Остановить сбор?','<p>Останутся только собранные данные.</p><div class="actions">'+btn('cancel','Остановить','primary')+btn('close','Продолжить')+'</div>')
 if(k==='cancel'){dlg.close();await api('cancel');return}
 if(k==='save'||k==='compact')return save(r,r.ID,k==='compact')
 if(k==='sources')return desk('list')
 if(k==='openFindings')return desk('find',{kind:reviews().length?'review':'all'})
 if(k==='details'){pop('Данные отчёта',`<p>Полный JSON перед сохранением</p><textarea readonly rows="12"></textarea><div class="actions">${btn('inspect','Открыть по разделам')}</div>`);$('textarea').value=JSON.stringify(r,null,2);return}
 if(k==='inspect'){dlg.close();return desk('home')}
 if(k==='history'){if(files.length)return show(0,'history');return warn('Отчётов пока нет')}
 if(k==='show')return show(i)
 if(k==='forget')return pop('Закрыть отчёт?','<p>Будут удалены локальные отметки и заметки к этому отчёту.</p><div class="actions">'+btn('discard:'+i,'Закрыть отчёт','primary')+btn('close','Отмена')+'</div>')
 if(k==='discard'){dlg.close();files.splice(i,1);if(!files.length){r=null;return home()}return show(i===idx?0:idx-(i<idx?1:0))}
 if(k==='page')return go(v)
 if(k==='install'){const f=$('#packet').files[0];if(!f||f.size>2097152)return warn('Выберите пакет до 2 МиБ');st=await api('update',f,{'X-Key':$('#key').value.trim()});dlg.close();return warn('Каталог проверен')}
 if(k==='reset'){files=[];r=null;dlg.close();return home()}
 if(k==='copy')return clip((admin?'Данные игрока без аттестации\n':'')+(r.Summary||[]).join('\n'))
 if(k==='hash')return clip(ev()[sel].Fact.match(/\b[a-fA-F0-9]{64}\b/)[0])
 if(k==='item'){if(page!=='find'||term)return go('find',{sel:i});sel=i;tab=0}
 if(k==='tab')tab=i
 if(k==='filter'){kind=v;tab=0;sel=undefined;paint();return}
 if(k==='scope')scope=v
 if(k==='next'){
 const ids=filterIDs(),n=ids.indexOf(sel)
 const target=ids.slice(n+1).concat(ids.slice(0,n)).find(j=>!files[idx].marks.has(j))
 if(target!=null){sel=target;tab=0;paint();$('.item.on')?.scrollIntoView({block:'nearest'});return}
 }
 if(k==='review'||k==='info')return go('find',{kind:k})
 if(k==='mark'){let m=files[idx].marks;m.has(sel)?m.delete(sel):m.add(sel)}
 if(k==='note'){pop('Заметка','<p>В памяти до закрытия отчёта.</p><textarea rows="5" maxlength="1600"></textarea><div class="actions">'+btn('store','Сохранить','primary')+'</div>');$('textarea').value=files[idx].notes.get(sel)||'';return}
 if(k==='store'){let n=files[idx].notes,t=$('textarea').value.trim();if(t)n.set(sel,t);else n.delete(sel);dlg.close()}
 if(k==='related'){
 focus={index:sel,scroll:$('.split>div:first-child')?.scrollTop||0};page='time';paint();window.scrollTo(0,0);return
 }
 if(k==='unfocus'){
 if(focus.session!=null)return go('shield')
 const save=focus;focus=null;page='find';sel=save.index;paint()
 const list=$('.split>div:first-child');if(list)list.scrollTop=save.scroll;return
 }
 if(k==='gameRun'||k==='session'){
 const n=k==='gameRun'?r.Runs[i].Record:i
 return go('time',n?{run:String(n)}:{focus:{session:i}})
 }
 if(k==='utc')utc=!utc
 if(k==='more'){
  const shelf=$('.shelfRows')
  limit+=80
  if(shelf){const pos=shelf.scrollTop;paint();$('.shelfRows').scrollTop=pos;return}
 }
 if(k==='diff'){
 const keys=x=>new Set((x.Evidence||[]).map(e=>[e.Rule,e.Title,e.Fact].join(' · ')))
 const left=keys(files[i].data),right=keys(r)
 const diff=(a,b)=>[...a].filter(v=>!b.has(v)).map(v=>'<p>'+esc(v)+'</p>').join('')||blank('Нет различий')
 return pop('Сравнение отчётов',compareDetails(files[i].data,r)+'<p>Сопоставление по правилу, названию и описанию. Сеансы могут различаться.</p><br><h3>Только в текущем</h3>'+diff(right,left)+'<h3>Только в выбранном</h3>'+diff(left,right))
 }
 const list=$('.split>div:first-child'),scroll=list?.scrollTop||0;paint()
 if($('.split>div:first-child'))$('.split>div:first-child').scrollTop=scroll
}
document.addEventListener('click',async e=>{
 const b=e.target.closest('button[data-a]')
 if(!b||b.disabled||b.hasAttribute('aria-busy'))return
 // Only pending I/O should lock a control. Navigation always uses the latest click.
 const busy=['start','install','cancel','save','compact','copy','hash'].includes(b.dataset.a)
 if(busy)b.setAttribute('aria-busy','true')
 try{await act(b.dataset.a)}
 catch(error){warn(error.message)}
 finally{if(busy)b.removeAttribute('aria-busy')}
})
document.addEventListener('change',e=>{
 const t=e.target
 if(t.id==='open'){if(admin)load(t.files[0]).catch(e=>warn(e.message));t.value=''}
 if(t.id==='lite')document.body.classList.toggle('lite',t.checked)
 if(t.id==='motion'){document.body.classList.toggle('reduce',t.checked);motion.sync()}
 if(t.id==='clock'){utc=t.checked;paint()}
 if(t.id==='run'){timeZoom=timeCenter=0;limit=80;run=t.value;tab=0;paint()}
})
let delay
document.addEventListener('input',e=>{if(e.target.id==='search'){term=e.target.value.trim().toLowerCase();limit=80;clearTimeout(delay);delay=setTimeout(paint,140)}})
document.addEventListener('keydown',e=>{
 if(dlg.open)return
 if(e.ctrlKey&&e.code==='KeyO'&&admin){e.preventDefault();$('#open').click()}
 if(screen!=='desk')return
 if(e.ctrlKey&&e.code==='KeyK'){e.preventDefault();$('#search').focus();$('#search').select()}
 if(e.key==='Escape'&&e.target.id==='dllQuery'&&page==='dll'&&!term&&dllQuery){e.preventDefault();dllQuery='';paint();$('#dllQuery')?.focus();return}
 if(e.key==='Escape'){term='';$('#search').value='';paint()}
 if(page==='find'&&!term&&e.target.tagName!=='INPUT'&&e.target.tagName!=='SELECT'&&['ArrowUp','ArrowDown'].includes(e.key)){
 const a=filterIDs(),n=a[a.indexOf(sel)+(e.key==='ArrowDown'?1:-1)]
 if(n!=null){
   e.preventDefault();sel=n;paint()
   const row=$('.split .item.on')
   row?.focus({preventScroll:true})
   row?.scrollIntoView({block:'nearest'})
  }
 }
})
document.addEventListener('dragover',e=>{
 e.preventDefault()
 if(admin&&!dlg.open){document.body.classList.add('dropzone');e.dataTransfer.dropEffect='copy'}
})
document.addEventListener('dragleave',e=>{if(!e.relatedTarget)document.body.classList.remove('dropzone')})
document.addEventListener('drop',e=>{
 e.preventDefault();document.body.classList.remove('dropzone')
 if(!admin||dlg.open)return
 const incoming=e.dataTransfer.files
 if(incoming.length!==1||!incoming[0].name.toLowerCase().endsWith('.json'))return warn('Перетащите один JSON-отчёт.')
 load(incoming[0]).catch(e=>warn(e.message))
})
document.addEventListener('visibilitychange',()=>{document.body.classList.toggle('paused',document.hidden);motion.sync()})
api('state').then(s=>{st=s;admin=s.Role==='admin';if(admin)document.title+=' Admin';if(s.Running)scan();else if(s.Result)result(s.Result);else home()
 setInterval(()=>api('ping').catch(()=>warn('Локальный сеанс недоступен. Перезапустите приложение.')),15000)
}).catch(e=>{main.removeAttribute('aria-busy');main.textContent='Не удалось подключиться к локальному процессу. Запустите EXE повторно. '+e.message})
