'use strict';
const $=q=>document.querySelector(q), article=$('article'), secret=location.hash.slice(1)||history.state?.nova||"";
history.replaceState({nova:secret},'','/');
const escapeMap={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'};
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>escapeMap[c]);
const paths={
 shield:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6Z M8 12l3 3 5-6',
 scan:'M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3M3 16v3q0 2 2 2h3m8 0h3q2 0 2-2v-3M2 12h20',
 time:'M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2',
 db:'M4 6a8 3.5 0 1 0 16 0 8 3.5 0 1 0-16 0v12a8 3.5 0 0 0 16 0V6M4 12a8 3.5 0 0 0 16 0',
 chip:'M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
 globe:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
 lock:'M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3M12 14v3',
 right:'m9 6 6 6-6 6',back:'M20 12H4m7-7-7 7 7 7',download:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',start:'M5 12h14m-6-6 6 6-6 6',
 info:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M12 11v5m0-9v.4'
};
const icon=(k,n=18)=>`<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[k]}"/></svg>`;
const modes={game:['shield','Проверка на читы','Игра и следы запуска','Анализ игры','Память GTA V Legacy, модули RAGE MP и сохранившиеся события Windows.'],dma:['chip','Проверка на DMA','Контроллеры и прошивки','Оборудование PCI','Свойства устройств, доступные версии прошивок и сравнение профилей.'],web:['globe','Проверка браузеров','Посещения и загрузки','История браузеров','Поиск совпадений по доменам в локальных профилях Chromium и Firefox.']};
const names={home:['scan','Проверка'],history:['time','История'],rules:['db','База обнаружения']};
let data,page='home',mode='game',days=7,variant=0,report,busy=false,polling=false,timer,saved=false;
const fmt=t=>new Date(t).toLocaleString('ru-RU');
const button=(act,txt,cls='secondary',ic='')=>`<button data-a="${act}" class="${cls}">${ic?icon(ic):''}${txt}</button>`;
function toast(msg){$('#toast').textContent=msg;$('#toast').hidden=false;clearTimeout(timer);timer=setTimeout(()=>$('#toast').hidden=true,5500)}
async function api(action='state',body='',key=''){
 const r=await fetch('/'+action,{method:'POST',headers:{'X-Nova':secret||'','X-Key':key},body});
 if(r.status===403)throw Error('Сеанс недоступен. Запустите Nova RP заново.');
 const j=await r.json();if(!r.ok)throw Error(j.error);return j
}
function orbital(){
 const lines=Array.from({length:34},(_,i)=>`<ellipse cx="100" cy="100" rx="${55+Math.sin(i*.22)*9}" ry="${26+i*.88}" transform="rotate(${i*5.29} 100 100)" opacity="${.35+.55*i/34}"/>`).join('');
 return `<svg aria-hidden="true" class="orb" viewBox="0 0 200 200" fill="none">
 <defs><linearGradient id="glass"><stop stop-color="#9886ff"/><stop offset=".48" stop-color="#ecdeff"/><stop offset=".81" stop-color="#9173ff"/><stop offset="1" stop-color="#77cdfb"/></linearGradient></defs>
 <circle cx="100" cy="100" r="89" stroke="#ada4ff" stroke-opacity=".4" stroke-dasharray="1 5"/>
 <circle cx="100" cy="100" r="77" stroke="#a498f3" stroke-opacity=".3"/>
 <circle cx="100" cy="23" r="2" fill="#ece7ff"/>
 <g stroke="url(#glass)" stroke-width=".92">${lines}</g>
 </svg>`
}
const option=(id,t,h)=>`<label class="opt"><input type="checkbox" id="${id}"><span><strong>${t}</strong><small>${h}</small></span></label>`;
function options(){
return `<div class="opts">
${option("deep","История и процессы","Реестр, драйверы, исключения Defender, запуски на всём ПК и загрузки")}
${option("cross","Источники загрузок","Хеши Chromium и метки Windows по доменам базы")}
${option("analyze","Признаки автоматизации","Образы программ и скрипты в загрузках. Только чтение")}
${option("archives","Архивы в загрузках","ZIP, RAR и 7Z без извлечения на диск")}
</div>`
}
function filesBox(){
return `<div class="extras">
${option("journal","Переименования NTFS","Журнал системного диска для найденных файлов")}
<details><summary>Скрипты, макросы и SRUM</summary>
<p>До 12 файлов, суммарно до 4 МиБ. Содержимое обрабатывается локально. Для CSV нужны Application и Timestamp.</p><input id="inputs" type="file" multiple accept=".py,.pyw,.lua,.ahk,.au3,.json,.xml,.amc,.macro,.csv"></details>
</div>`
}
async function extras(){
 const inputs=Array.from($('#inputs')?.files||[]);
 if(inputs.length>12||inputs.reduce((a,f)=>a+f.size,0)>4194304)throw Error('Выберите до 12 файлов общим размером до 4 МиБ.');
 const Inputs=[];
 for(const f of inputs){
 let raw='',b=new Uint8Array(await f.arrayBuffer());
 for(let i=0;i<b.length;i+=16384)raw+=String.fromCharCode(...b.subarray(i,i+16384));
 Inputs.push({Name:f.name,Data:btoa(raw)})
 }
 let Baseline='';
 const base=$('#prior')?.files?.[0];
 if(base){
 if(base.size>8388608)throw Error('Отчёт больше 8 МиБ.');
 const x=JSON.parse(await base.text());
 if(x.Mode!=='dma'||!Array.isArray(x.Devices))throw Error('Выберите JSON предыдущей проверки DMA.');
 Baseline=JSON.stringify({Mode:x.Mode,Board:x.Board,Devices:x.Devices.map(({Location,Profile})=>({Location,Profile}))})
 }
 return {Inputs,Baseline,Journal:!!$('#journal')?.checked,Analyze:!!$('#analyze')?.checked,Archives:!!$('#archives')?.checked}
}
const title=(t,p,btn='')=>`<div class="top"><div><h1>${t}</h1><p>${p}</p></div>${btn}</div>`;
const hero=(tag,t,p)=>`<div class="hero"><div><div class="sub">${esc(tag)}</div><h2>${esc(t)}</h2><p>${esc(p)}</p></div>${orbital()}</div>`;
function home(){
 let m=modes[mode],scope=mode==='game'?(variant===2?'Журналы Windows, имена связанных программ и модулей, реестр PCA и сохранённые снимки.':'Память, модули и подписи игры, журналы Windows, имена связанных процессов и реестр PCA.')+(!data.Files?' Нет эталонов читов. Доступен анализ признаков.':''):
 mode==='dma'?'Модель платы и версия BIOS, профили и история PCI, ACPI, драйверы и их хеши при наличии правил, названия программ из реестра и доступные версии прошивок. Содержимое FPGA не считывается. '+(!data.Devices?'Нет эталонов устройств.':''):
 'Слова из базы в именах программ и архивов из загрузок Chromium. Разрешённые домены и поддомены · '+data.Domains.join(', ')+'. Если история занята, откройте Nova RP в другом браузере и закройте проверяемый.';
 return title('Проверка игрока','Выберите режим и источники данных для разовой проверки.')+
 `<div class="grid"><div><div class="modes">${Object.entries(modes).map(([k,v])=>`<button data-a="mode-${k}" class="mode ${k===mode?'chosen':''}" aria-pressed="${mode===k}"><span class="ico">${icon(v[0],24)}</span><span>${v[1]}<small>${v[2]}</small></span>${icon('right')}</button>`).join('')}</div>
 <div class="note">${icon('lock')}<span>Обработка на этом ПК. Отчёт остаётся у вас.</span></div>${mode==='game'?filesBox():''}</div>
 <section class="panel fade">${hero('Nova RP  /  '+m[2],m[3],variant===2&&mode==='game'?'Сохранившиеся события Windows после завершения игры. Без снимка памяти.':m[4])}
 <div class="body">${mode==='game'?`<div class="field"><div class="seg">${['Снимок игры','Наблюдение','После игры'].map((t,i)=>button('v-'+i,t,i===variant?'active':'')).join('')}</div>${variant===1?'<p>Снимки каждые 10 с до выхода из игры, завершения вручную или 2 часов. Оставьте окно открытым.</p>':''}</div>`:''}
 ${mode!=='dma'?`<div class="row field"><span>Период истории</span><div class="seg short">${[1,7,30].map(i=>button('day-'+i,i===1?'Сутки':i+' дней',days===i?'active':'')).join('')}</div></div>`:''}
 <p style="overflow-wrap:anywhere">${esc(scope)}</p>
 ${mode==='web'?'<label><input id="mailok" type="checkbox">Добровольно указываю свои адреса для отчёта</label><input id="mail" type="email" multiple placeholder="До пяти адресов через запятую" hidden>':''}
 ${mode==='game'?options():''}
 ${mode==='dma'?'<details><summary>Сверить файл прошивки</summary><p>До 64 МиБ. Выбранный образ не запускается. В отчёт попадёт только его SHA-256. Эталонов в базе · '+data.Firmware+'</p><input id="firmware" type="file"></details><details><summary>Сравнить с прошлым отчётом DMA</summary><p>Выберите JSON Nova RP с этого компьютера. Сравнение не влияет на вердикт.</p><input id="prior" type="file" accept=".json"></details>':''}
 <div class="checks"><label><input type="checkbox" id="save" ${saved?'checked':''}>Сохранить отчёт на этом ПК</label>
 <label><input type="checkbox" id="consent">Согласен на проверку указанных данных</label></div>
 <button class="primary wide" id="start" data-a="start" disabled>Начать проверку ${icon('start',20)}</button>
 </div></section></div>`
}
const color=r=>!r.Status?'muted':r.Status.startsWith('Подтверждено')?'bad':r.Status.startsWith('Признаки')?'good':'warn';
function historyView(){
 return title('История проверок','До 15 последних сохранённых отчётов на этом компьютере.',data.History?.length?button('clear','Очистить историю'):'')+
 (data.History?.length?`<div class="panel">${data.History.map((r,i)=>`<button class="past" data-a="past-${i}">${icon(modes[r.Mode][0])}<span>${modes[r.Mode][1]}<small>${fmt(r.Start)} · ${r.Complete?'Основные источники проверены':'Неполная проверка'}</small></span><span class="right ${color(r)}">${esc(r.Status||'Вердикт не вынесен')}</span>${icon('right')}</button>`).join('')}</div>`:
 '<div class="panel block"><h3>Сохранённых отчётов пока нет</h3><p>Перед запуском включите сохранение в локальной истории.</p></div>')+(data.Result?button('last','Открыть последний результат','secondary wide','time'):'')
}
function rules(){
 return title('База обнаружения','Локальный каталог и проверка подлинности обновлений.')+
 `<div class="cardgrid"><section class="panel block"><div class="sub">Версия ${data.Version}</div><h2>Состав каталога</h2>
 ${[['Домены',data.Domains.length],['Слова для проверки',data.Keywords],['Имена драйверов',data.Drivers],['Инструменты по SHA-256',data.Tools],['Хеши файлов',data.Files],['Сборки игры',data.Games],['Манифесты DLL',data.Manifests],['Профили PCI',data.Devices],['Образы прошивок',data.Firmware],['Исполняемые секции',data.Code],['Доверенные файлы',data.Trusted]].map(([k,n])=>`<div class="row"><span>${k}</span><b>${n}</b></div>`).join('')}
 <p class="mono">${esc(data.Domains.join(' · '))}</p><div class="line"><small>${data.Expiry?'До '+fmt(data.Expiry):'Встроенный каталог'} · ${data.Key?'Ключ закреплён':'Нет закреплённого ключа'}</small><p class="mono">${esc(data.Key)}</p></div></section>
 <section class="panel block stack"><h2>Обновить из файла</h2><p>Используйте пакет .nova от администрации. При первой установке получите отпечаток ключа по независимому доверенному каналу.</p>
 <input type="file" id="pack" accept=".nova"><input aria-label="Отпечаток ключа" id="key" maxlength="64" placeholder="SHA-256 ключа издателя" value="${esc(data.Key)}" ${data.Key?'readonly':''}>
 ${button('update','Проверить и установить','primary','shield')}</section></div>`
}
function running(){
 return `<div class="slim">${title('Идёт проверка',modes[mode][1])}<section class="panel">${hero('Ход проверки',data.Message,'Прогресс отражает этапы сбора данных.')}<div class="body"><div class="track"><i style="transform:scaleX(${data.Progress/100})"></i></div><div class="actions">${data.Watching?button('finish','Завершить наблюдение','primary'):''}${button('cancel','Отменить')}</div><div class="line mono">${esc((data.Log||[]).join('\n'))}</div></div></section></div>`
}
function result(){
 const r=report,sources=r.Sources||[],ev=r.Evidence||[];
 return title('Результат проверки',modes[r.Mode][1]+' · '+fmt(r.Start),`<div class="actions">${button('home','Новая проверка','','back')}${button('export','Экспорт JSON','primary','download')}</div>`)+
 `<div class="panel block"><h2 class="${color(r)}">${esc(r.Status||'Вердикт не вынесен')}</h2><p>${r.Cancelled?'Проверка отменена. ':''}${r.Complete?'Основные источники проверены':'Проверка неполная'} · Доступно полностью ${sources.filter(v=>v.OK).length} из ${sources.length} · ${esc(r.Scope)} · База ${r.Version}</p>
 ${r.Email?`<p>Почта со слов пользователя · ${esc(r.Email)}</p>`:''}
 ${!r.Build?'<p>Архивная проверка версии 0.9.0. В этой версии отсутствие данных могло вызвать жёлтый статус.</p>':''}
 ${!r.Status?'<p>Проверка неполная. Причина указана в источниках. Это не признак нарушения.</p>':''}
 ${sources.some(x=>x.Optional&&!x.OK)?'<p>Есть ограничения дополнительных источников. Результат относится только к выполненным проверкам.</p>':''}
 ${r.Mode==='game'&&r.Stats&&!r.Stats.Headers&&!r.Scope.includes('после игры')?'<p>Сравнение заголовков образов не выполнено.</p>':''}
 ${r.Mode==='dma'?'<p>Сопоставлены доступные свойства Windows. Фактическое содержимое FPGA и активность DMA не установлены.</p>':''}
 ${sources.filter(x=>!x.OK&&(!x.Optional||x.Name.includes('талон')||x.Name.includes('Каталог'))).map(x=>`<p class="notice">${esc(x.Name)} · ${esc(x.Detail)}</p>`).join('')}</div>
 ${stats(r)}${investigationView(r)}${sessionView(r.Session)}
  <div class="cardgrid"><div><section class="panel block"><h3>Наблюдения и доказательства · ${ev.length}</h3>
 ${ev.map(e=>`<details ${e.Kind!=="info"?"open":""}><summary><small>${e.Kind==="info"?"Контекст":e.Kind==="review"?"Разбор":"Подтверждение"} · </small>${esc(e.Title)}</summary><small>${esc(e.Source)} · ${fmt(e.Time)}</small><p>${esc(e.Fact)}</p><p>${esc(e.Alternative)}</p></details>`).join('')||'<p>Совпадений в доступных данных нет.</p>'}</section>
 ${r.Modules?.length?`<section class="panel block"><details><summary>Модули в снимках · ${r.Modules.length}</summary><input id="filter" type="search" placeholder="Поиск по названию или хешу"><div id="modules">${r.Modules.map(m=>`<details><summary>${esc(m.Name)}</summary><p>${esc(signature(m.Signature))} · ${esc(m.Signer)}</p><p>${fmt(m.First)} — ${fmt(m.Last)} · наблюдений ${m.Samples}</p><p class="mono">SHA-256 ${esc(m.Hash)}<br>Код ${esc(m.Code||'—')}</p></details>`).join('')}</div></details></section>`:''}
 ${r.Devices?.length?`<div class="panel block"><h3>Контроллеры PCI</h3>${r.Devices.map(d=>`<details><summary>${esc(d.Name||d.ID)}</summary><p>${esc([d.Class,d.Service,d.Status].join(' · '))}</p><p>Драйвер ${esc(d.Driver||'—')} · Прошивка ${esc(d.Firmware||'—')} · ${esc(d.FirmwareDate||'')}</p><p>Поставщик · ${esc(d.Provider||'нет данных')}<br>Подпись · ${esc(d.Signer||(d.Signed==='False'?'не подтверждена':'нет данных'))}<br>Переназначение DMA · ${esc(({'2':'поддерживается драйверами','1':'есть отказ драйвера','0':'нет директивы'})[d.Remapping]||'нет данных')}</p><p class="mono">${esc(d.Profile)}</p><p class="mono">${esc([d.ID,d.Compatible,d.Location,d.Fingerprint].join('\n'))}</p></details>`).join('')}</div>`:''}</div>
 <div><section class="panel block"><h3>Полнота проверки</h3>${sources.map(v=>`<div class="line"><small class="${v.OK?'good':v.Optional?'muted':'warn'}">${v.Optional?'Дополнительно':'Основной источник'} · ${v.OK?'Проверено':'Есть ограничения'}</small><div>${esc(v.Name)}</div><p>${esc(v.Detail)}</p></div>`).join('')}</section>
 <div class="panel block"><h3>Журнал · UTC</h3><div class="mono">${esc((r.Log||[]).join('\n'))}</div><p>Завершено · ${fmt(r.End)}</p><small>№ ${esc(r.ID)}</small></div></div></div>`
}
function render(){
 
 $('nav').innerHTML=Object.entries(names).map(([k,v])=>button(k,v[1],page===k?'active':'',v[0])).join('');
 $('.local').innerHTML=icon('lock',15)+'Локальный сеанс';
 $('#meta').textContent='База v'+data.Version+'   ·   Домены '+data.Domains.length+'   ·   Файлы '+data.Files+'   ·   PCI '+data.Devices;
 $('#warning').innerHTML=data.Warning?`<div class="warning">${esc(data.Warning)}</div>`:'';
 article.innerHTML=({home,history:historyView,rules,running,result})[page]()
}
async function refresh(){
 if(busy||polling)return;polling=true;
 try{
 const s=await api();
 if(busy)return;
 const changed=!data||data.Progress!==s.Progress||data.Message!==s.Message||s.Watching!==data.Watching;
 data=s;
 if(data.Running){mode=data.Mode||mode;if(data.Watching)variant=1;if(changed||page!=='running'){
 const track=$('.track i')
 if(page==='running'&&track&&!!$('[data-a=finish]')===!!s.Watching){
 track.style.transform='scaleX('+s.Progress/100+')';$('.hero h2').textContent=s.Message;$('.line.mono').textContent=(s.Log||[]).join('\n')
 }else{page='running';render()}}}
 else if(page==='running'||(!article.querySelector('*')&&s.Result)){report=s.Result;page=report?'result':'home';render();scrollTo(0,0)}
 else if(!article.querySelector("*"))render()
 }catch(e){if(!data)article.textContent='Не удалось подключиться к локальному процессу. Перезапустите Nova RP.';toast(e.message)}finally{polling=false}
}
document.addEventListener('change',e=>{
 if(e.target.id==='consent')$('#start').disabled=!e.target.checked;
 if(e.target.id==='mailok')$('#mail').hidden=!e.target.checked;
 if(e.target.id==='save')saved=e.target.checked;
 if($('#consent')&&e.target.id!=='consent'){$('#consent').checked=false;$('#start').disabled=true}
});
document.addEventListener('click',async e=>{
 const a=e.target.closest('button')?.dataset.a;
 if(!a||busy||!data)return;
 if(data.Running&&!['cancel','finish'].includes(a)){toast('Дождитесь окончания проверки или отмените её.');return}
 busy=true;
 try{
 if(a in names)page=a;
 else if(a.startsWith('mode-'))mode=a.slice(5);
 else if(a.startsWith('v-'))variant=Number(a.slice(2));
 else if(a.startsWith('day-')){
 days=Number(a.slice(4));
 document.querySelectorAll('[data-a^=day-]').forEach(x=>x.classList.toggle('active',x.dataset.a===a));
 $('#consent').checked=false;$('#start').disabled=true;return
 }
 else if(a==='start'){
 const mail=!!$('#mailok')?.checked;
 if(mail&&(!$('#mail').checkValidity()||!$('#mail').value.trim()))throw Error('Введите корректную почту или снимите флажок.');
 const opt=$('#firmware')?.files?.[0];let digest='';
 if(!$('#consent')?.checked)return;
 if(opt){
 if(!opt.size||opt.size>67108864)throw Error('Выберите непустой файл до 64 МиБ.');
 digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await opt.arrayBuffer()))).map(n=>n.toString(16).padStart(2,'0')).join('');
 }
 data=await api('start',JSON.stringify({...await extras(),Mode:mode,Cross:!!$('#cross')?.checked,Deep:!!$('#deep')?.checked,FirmwareHash:digest,Consent:$('#consent').checked,Save:$('#save').checked,Watch:mode==='game'&&variant===1,After:mode==='game'&&variant===2,Days:days,Email:mail?$('#mail').value.trim():'',MailConsent:mail}));page='running';
 }else if(a==='cancel'||a==='finish'){data=await api(a)}
 else if(a==='last'||a.startsWith('past-')){report=a==='last'?data.Result:data.History[Number(a.slice(5))];page='result'}
 else if(a==='clear'){if(!confirm('Удалить все сохранённые отчёты на этом компьютере?'))return;data=await api('clear');report=null}
 else if(a==='update'){
 const f=$('#pack').files[0],key=$('#key').value.trim();if(!f||f.size>2097152||!/^[a-f0-9]{64}$/i.test(key))throw Error('Нужны файл до 2 МиБ и SHA-256 ключа.');
 data=await api('update',f,key);toast('Подпись проверена. База обновлена.')
 }else if(a==='export'){
 const blob=new Blob([JSON.stringify(report,null,2)],{type:'application/json'}),link=document.createElement('a');
 link.href=URL.createObjectURL(blob);link.download='NovaRP-'+report.ID+'.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),4000);return
 }
 render();if(!a.startsWith('day-')&&!a.startsWith('v-'))scrollTo(0,0)
 }catch(err){toast(err.message)}finally{busy=false}
});
refresh();setInterval(()=>{if(data?.Running||!data)refresh()},800);setInterval(()=>{if(data&&!data.Running)api('ping').catch(e=>toast(e.message))},16000);

function signature(x){return ({Valid:'Подпись действительна',NotSigned:'Нет подписи',HashMismatch:'Повреждённая подпись',NotTrusted:'Нет доверия к издателю'})[x]||'Подпись не проверена'}
function stats(r){
 const x=r.Stats;if(!x||r.Mode==='web')return '';
 let cells=r.Mode==='game'?[['Файлы',x.Files],['Заголовки PE',x.Headers],['Области памяти',x.Regions],['События',x.Events],['Статусы подписи',x.Signatures],['Снимки',x.Snapshots]]:
 [['Устройства PCI',r.Devices?.length||0],['Версии прошивок',r.Devices?.filter(d=>d.Firmware).length||0],['Данные подписи',r.Devices?.filter(d=>d.Signed).length||0]];
 return `<div class="metrics">${cells.map(([k,n])=>`<div><b>${Number(n).toLocaleString('ru-RU')}</b><small>${k}</small></div>`).join('')}</div>`
}
document.addEventListener('input',e=>{if(e.target.id==='filter'){let q=e.target.value.toLowerCase();document.querySelectorAll('#modules details').forEach(n=>n.hidden=!n.textContent.toLowerCase().includes(q))}})

function sessionView(v){
 if(!v)return '';
 function list(title,rows){
  if(!rows?.length)return '';
  return `<details><summary>${title} · ${rows.length}</summary><div class="sessionList">${rows.map(x=>`<div class="sessionRow"><small>${fmt(x.Time)}</small><div><b>${esc(x.Name)}</b><p>${esc(x.Detail)}</p>${x.Hash?`<small class="mono">${esc(x.Hash)}</small>`:''}</div><small>${esc(x.Source)}</small></div>`).join('')}</div></details>`;
 }
 return `<section class="panel block"><h3>Хронология игры · ${esc(v.Game)}</h3><p>${fmt(v.Start)} · ${esc(v.Source)} ${esc(v.GUID||'')}</p>
 ${list("За 30 минут до игры",v.Before)}
 ${list("События игрового процесса",v.Activity)}
 <p>${v.GUID?'Загрузка библиотеки или доступ к процессу сами по себе не доказывают инъекцию.':'Нет связанного запуска Sysmon. События других сеансов исключены.'} Одна программа может встречаться в нескольких источниках.</p></section>`
}

function investigationView(r){
 const cases=r.Cases||[],runs=r.Runs||[];
 const history=runs.length?`<section class="panel block"><details class="runbox" open><summary>Игровые сеансы · ${runs.length}</summary>
 <p>Для Sysmon показаны события запуска из журнала. Для других источников учитываются доступные отметки активности. Несколько источников могут описывать одно событие. Прочерк означает отсутствие связи по GUID.</p>
 <div class="runscroll"><table><thead><tr><th>Запуск</th><th>Источник</th><th>120–30 мин</th><th>30–0 мин</th><th>Обращения</th><th>Модули</th><th>Удаления после выхода</th></tr></thead>
 <tbody>${runs.map(x=>`<tr><td>${esc(x.Game)}<br><small>${fmt(x.Start)}</small>${x.End?`<br><small>До ${fmt(x.End)}</small>`:''}</td><td>${esc(x.Source)}</td><td>${x.Early}</td><td>${x.Before}</td><td>${x.GUID?x.Contacts:'—'}</td><td>${x.GUID?x.Loads:'—'}</td><td>${x.End?x.After:'—'}</td></tr>`).join('')}</tbody></table></div></details></section>`:'';
 if(!cases.length)return history;
 return history+`<section class="panel block"><div class="row"><h3>Карточки программ · ${cases.length}</h3><input type="search" id="caseSearch" placeholder="Поиск по имени, хешу или событию"></div>
 <p>Совпадение хеша связывает содержимое. Одно имя может принадлежать разным программам.</p>
 <div id="dossiers">${cases.map(c=>`<details><summary>${esc(c.Name)} <small> · Связанных сеансов ${c.Sessions} · Перед игрой ${c.Prior} · Записей ${c.Observations.length}</small></summary>
 <p class="mono">${esc(c.Hash||'Нет SHA-256 · связь только по имени или пути')}</p>
 ${c.Observations.map(x=>`<div class="sessionRow"><small>${fmt(x.Time)}</small><div><b>${esc(x.Name)}</b><p>${esc(x.Detail)}</p></div><small>${esc(x.Source)}</small></div>`).join('')}</details>`).join('')}</div>
 <p id="noMatch" hidden>По вашему запросу ничего не найдено.</p></section>`
}
document.addEventListener('input',e=>{
 if(e.target.id!=='caseSearch')return;
 let n=0;for(const x of document.querySelectorAll('#dossiers details')){x.hidden=!x.textContent.toLowerCase().includes(e.target.value.trim().toLowerCase());if(!x.hidden)n++}
 $('#noMatch').hidden=!!n
})
