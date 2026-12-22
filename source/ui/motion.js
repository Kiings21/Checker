'use strict'

// Keep the report synchronous. Animations never schedule a later selection or render.
const motion=(()=>{
 const media=matchMedia('(prefers-reduced-motion: reduce)')
 const enabled=()=>!media.matches&&!document.hidden&&!document.body.classList.contains('reduce')&&!!Element.prototype.animate
 const tokens=getComputedStyle(document.documentElement)
 const ease=tokens.getPropertyValue('--ease-out-expo').trim()
 const quart=tokens.getPropertyValue('--ease-out-quart').trim()
 const jobs=new Set()
 const rect=el=>el?.getBoundingClientRect()
 const all=q=>Array.from(document.querySelectorAll(q))
 const first=q=>document.querySelector(q)
 function animate(el,frames,duration,delay=0,extra={}){
  if(!el||!enabled())return
  let job
  try{
   job=el.animate(frames,{duration,delay,fill:'backwards',easing:ease,...extra})
  }catch{
   // Some engines lack pseudo-element effects. Selection is already visible in CSS.
   return
  }
  jobs.add(job)
  job.onfinish=job.oncancel=()=>jobs.delete(job)
  return job
 }
 function sync(){
  document.body.classList.toggle('isStatic',!enabled())
  if(enabled())return
  for(const job of jobs)job.cancel()
  jobs.clear()
  finishCount()
  first('.departing')?.remove()
 }
 media.addEventListener('change',sync)
 let finishCount=()=>{}
 function metrics(root){
  finishCount()
  if(!enabled())return
  const numbers=[]
  root.querySelectorAll('.metric').forEach((el,i)=>{
   animate(el,[{opacity:0,transform:'translateY(12px)'},{opacity:1,transform:'none'}],420,50*i)
   const number=el.querySelector('.number'),value=number.textContent
   const m=value.match(/^(\d+)(\/\d+)?$/)
   if(!m||!Number(m[1]))return
   // Leave the accessible label, the denominator and elapsed times intact.
   number.setAttribute('aria-label',value)
   numbers.push({number,value,target:Number(m[1]),suffix:m[2]||'',delay:50*i})
  })
  if(!numbers.length)return
  const start=performance.now()
  let id
  finishCount=()=>{
   cancelAnimationFrame(id)
   for(const n of numbers)n.number.textContent=n.value
   finishCount=()=>{}
  }
  function frame(now){
   if(!root.isConnected||!enabled())return finishCount()
   for(const {number,target,suffix,delay} of numbers){
    const t=Math.min(1,Math.max(0,(now-start-delay)/600))
    const text=Math.round(target*(1-(1-t)**3))+suffix
    if(number.textContent!==text)number.textContent=text
   }
   if(now-start<600+numbers.at(-1).delay)id=requestAnimationFrame(frame)
   else finishCount()
  }
  frame(start)
 }
 sync()
 const detail=el=>animate(el,[{opacity:0,transform:'translateX(12px)'},{opacity:1,transform:'none'}],240,60)
 function outgoing(el,side){
  first('.departing')?.remove()
  if(!el||!enabled())return
  const box=rect(el)
  if(!box.height||box.bottom<0||box.top>innerHeight)return
  // Only the old heading, never duplicate controls, IDs or whole report trees.
  const ghost=document.createElement('h2')
  ghost.className='departing'
  ghost.inert=true
  ghost.setAttribute('aria-hidden','true')
  ghost.textContent=el.textContent
  Object.assign(ghost.style,{top:box.y+'px',left:box.x+'px',width:box.width+'px',height:box.height+'px'})
  document.body.append(ghost)
  const job=animate(ghost,[{opacity:1,transform:'none'},{opacity:0,transform:side?'translateX(8px)':'translateY(-6px)'}],side?110:150,0,{easing:quart})
  if(job)job.finished.then(()=>ghost.remove(),()=>ghost.remove())
  else ghost.remove()
 }
 function capture(){
  const root=first('#desk')
  const active=document.activeElement
  const saved={page:root.dataset.page,selected:first('.split .item.on')?.dataset.a,tab:first('.tabs .on')?.dataset.a,
   dll:first('.dllrow.on')?.dataset.a,scroll:first('.shelfRows')?.scrollTop||0,
   focus:root.contains(active)?active.dataset.a||active.id:null}
  if(!enabled())return saved
  const indicators=['nav .on','#desk>.stack>.filters .on','.tabs .on']
  saved.indicators=indicators.map(q=>[q,rect(first(q))])
  saved.rows=new Map(all('.split .item,.dllrow').slice(0,80).map(el=>[el.dataset.a,rect(el)]))
  return saved
 }
 function slide(el,from){
  const to=rect(el)
  if(!to||!from||!to.width||!from.width)return
  const dx=from.x-to.x+(from.width-to.width)/2,dy=from.y-to.y
  if(!dx&&!dy&&from.width===to.width)return
  animate(el,[{transform:`translate(${dx}px,${dy}px) scaleX(${from.width/to.width})`},{transform:'none'}],240,0,{pseudoElement:'::before'})
 }
 function graph(){
  const root=first('.diagram')
  if(!root||!enabled())return
  const origin='translate(-50%,-50%)'
  root.querySelectorAll('.node').forEach((el,i)=>{
   animate(el,[{opacity:0,transform:origin+' scale(.85)'},{opacity:1,transform:origin}],260,i?240+(i-1)*80:0)
  })
  root.querySelectorAll(':scope>svg path').forEach((path,i)=>{
   path.style.strokeDasharray='1'
   const job=animate(path,[{strokeDashoffset:1},{strokeDashoffset:0}],450,80+i*80,{easing:quart})
   const clear=()=>path.style.removeProperty('stroke-dasharray')
   if(job)job.finished.then(clear,clear)
   else clear()
  })
 }
 function present(old,page){
  const root=first('#desk'),changed=old.page!==page
  root.dataset.page=page
  const list=first('.shelfRows')
  if(list&&old.dll===first('.dllrow.on')?.dataset.a)list.scrollTop=old.scroll
  if(old.focus&&!changed){
   const el=all('#desk button,#desk input,#desk select').find(el=>(el.dataset.a||el.id)===old.focus)
   el?.focus({preventScroll:true})
  }
  const selected=first('.split .item.on')?.dataset.a
  const swapped=!changed&&selected&&(old.selected!==selected||old.tab!==first('.tabs .on')?.dataset.a)
  if(!enabled()||!old.indicators)return
  for(const [q,box] of old.indicators)if(!changed||q.startsWith('nav'))slide(first(q),box)
  if(changed){
   root.classList.add('entering')
   const title=root.firstElementChild.firstElementChild
   const enter=[{opacity:0,transform:'translateY(8px)'},{opacity:1,transform:'none'}]
   animate(title,enter,280)
   for(const el of Array.from(title.parentNode.children).slice(1))animate(el,enter,280,40)
   metrics(root)
   animate(first('.meter'),[{transform:'scaleX(0)'},{transform:'scaleX(1)'}],700,40,{easing:quart})
  }else root.classList.remove('entering')
  if(swapped){
   const panel=first('.split .panel')
   for(const el of panel.children)if(!el.matches('.tabs'))detail(el)
  }
  if(page==='dll'&&(changed||old.dll!==first('.dllrow.on')?.dataset.a))graph()
  const rows=all('.split .item,.dllrow,.columns .item,.sourceRow').slice(0,80)
  const positions=rows.map(rect)
  rows.forEach((el,i)=>{
   const to=positions[i],from=!changed&&old.rows.get(el.dataset.a)
   if(to.top>innerHeight||to.bottom<0)return
   if(from){
    if(from.y!==to.y&&Math.abs(from.y-to.y)<innerHeight)
     animate(el,[{transform:`translateY(${from.y-to.y}px)`},{transform:'none'}],240)
   }else if(i<8)animate(el,[{opacity:0,transform:'translateY(6px)'},{opacity:1,transform:'none'}],260,40+i*32)
  })
 }
 function zoom(el,x,y,from,to){
  for(const job of el.getAnimations())job.cancel()
  animate(el,[{transform:`translate(${x}px,${y}px) scale(${from})`},{transform:`scale(${to})`}],260,0,{easing:quart})
 }
 function copied(el){
  if(!el?.matches('button'))return
  animate(el,[{opacity:.52},{opacity:1}],180)
 }
 return {capture,present,outgoing,detail,metrics,zoom,copied,sync}
})()
