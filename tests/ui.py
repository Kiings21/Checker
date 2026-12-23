import os,subprocess,tempfile,json,time
from playwright.sync_api import sync_playwright,expect
env=dict(os.environ,NOVA_UI_TEST='1')
with tempfile.TemporaryDirectory() as tmp,sync_playwright() as pw:
 exe=tmp+'/test'
 subprocess.run(['go','test','-buildvcs=false','-c','-o',exe],check=True)
 b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM','/usr/bin/chromium'),args=['--no-sandbox','--disable-gpu'])
 for admin in ['0','1']:
  proc=subprocess.Popen([exe,'-test.run','^TestUIHarness$','-test.v'],env=dict(env,NOVA_TEST_ADMIN=admin),stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
  try:
   for line in proc.stdout:
    pass
    if line.startswith('TESTURL '):
     url=line.split()[1];break
   else:raise RuntimeError('harness')
   p=b.new_page(accept_downloads=True)
   p.set_default_timeout(4300)
   errors=[]
   p.on('console',lambda msg:errors.append(msg.text) if msg.type=='error' and 'Failed to load resource' not in msg.text else None)
   p.on('pageerror',lambda e:errors.append(str(e)))
   p.goto(url)
   def click(a):p.locator('[data-a="'+a+'"]').first.click()
   def fits():
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth"),p.viewport_size
   def shot(name):
    p.wait_for_timeout(860);p.screenshot(path='/tmp/'+name+'.png')
   p.wait_for_selector('.hero');p.reload();p.wait_for_selector('.hero')
   assert '#' not in p.url
   if admin=='0':
    shot('nova-home')
    for w,h in [(390,844),(1440,900),(1920,1080),(2560,1440),(900,720),(1366,768)]:
     p.set_viewport_size(dict(width=w,height=h));fits()
    click('game');click('start');assert p.locator('#err').inner_text()
    p.check('#agree');p.check('#memory');click('start')
    p.wait_for_selector('.summary');shot('nova-result')
    click('openFindings');p.wait_for_selector('.proofline');click('back');click('details');click('inspect');click('back')
    with p.expect_download() as dl:click('save')
    dl.value.save_as(tmp+'/report.json')
    click('home');click('dma');p.check('#agree');click('start');p.wait_for_selector('.summary')
    click('home');click('game');p.select_option('#days','1');p.check('#agree');click('start');p.wait_for_selector('#arc');expect(p.locator('#pct')).to_have_text("50%");assert p.locator('.ring').get_attribute('aria-valuenow')=='50';assert 'Security' in p.inner_text('#liveCoverage');shot('nova-scan');click('logs');p.wait_for_selector('#liveLog');click('close');click('stop');click('cancel')
    p.wait_for_selector('.summary');assert 'остановлена' in p.inner_text('h1')
   else:
    p.set_input_files('#open',tmp+'/report.json');p.wait_for_selector('#desk')
    shot('nova-admin')
    assert p.locator('nav [aria-current=page]').get_attribute('data-a')=='page:home'
    assert p.locator('nav [data-a="page:dll"] .count').inner_text()=='3'
    assert p.locator('.number').first.inner_text()==p.locator('nav [data-a="page:find"] .count').inner_text()
    click('review');shot('nova-find')
    p.locator('.split .item.on').focus()
    p.keyboard.press('ArrowDown')
    assert p.evaluate("document.activeElement.matches('.split .item.on')")
    p.keyboard.press('ArrowUp')
    assert 'lab.dll' in p.inner_text('.casePanel h2')
    click('tab:2');assert 'Загрузка модуля' in p.inner_text('.casePanel')
    p.locator('#event-0 summary').click();click('raw:0');assert 'Sysmon' in p.inner_text('pre');click('close')
    p.locator('.reviewRow',has_text='module.dll').click()
    click('tab:1');assert p.locator('[data-a="tab:1"]').get_attribute('aria-pressed')=='true'
    click('note');p.fill('textarea','заметка');click('store');assert p.locator('.note').inner_text().endswith('заметка');click('mark');click('related')
    assert 'Вся хронология' in p.inner_text('#desk') and 'module.dll' in p.inner_text('#desk') and 'lab.dll' not in p.inner_text('#desk')
    click('unfocus');assert 'заметка' in p.inner_text('#desk')
    click('next');assert 'lab.dll' in p.locator('.split .panel').inner_text();click('page:list');click('scope:miss');click('scope:ok');click('scope:all')
    click('page:find');click('filter:all')
    if p.locator('[data-a="next"]').count():click('next')
    click('page:dll');p.wait_for_selector('#atlas');fits();shot('nova-dll')
    assert p.locator('.dllrow').count()==3
    p.fill('#dllQuery','lab');assert p.locator('.dllrow').count()==2
    click('dllFilter:1');assert p.locator('.dllrow').count()==1
    p.locator('.dllrow').first.click();shot('nova-map');click('node:3');assert 'Загрузка игрового модуля' in p.inner_text('.inspector')
    click('zoom:1');assert '125%' in p.inner_text('[data-a="zoom:0"]')
    click('zoom:1')
    box=p.locator('#viewport').bounding_box()
    x,y=box['x']+box['width']/2,box['y']+12
    before=p.locator('#viewport').evaluate('e=>e.scrollLeft')
    p.mouse.move(x,y);p.mouse.down();p.mouse.move(x-40,y,steps=4);p.mouse.up()
    assert p.locator('#viewport').evaluate('e=>e.scrollLeft')>before
    click('zoom:0')
    assert p.locator('[data-a="zoom:-1"]').is_disabled()
    click('node:2');click('node:1');click('node:0')
    p.fill('#dllQuery','<img>');assert p.locator('.dllrow').count()==0
    p.press('#dllQuery','Escape');assert p.locator('.dllrow').count()==1
    click('page:trash');assert 'Исчезло 1' in p.inner_text('#desk')
    p.locator('#desk summary').first.click()
    assert 'До проверки · нет данных' in p.inner_text('#desk') and 'После · 45' in p.inner_text('#desk')
    assert 'После · нет данных' in p.inner_text('#desk')
    p.fill('#search','pca')
    p.wait_for_selector('#desk details[open]');assert 'После · 45' in p.inner_text('#desk')
    click('scopeGaps');assert p.locator('[data-a="scope:miss"]').evaluate("e=>e.classList.contains('on')")
    click('page:trash');shot('nova-registry')
    click('page:time');click('pin:0');click('window:1');assert 'Центр окна' in p.inner_text('#desk')
    click('window:0')
    click('page:shield');click('gameRun:0')
    p.emulate_media(reduced_motion='reduce')
    assert p.locator('#desk').evaluate("e=>getComputedStyle(e).animationName")=='none'
    for key in ['home','dll','find','time','list']:
     click('page:'+key)
     assert p.evaluate("document.getAnimations().length")==0,key
    p.emulate_media(reduced_motion='no-preference')
    p.evaluate('''async content=>{const dt=new DataTransfer();dt.items.add(new File([content],"report.json",{type:"application/json"}));document.dispatchEvent(new DragEvent("drop",{dataTransfer:dt}))}''',open(tmp+'/report.json').read())
    p.wait_for_selector('.banner');click('review');p.locator('.reviewRow',has_text='module.dll').click();assert 'заметка' in p.inner_text('#desk')
    for key in ['home','find','dll','time','apps','trash','shield','chip','list','history']:
     click('page:'+key);fits()
     assert 'undefined' not in p.inner_text('#desk'),key
     assert p.locator('nav [aria-current=page]').get_attribute('data-a')=='page:'+key
     if key=='list':assert '«Реестр и очистка»' in p.inner_text('#desk')
     if key in ['time','list']:shot('nova-'+key)
    click('page:find')
    for w,h in [(390,844),(1440,900),(1920,1080),(2560,1440),(900,720),(1366,768)]:
     p.set_viewport_size(dict(width=w,height=h));fits()
     click('page:dll');fits();click('page:trash');fits();click('page:find')
    p.keyboard.press('Control+k');assert p.evaluate("document.activeElement.id==='search'")
    p.fill('#search','lab');p.wait_for_timeout(230);assert 'lab.dll' in p.inner_text('#desk')
    p.evaluate('''() => {
     for(const key of ['home','dll','find','list','dll','find']){
       document.querySelector('nav [data-a="page:'+key+'"]').click()
     }
    }''')
    p.wait_for_timeout(410)
    assert p.locator('#desk').get_attribute('data-page')=='find'
    assert not p.locator('.departing').count()
    click('page:find');click('filter:reg')
    click('settings');p.check('#lite');p.check('#motion');click('close')
    assert p.locator('body.lite.reduce').count()==1
    previous=json.load(open(tmp+'/report.json'));previous['ID']='1111111111111111'
    previous.pop('schema_version',None);previous['Build']='1.1.1'
    previous['Modules'][0]['Name']='w'*115+'.dll'
    p.set_input_files('#open',dict(name='last-patch.json',mimeType='application/json',buffer=json.dumps(previous).encode()))
    p.wait_for_selector('.banner');click('page:dll');fits()
    assert p.locator('.dllrow').count()>=3
    for w in (360,768,1280):
     p.set_viewport_size(dict(width=w,height=760));fits()
     for key in ['home','find','dll','time','apps','trash','shield','chip','list','history']:
      click('page:'+key);fits()
    previous=json.load(open(tmp+'/report.json'));previous['ID']='3333333333333333'
    previous.pop('schema_version',None);previous['Build']='1.1.0'
    p.set_input_files('#open',dict(name='compatible.json',mimeType='application/json',buffer=json.dumps(previous).encode()))
    p.wait_for_selector('.banner');click('page:trash');assert 'Исчезло 1' in p.inner_text('#desk')
    previous['Build']='1.0.0';previous['ID']='2222222222222222'
    previous['Registry'].pop('Changes',None);previous['Modules']=[]
    p.set_input_files('#open',dict(name='legacy.json',mimeType='application/json',buffer=json.dumps(previous).encode()))
    p.wait_for_selector('.banner');click('page:history');click('diff:1')
    assert 'нет сравнения реестра' in p.inner_text('dialog')
    click('close');click('page:trash');assert 'Нет сопоставимых' in p.inner_text('#desk')
    click('page:dll');assert 'В отчёте нет снимков' in p.inner_text('#desk')
    sample=json.load(open(tmp+'/report.json'));sample['ID']='5555555555555555'
    assert sample['schema_version']==2
    sample['Runs']=[dict(Record=12,Source='Sysmon 1 · №12',Start='2026-01-02T18:35:00Z',End='2026-01-02T19:00:00Z',Game='GTA5.exe')]
    chain=[dict(Source='USN',Key='C:/7',At='2026-01-02T18:4'+str(i)+':00Z',Record=str(9007199254740993+i),Type=k,Object='example.exe' if i<2 else 'temp.exe') for i,k in enumerate(['creation','old_name','rename','deletion'])]
    launch=dict(Source='Sysmon 1',Type='execution',Key='process/13',Record='13',At='2026-01-02T18:40:05Z',Object='example.exe')
    fact=dict(ID='thread',Source='Sysmon 8 · №14',Class='evtx',Axis='thread',Object='example.exe',Start='2026-01-02T18:40:06Z',End='2026-01-02T18:40:06Z',Action='observed')
    sample['Evidence']=[dict(Rule='context',History=[launch]+chain,Facts=[fact],Run=12,Tag='cleanup',Time=chain[-1]['At'],Source='USN + Sysmon',Title='Создание, переименование и удаление',Fact='Совпали имена и время. Общий идентификатор отсутствует.',Alternative='Возможна замена при обновлении.')]
    p.set_input_files('#open',dict(name='events.json',mimeType='application/json',buffer=json.dumps(sample).encode()))
    p.wait_for_selector('.banner');click('page:find')
    p.set_viewport_size(dict(width=1440,height=1000))
    assert 'Удаление подтверждено' in p.inner_text('.casePanel')
    assert '18:40:05' in p.inner_text('.casePanel') or 'запуск' in p.inner_text('.casePanel').lower()
    p.locator('.reviewRow').click(button='right');click('inspectHistory:0')
    assert p.locator('.track button').count()==6
    assert p.locator('.traceEvent').count()==6
    click('utc');shot('nova-history')
    for i in [0,2,3,4,5,1]:
        click('jumpEvent:'+str(i))
        assert p.locator('#event-'+str(i)+'[open]').count()==1
    click('raw:1');assert '9007199254740993' in p.inner_text('pre');click('close')
    click('filterMenu');p.check('input[value="renamed"]');p.check('input[value="deleted"]');click('applyFilters')
    assert p.locator('.reviewRow').count()==1
    big=json.load(open(tmp+'/report.json'));big['ID']='4444444444444444'
    big['Evidence']=[dict(big['Evidence'][0],Title='Объект '+str(i)) for i in range(500)]
    p.set_input_files('#open',dict(name='large.json',mimeType='application/json',buffer=json.dumps(big).encode()))
    p.wait_for_selector('.banner');click('page:find')
    assert 0<p.locator('.reviewRow').count()<30
    p.locator('#reviewList').evaluate('el=>el.scrollTop=el.scrollHeight')
    p.wait_for_selector('[data-a="item:499"]');click('item:499')
    assert 'Объект 499' in p.inner_text('.casePanel')
    click('expand');assert p.locator('#reviewList').is_hidden();p.keyboard.press('Escape')
    p.select_option('#work','1');assert p.locator('#work').input_value()=='1'
    click('filterMenu');p.check('input[value="renamed"]');p.check('input[value="deleted"]');click('applyFilters')
    assert 'Подходящих находок нет' in p.inner_text('#desk')
    click('page:find')
    p.set_input_files('#open',dict(name='bad.json',mimeType='application/json',buffer=b'{"ID":"x","ID":"x"}'));p.wait_for_selector('#toast')
   assert not errors,errors
   print('PASS',admin)
  finally:
   if 'p' in locals():p.close()
   proc.stdin.close();proc.wait()
 b.close()
