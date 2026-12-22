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
   p.on('pageerror',lambda e:errors.append(str(e)))
   p.goto(url)
   def click(a):p.locator('[data-a="'+a+'"]').first.click()
   def fits():
    assert p.evaluate("document.documentElement.scrollWidth <= innerWidth"),p.viewport_size
   def shot(name):
    p.wait_for_timeout(400);p.screenshot(path='/tmp/'+name+'.png')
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
    click('home');click('game');p.select_option('#days','1');p.check('#agree');click('start');p.wait_for_selector('#arc');expect(p.locator('#pct')).to_have_text("50%");shot('nova-scan');click('logs');p.wait_for_selector('#liveLog');click('close');click('stop');click('cancel')
    p.wait_for_selector('.summary');assert 'остановлена' in p.inner_text('h1')
   else:
    p.set_input_files('#open',tmp+'/report.json');p.wait_for_selector('#desk')
    shot('nova-admin');click('review');shot('nova-find')
    click('tab:1');click('note');p.fill('textarea','заметка');click('store');assert p.locator('.note').inner_text().endswith('заметка');click('mark');click('related')
    assert 'Вся хронология' in p.inner_text('#desk') and 'module.dll' in p.inner_text('#desk') and 'lab.dll' not in p.inner_text('#desk')
    click('unfocus');assert 'заметка' in p.inner_text('#desk')
    click('next');assert 'lab.dll' in p.locator('.split .panel').inner_text();click('page:list');click('scope:miss');click('scope:ok');click('scope:all')
    click('page:find');click('filter:all')
    if p.locator('[data-a="next"]').count():click('next')
    click('page:dll');p.wait_for_selector('#atlas');fits();shot('nova-dll')
    assert p.locator('.dllrow').count()==3
    p.fill('#dllQuery','lab');assert p.locator('.dllrow').count()==2
    click('dllFilter:1');assert p.locator('.dllrow').count()==1
    click('node:3');assert 'Загрузка игрового модуля' in p.inner_text('.inspector')
    click('zoom:1');assert '125%' in p.inner_text('[data-a="zoom:0"]')
    click('zoom:1')
    box=p.locator('#viewport').bounding_box()
    x,y=box['x']+box['width']/2,box['y']+12
    before=p.locator('#viewport').evaluate('e=>e.scrollLeft')
    p.mouse.move(x,y);p.mouse.down();p.mouse.move(x-40,y,steps=4);p.mouse.up()
    assert p.locator('#viewport').evaluate('e=>e.scrollLeft')>before
    click('zoom:0');click('node:2');click('node:1');click('node:0')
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
    p.emulate_media(reduced_motion='no-preference')
    p.evaluate('''async content=>{const dt=new DataTransfer();dt.items.add(new File([content],"report.json",{type:"application/json"}));document.dispatchEvent(new DragEvent("drop",{dataTransfer:dt}))}''',open(tmp+'/report.json').read())
    p.wait_for_selector('.banner');click('review');assert 'заметка' in p.inner_text('#desk')
    for key in ['home','find','dll','time','apps','trash','shield','chip','list','history']:
     click('page:'+key);fits()
    click('page:find')
    for w,h in [(390,844),(1440,900),(1920,1080),(2560,1440),(900,720),(1366,768)]:
     p.set_viewport_size(dict(width=w,height=h));fits()
     click('page:dll');fits();click('page:trash');fits();click('page:find')
    p.fill('#search','lab');p.wait_for_timeout(230);assert 'lab.dll' in p.inner_text('#desk')
    click('page:find');click('filter:reg')
    click('settings');p.check('#lite');p.check('#motion');click('close')
    assert p.locator('body.lite.reduce').count()==1
    previous=json.load(open(tmp+'/report.json'));previous['ID']='1111111111111111'
    previous['Build']='1.1.0'
    p.set_input_files('#open',dict(name='compatible.json',mimeType='application/json',buffer=json.dumps(previous).encode()))
    p.wait_for_selector('.banner');click('page:trash');assert 'Исчезло 1' in p.inner_text('#desk')
    previous['Build']='1.0.0';previous['ID']='2222222222222222'
    previous['Registry'].pop('Changes',None);previous['Modules']=[]
    p.set_input_files('#open',dict(name='legacy.json',mimeType='application/json',buffer=json.dumps(previous).encode()))
    p.wait_for_selector('.banner');click('page:history');click('diff:1')
    assert 'нет сравнения реестра' in p.inner_text('dialog')
    click('close');click('page:trash');assert 'Нет сопоставимых' in p.inner_text('#desk')
    click('page:dll');assert 'В отчёте нет снимков' in p.inner_text('#desk')
    p.set_input_files('#open',dict(name='bad.json',mimeType='application/json',buffer=b'{"ID":"x","ID":"x"}'));p.wait_for_selector('#toast')
   assert not errors,errors
   print('PASS',admin)
  finally:
   if 'p' in locals():p.close()
   proc.stdin.close();proc.wait()
 b.close()
