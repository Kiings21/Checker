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
    click('page:shield');click('gameRun:0')
    p.emulate_media(reduced_motion='reduce')
    assert p.locator('#desk').evaluate("e=>getComputedStyle(e).animationName")=='none'
    p.emulate_media(reduced_motion='no-preference')
    p.evaluate('''async content=>{const dt=new DataTransfer();dt.items.add(new File([content],"report.json",{type:"application/json"}));document.dispatchEvent(new DragEvent("drop",{dataTransfer:dt}))}''',open(tmp+'/report.json').read())
    p.wait_for_selector('.banner');click('review');assert 'заметка' in p.inner_text('#desk')
    for key in ['home','find','time','apps','trash','shield','chip','list','history']:
     click('page:'+key);fits()
    click('page:find')
    for w,h in [(390,844),(1440,900),(1920,1080),(2560,1440),(900,720),(1366,768)]:
     p.set_viewport_size(dict(width=w,height=h));fits()
    p.fill('#search','lab');p.wait_for_timeout(230);assert 'lab.dll' in p.inner_text('#desk')
    p.set_input_files('#open',dict(name='bad.json',mimeType='application/json',buffer=b'{"ID":"x","ID":"x"}'));p.wait_for_selector('#toast')
   assert not errors,errors
   print('PASS',admin)
  finally:
   if 'p' in locals():p.close()
   proc.stdin.close();proc.wait()
 b.close()
