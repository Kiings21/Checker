"""Integration with real loopback handler and SQLite fixture, Linux only."""
import os,subprocess,re,json,time
from playwright.sync_api import sync_playwright
env=dict(os.environ,NOVA_UI_TEST='1')
import tempfile
tmp=tempfile.TemporaryDirectory()
binpath=tmp.name+'/harness'
subprocess.run(['go','test','-buildvcs=false','-c','-o',binpath],check=True)
proc=subprocess.Popen([binpath,'-test.run','^TestUIHarness$','-test.v'],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
try:
 for line in proc.stdout:
  if line.startswith('TESTURL '):
   url=line.split()[1];break
 else:raise RuntimeError('harness')
 with sync_playwright() as pw:
  b=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM','/usr/bin/chromium'),args=['--no-sandbox'])
  p=b.new_page(accept_downloads=True)
  errors=[]
  p.on('pageerror',lambda e:errors.append(str(e)))
  p.goto(url)
  def click(a):p.locator('[data-a="'+a+'"]').first.click(timeout=5000)
  def fits():
   assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
  p.wait_for_selector('#start')
  assert '#' not in p.url
  p.reload();p.wait_for_selector('#start',timeout=5000)
  assert '#' not in p.url
  print('PASS: authenticated tab reload without URL fragment')
  for w,h in [(1920,1080),(2560,1440),(3840,2160),(900,720),(1366,768),(1220,820)]:
   p.set_viewport_size(dict(width=w,height=h));p.wait_for_timeout(300)
   fits()
   if w==1220:p.screenshot(path='../../v3-home.png')
   print('layout',w,h,'document height',p.evaluate('document.documentElement.scrollHeight'))
  assert p.locator('#start').is_disabled()
  assert p.evaluate("getComputedStyle(document.querySelector('.orb')).animationName")=='orbit'
  p.emulate_media(reduced_motion='reduce')
  assert p.evaluate("getComputedStyle(document.querySelector('.orb')).animationName")=='none'
  p.emulate_media(reduced_motion='no-preference')
  print('PASS: CSS animation and reduced motion')
  click('mode-web');p.check('#save');p.check('#consent');click('start')
  p.wait_for_selector('[data-a=export]',timeout=6000);fits()
  p.reload();p.wait_for_selector('[data-a=export]',timeout=5000)
  assert 'Проверка браузеров' in p.inner_text('article')
  print('PASS: report after tab reload')
  p.screenshot(path='../../v3-report.png')
  with p.expect_download() as job:click('export')
  r=json.loads(job.value.path().read_bytes())
  assert len(r['Evidence'])==2 and r['Complete'] and r['Status'].startswith('Средняя')
  assert 'private' not in str(r)
  click('history');click('past-0');click('home');click('mode-dma');p.check('#consent');click('start')
  p.wait_for_selector('[data-a=export]');assert 'неполная' in p.inner_text('article')
  assert 'Вердикт не вынесен' in p.inner_text('article') and 'Средняя подозрительность' not in p.inner_text('article')
  click('home');p.set_input_files('#firmware',dict(name='test.bin',mimeType='application/octet-stream',buffer=b'labonly'))
  p.check('#consent');click('start');p.wait_for_selector('[data-a=export]')
  assert 'Признаки не обнаружены' in p.inner_text('article')
  with p.expect_download() as job:click('export')
  import hashlib
  rr=json.loads(job.value.path().read_bytes())
  assert rr['FirmwareHash']==hashlib.sha256(b'labonly').hexdigest() and rr['Complete']
  print('PASS: incomplete without suspicion, clean DMA with optional gaps, local firmware digest')
  click('home');click('mode-game')
  assert not p.is_checked('#cross') and not p.is_checked('#deep')
  p.check('#deep');p.check('#cross');p.check('#analyze');p.check('#archives');p.check('#journal')
  p.locator('.extras summary').click()
  p.set_input_files('#inputs',dict(name='fixture.py',mimeType='text/plain',buffer=b'lab cv2. sendinput GTA5.exe SECRETMARK'))
  p.check('#consent');click('day-30')
  assert p.locator('#start').is_disabled() and p.is_checked('#analyze')
  p.check('#consent');click('start')
  p.wait_for_selector('.sessionRow',state='attached',timeout=5000)
  p.wait_for_selector('#caseSearch',timeout=4000)
  p.fill('#caseSearch','absent');assert p.locator('#noMatch').is_visible()
  p.fill('#caseSearch','fixture');assert p.locator('#dossiers summary').first.is_visible()
  p.locator('#dossiers summary').first.click()
  with p.expect_download() as job:click('export')
  cr=json.loads(job.value.path().read_bytes())
  assert len(cr['Runs'])==1 and cr['Cases'][0]['Name']=='fixture.py' and 'SECRETMARK' not in str(cr)
  print('PASS: selected script privacy, scope changes, investigation search, runs and JSON')
  p.wait_for_timeout(360);p.screenshot(path='../../v3-cases.png',full_page=True)
  p.get_by_text('За 30 минут до игры',exact=False).first.click()
  p.get_by_text('События игрового процесса',exact=False).first.click()
  assert 'lab.exe' in p.inner_text('article') and 'lab.dll' in p.inner_text('article')
  fits()
  p.screenshot(path='../../v3-session.png')
  print('PASS: consent flags, game start, launch and module timeline')
  click('home');click('v-1');p.check('#consent');click('start');p.wait_for_selector('[data-a=cancel]');p.reload()
  p.wait_for_selector('[data-a=cancel]',timeout=5000);click('cancel')
  p.wait_for_selector('[data-a=export]');assert 'отменена' in p.inner_text('article')
  click('home');p.check('#consent');click('start');click('finish')
  p.wait_for_selector('[data-a=export]');click('rules');click('update')
  assert p.locator('#toast').is_visible()
  key=tmp.name+'/key'; bundle=tmp.name+'/rules.nova'; src=tmp.name+'/rules.json'
  with open(src,'w') as f:json.dump(dict(Domains=['example.org'],Version=2,Expires='2098-01-01T00:00:00Z'),f)
  cli=['go','run','-buildvcs=false','./cmd/rules']
  fp=subprocess.check_output(cli+['keygen',key],text=True).split()[-1]
  subprocess.run(cli+['sign',key,src,bundle],check=True)
  p.set_input_files('#pack',bundle);p.fill('#key',fp);click('update')
  p.wait_for_selector('text=Версия 2',timeout=4000)
  assert 'example.org' in p.inner_text('article')
  print('PASS: CLI generated key, signed package and UI installed v2')
  p.on('dialog',lambda dialog:dialog.accept());click('history');click('clear')
  p.wait_for_selector('text=Сохранённых отчётов пока нет')
  assert not errors,errors
  print('PASS: consent, SQLite, export, history, incomplete DMA, cancel, finish, rejected update, clear, no JS errors')
  b.close()
finally:
 proc.communicate(input='\n',timeout=10)
