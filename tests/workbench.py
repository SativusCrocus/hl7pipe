from playwright.sync_api import sync_playwright
from pathlib import Path
import json
with sync_playwright() as pw:
 b=pw.chromium.launch(channel='chrome')
 p=b.new_page()
 p.set_default_timeout(6000)
 errors=[]
 p.on('pageerror',lambda e: errors.append(str(e)))
 p.on('request',lambda r: errors.append(r.url) if r.url.startswith('http') else None)
 p.goto(Path('web/index.html').resolve().as_uri())
 for width in [1440,390,320]:
  p.set_viewport_size({'width':width,'height':900})
  print(width,p.evaluate('document.body.scrollWidth'),p.inner_text('#status'))
  assert p.evaluate('document.body.scrollWidth')==width
 p.locator("#segments button").nth(1).click()
 assert p.locator("#input").evaluate("e=>e.value.slice(e.selectionStart,e.selectionEnd)").startswith("PID")
 assert p.locator("#resources button").all_text_contents()==["Claim","Patient","Coverage"]
 p.locator("#resources button").last.click()
 assert p.locator("#output").evaluate("e=>e.scrollTop")>0
 for s in ['pas','lab_corr','adt_a01','test_trap']:
  p.select_option('#sample',s)
  print(s,p.inner_text('#result'))
  json.loads(p.text_content('#output'))
  p.click('#ack')
  assert ('MSA|AR' if s=='test_trap' else 'MSA|AA') in p.inner_text('#output')
  p.click('#bundle')
 # The page ships a decorative stack diagram; user data must not add images.
 image_count=p.locator('img').count()
 p.fill('#input',p.input_value('#input').replace('MSG-TEST-TRAP-99','<img src=x>'))
 assert p.locator('img').count()==image_count
 p.fill('#input','bad')
 assert p.is_disabled('#save') and not p.inner_text('#result')
 p.click('#migration')
 p.click('#clear')
 p.set_input_files('#file','fixtures/sample_mirth_channel.xml')
 p.wait_for_function("document.querySelector('#info').textContent.includes('Midtown RIS')")
 with p.expect_download() as d:p.click('#save')
 print(d.value.suggested_filename)
 p.fill('#input','<invalid/>')
 assert p.is_disabled('#copy')
 p.click('#theme')
 p.click('#work')
 p.click('#reload')
 print(errors)
 assert not errors
