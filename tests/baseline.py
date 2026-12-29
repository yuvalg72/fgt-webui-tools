# These tests use the original 0.2.6 bookmarklet in an offline browser fixture.
from pathlib import Path
import base64, hashlib, os, shutil
from playwright.sync_api import sync_playwright
import urllib.parse as url

root = Path(__file__).resolve().parents[1]
raw = (root/'tests'/'fixtures'/'FG-Magic-0.2.6.txt').read_text()
bookmark = url.unquote(raw)
assert hashlib.sha256(raw.encode()).hexdigest()=='a32c030cac53883740f42708fa958535c0e165e149c6fe0a08cf5721f4390005'
assert hashlib.sha256(bookmark.encode()).hexdigest()=='c7916c389c58cfd253bc1b6ed848f62647b9391a5b6a053adfc257c2356b5b2e'

def setup(browser, runtime='static/runtime.js',nav=True, ng=True,api='normal',github='ok',css=200,csp=False,version='v7.6.0',fault=None):
 page=browser.new_page()
 errors=[]
 network=[]
 policy=[dict(srcintf=[dict(name='port1')],dstintf=[dict(name='port2')],srcaddr=[],dstaddr=[],service=[],name='lab',action='accept',status='enable')]
 tunnels=[dict(name='tun1',connection_count=1,proxyid=[dict(status='up',p2name="selector1",p2serial=1,proxy_src=[],proxy_dst=[])]),dict(name='tun2',connection_count=0,proxyid=[]),dict(name='tun3',proxyid=[])]
 ipv6=[dict(policyid=777,intf="any",status="enable",srcaddr=[],dstaddr=[],service=[],action='deny',schedule='always',comments='LAB-V6',**{'ha-mgmt-intf-only':'disable'})]
 ipv4=[{**ipv6[0],'policyid':123,'comments':'LAB-V4'}]
 body={'monitor/system/status':dict(hostname='LAB'),'monitor/system/ntp/status':[],'monitor/system/time':dict(time=1700000000),'cmdb/system/ntp':{'server-mode':'disable'},'cmdb/firewall/local-in-policy':ipv4 if fault=='mixed' else [],'cmdb/firewall/local-in-policy6':ipv6 if fault in ['mixed','v6'] else [],'monitor/firewall/local-in':{},'cmdb/firewall/policy':policy,'monitor/system/available-interfaces':[dict(name='port1',icon='iface')]+([] if fault=='missingIface' else [dict(name='port2',icon='iface')]),'monitor/vpn/ipsec':tunnels}
 html='<!DOCTYPE html><html><head>'+ (('<script src="/'+runtime+'"></script>') if runtime else '')+'</head><body><nav>'+('<nu-nav-entry><a class="menu-label">Menu</a></nu-nav-entry>' if nav else '')+'</nav><main>'+('<section id="ng1-app"></section>' if ng else '')+'<section id="other" style="color:red">Other</section></main></body></html>'
 def fake(route):
  req=route.request
  uri=url.urlsplit(req.url)
  path=uri.path
  network.append(req.method+' '+path)
  if req.method!='GET':return route.abort()
  if uri.hostname=='api.github.com':
   if github=='fail':return route.abort()
   return route.fulfill(status=200,headers={'Access-Control-Allow-Origin':'*'},json=[])
  if uri.hostname!='lab.test':return route.abort()
  if path=='/':return route.fulfill(status=200,headers={'Content-Security-Policy':"script-src 'self'"} if csp else {},content_type='text/html',body=html)
  if path.endswith('.js'):return route.fulfill(status=200,content_type='application/javascript',body='')
  if path.endswith('.css'):return route.fulfill(status=css,content_type='text/css',body='')
  if path=='/api/v2/monitor/system/status':
   if api=='html':return route.fulfill(status=200,content_type='text/html',body='<html>Login</html>')
   if api=='missing':return route.fulfill(status=403,json=dict(status='error'))
   if api=='nohost':return route.fulfill(status=200,json=dict(results={}))
  if path.startswith('/api/v2/') and path[8:] in body:
   obj=body[path[8:]]
   return route.fulfill(status=200,json=dict(results=obj,size=len(obj),version=version))
  return route.abort()
 page.on('pageerror',lambda e: errors.append(str(e)[:115]))
 page.on('console',lambda c:errors.append(c.text[:75]) if 'Content Security Policy' in c.text else None)
 page.route("**/*",fake)
 page.add_init_script('''window.sockets=[];window.sent=[];window.WebSocket=class extends EventTarget{
 constructor(u){super();this.url=u; this.readyState=1;this.bufferedAmount=0;sockets.push(this)}
 send(cmd){sent.push(cmd)}
 recv(d){this.dispatchEvent(new MessageEvent('message',{data: typeof d==='string'?new TextEncoder().encode(d).buffer:d}))}
 }''')
 page.goto('https://lab.test/')
 return page,errors,network

v=(root/'fgt_webui_tools_v0.2.6.js').read_text()
assert len(v.splitlines())==1964 and raw.count('%60')==9 and raw.replace('%60',chr(96))==bookmark
assert v.count('document.createElement("script")')==2
expected=["4mJNT2bMXxcc1GCJaxBmMPdmah5ji0Ldnd79DKd1hoM=","YmCBQRDlGC8pVuO9JXQpVI2dvyqbZqY3GbJs+frJZqc="]
print("SOURCE PASS")
with sync_playwright() as t:
 b=t.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH') or shutil.which('chromium'))
 for label,opts in [('blocked',{}), ('missing hostname',{'api':'nohost'}),('missing results',{'api':'missing'}), ('runtime',{'runtime':None}), ('nav',{'nav':False}), ('content',{'ng':False}),('v6',{'fault':'v6'}),('ipv4 & ipv6',{'fault':'mixed'}),('IPsec',{}),('policies',{'fault':'missingIface'}), ('repeat',{}), ('reordered',{})]:
  page,err,traffic=setup(b,**opts)
  page.set_default_timeout(1600)
  if label=='blocked':
   page.evaluate("""()=>{let m=document.createElement('meta');m.httpEquiv='Content-Security-Policy';m.content="script-src 'self' fos-cdn.fortinet.com";document.head.appendChild(m)}""")
  try:page.evaluate(bookmark[11:])
  except Exception as e:err.append(str(e))
  n=page.locator('#custom-menu li').count()
  assert n==(0 if label in ['blocked','runtime','nav','missing results'] else 6)
  if label=='blocked':
   hashes=[base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() for s in page.evaluate("[...document.scripts].filter(s=>!s.src).map(s=>s.textContent)")]
   assert hashes==expected and any('1:28094' in e and 'Prism is not defined' in e for e in err)
   assert not any('legacy-main' in t for t in traffic) and not page.evaluate("sockets.length")
  if label in ['content','v6','ipv4 & ipv6','IPsec','policies','reordered']:
   page.locator('#custom-menu li').nth({'IPsec':5,'content':0,'policies':4,'reordered':0}.get(label,2)).evaluate("n=>n.click()")
   if label in ('v6','ipv4 & ipv6'):page.locator('#clip').wait_for(state='attached')
   elif label=='IPsec':page.locator('#ipsec').wait_for(state='attached')
   elif label in ('policies','content'):page.wait_for_timeout(350)
  if label=='v6':assert 'LAB-V6' not in page.locator('#clip').inner_text()
  if label=='ipv4 & ipv6':assert 'LAB-V6' in page.locator('#clip table').first.inner_text()
  if label=='IPsec':
   assert 'Up' in page.locator('#ipsec table tr').nth(2).inner_text() and 'tun3' not in page.locator('#ipsec').inner_text()
  if label=='policies':assert "icon" in str(err)
  if label=='content':assert "parentElement" in str(err)
  if label=='repeat':
   page.evaluate(bookmark[11:])
   assert page.locator('#showP1ConfigModal').count()==2
  if label=='reordered':
   page.evaluate("""()=>{const cmds=document.querySelectorAll('#system-info-command-list li');cmds[0].click();cmds[1].click();sockets[0].recv('get system status\\u0000Version: lab\\r\\nLAB # ')}""")
   assert page.locator('table').get_attribute('data-command')=='get system global'
  print('REPRODUCED',label,n, str(err)[:58],flush=True)
  page.close()
 b.close()
