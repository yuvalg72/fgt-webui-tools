"""Browser-only fixtures. Never contact a device or a real external service."""
import argparse, os, json, sys, shutil, re
from pathlib import Path
from urllib.parse import urlsplit, unquote, parse_qs
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
FGM_VERSION = json.loads((root / 'package.json').read_text())['version']
url = (root / f'dist/FG-Magic-{FGM_VERSION}.txt').read_text()
assert url.startswith('javascript:') and '\n' not in url
body = unquote(url[11:])
strict = "script-src 'self' fos-cdn.fortinet.com"
launch = {'headless':True}
if os.getenv('CHROMIUM_PATH') or shutil.which('chromium'):
    launch['executable_path']=os.getenv('CHROMIUM_PATH') or shutil.which('chromium')
capture = os.getenv('FGM_SCREENSHOTS')
system = ['get system status','get system global','get system settings']
arp = ['get system arp','diag ip arp list']
ntp = ['show system ntp','diag sys ntp status','diag sys dayst-info']
crypto = ['get vpn ipsec stats crypto']
branch = ['show vpn ipsec phase1-interface Branch','get vpn ike gateway Branch',
          'get vpn ipsec tunnel name Branch','show vpn ipsec phase2-interface Office']

sessions = (root/'tests/fixtures/sessions.txt').read_text()

prompt_cases = ['prompt-off', 'prompt-default', 'prompt-multi', 'prompt-split',
                'prompt-missing', 'prompt-different', 'prompt-root']

def automatic(page,expected):
    expect(page.get_by_role('button',name='Run',exact=True)).to_have_count(0)
    expect(page.locator('.content .cmd .good')).to_have_count(len(expected))
    assert page.evaluate('wsLab.at(-1).sent')==expected

def credits(page,desktop=True):
    stamp = page.locator('aside .stamp')
    expect(stamp).to_have_text(f'FG-Magic / {FGM_VERSION}')
    box = stamp.bounding_box()
    links = page.locator('aside a')
    expect(links).to_have_count(3)
    items = [('yuvalg72','yuvalg72/fgt-webui-tools'), ('fwsec','fwsec/fgt-webui-tools'),
             ('GPLv3','fwsec/fgt-webui-tools/blob/main/LICENSE')]
    expect(links.first).to_contain_text('Fork by')
    for i,(label,path) in enumerate(items):
        a=links.nth(i)
        expect(a).to_be_in_viewport()
        expect(a).to_contain_text(label)
        assert a.get_attribute('href')=='https://github.com/'+path
        assert a.get_attribute('target')=='_blank' and 'noreferrer' in a.get_attribute('rel')
        if desktop:
            rect=a.bounding_box()
            assert rect['y']>=box['y']+box['height'] and rect['x']<page.locator('.work').bounding_box()['x']
            if i==0:box=rect
    if desktop:assert links.first.evaluate('e=>parseFloat(getComputedStyle(e).fontSize)')>links.last.evaluate('e=>parseFloat(getComputedStyle(e).fontSize)')
def until(page,expression):
    # wait_for_function polls with eval, which the strict page policy blocks.
    for _ in range(100):
        if page.evaluate(expression):return
        page.wait_for_timeout(20)
    raise AssertionError('Timed out: '+expression)
def shot(page,name):
    if capture:
        Path(capture).mkdir(parents=True,exist_ok=True)
        page.screenshot(path=str(Path(capture)/(name+'.png')))

# Every page and response here is synthetic. The browser never reaches a real host.
unrelated = ['plain','title-only','path-only','other-appliance','login','login-form','vpn-portal','cookie-only','foreign-api']
rejected = ['missing','html','status403','status401','status404','not-fortigate','generic-json',
            'network-error','pagehide','scope-changed','login-during-start']
accepted = ['observed-api','double-launch','vm-serial']

def launch_check(browser,case):
    page=browser.new_page()
    page.set_default_timeout(3500)
    errors=[]
    page.on('pageerror',lambda error:errors.append(str(error)))
    page.on('dialog',lambda d:(errors.append('dialog'),d.dismiss()))
    title='FortiGate - Lab'
    path='/ng/system'
    form=''
    if case in ('plain','path-only','cookie-only','foreign-api','observed-api'):title='Example'
    if case in ('plain','title-only','cookie-only','foreign-api'):path='/article'
    if case=='other-appliance':title='Switch management'
    if case=='login':path='/login'
    if case=='vpn-portal':path='/remote/login'
    if case=='login-form':form='<form action="/logincheck"><input type="password"></form>'
    def serve(route):
        req=route.request
        if req.resource_type=='document':
            return route.fulfill(content_type='text/html',headers={'Content-Security-Policy':strict},
                  body=f'<!DOCTYPE html><title>{title}</title><body>{form}<button>Original</button></body>')
        if req.url.endswith('/api/v2/cmdb/system/interface'):
            return route.fulfill(json={},headers={'Access-Control-Allow-Origin':'*'})
        if req.url.endswith('/favicon.ico'):return route.fulfill(status=204)
        errors.append('Unexpected resource')
        return route.abort()
    page.route('**/*',serve)
    page.goto('https://lab.invalid:8443'+path)
    if case in ('foreign-api','observed-api'):
        prefix='https://other.invalid' if case=='foreign-api' else ''
        page.evaluate("url=>fetch(url).then(r=>r.json())",prefix+'/api/v2/cmdb/system/interface')
        page.wait_for_function("performance.getEntriesByType('resource').some(e=>e.name.includes('/api/v2/cmdb/system/interface'))")
    if case=='cookie-only':page.evaluate("document.cookie='ccsrftoken=sample'")
    page.evaluate("""() => {
        document.querySelector('button').focus();
        window.lab={calls:[],sockets:0,changes:0};
        new MutationObserver(ms=>lab.changes+=ms.length).observe(document,{subtree:true,childList:true,attributes:true});
        window.fetch=(url,opts)=>{
          lab.calls.push([String(url),opts.method||'GET',opts.mode,opts.redirect]);
          return new Promise((ok,fail)=>{lab.reply=ok;lab.fail=fail});
        };
        window.WebSocket=class extends EventTarget {constructor(){super();lab.sockets++;this.readyState=0}};
    }""")
    page.evaluate(body)
    if case=='double-launch':page.evaluate(body)
    state=lambda:page.evaluate("""() => [lab.changes,lab.sockets,!!document.querySelector('#fg-magic-tools-v030'),
                                      document.activeElement.textContent==='Original']""")
    assert state()==[0,0,False,True],case
    calls=page.evaluate("lab.calls")
    if case in unrelated:
        assert calls==[],(case,calls)
    else:
        assert calls==[['https://lab.invalid:8443/api/v2/monitor/system/status','GET','same-origin','error']],(case,calls)
        reply=dict(version='v7.6.9',status='success',results=dict(model_name='FortiGate-VM64',hostname='LAB'))
        if case=='missing':reply['results']=None
        if case=='generic-json':reply['results']={'hostname':'LAB'}
        if case=='not-fortigate':reply['results']['model_name']='FortiManager'
        if case=='vm-serial':
            reply['serial']='FGVM000000000000'
            del reply['results']['model_name']
        if case=='pagehide':page.evaluate("window.dispatchEvent(new Event('pagehide'))")
        if case=='scope-changed':page.evaluate("history.replaceState(null,'','?vdom=other')")
        if case=='login-during-start':page.evaluate("history.replaceState(null,'','/login')")
        if case=='network-error':page.evaluate("lab.fail(new TypeError('connection failed'))")
        else:
            code=int(case[-3:]) if case.startswith('status') else 200
            data='<html>Login</html>' if case=='html' else json.dumps(reply)
            page.evaluate("([s,code])=>lab.reply(new Response(s,{status:code}))",[data,code])
        until(page,"!document[Symbol.for('fg-magic-tools-v030')]")
    if case in accepted:
        expect(page.locator('nav .page')).to_have_count(7)
        assert page.evaluate('lab.sockets')==1 and page.evaluate('lab.calls')==calls
    else:
        assert state()==[0,0,False,True],case
    assert not errors,errors
    page.close()
    print('PASS launch',case,flush=True)

class Lab:
    def __init__(self,browser,version='v7.6.9',build=3752,mode='normal',width=1340):
        self.version,self.build,self.mode=version,build,mode
        self.calls,self.writes,self.errors=[],[],[]
        self.selector='up'
        self.connections=1
        p=self.page=browser.new_page(viewport={'width':width,'height':850})
        p.set_default_timeout(3500)
        p.on('pageerror',lambda err:self.errors.append(str(err)))
        p.on('console',lambda msg:self.errors.append(msg.text) if 'violates' in msg.text else None)
        p.route('**/*',self.route)
        p.add_init_script('window.mode='+json.dumps(mode))
        suffix=' (blue)'
        if mode in prompt_cases:
            suffix={'prompt-different':' (other)','prompt-root':' (root)'}.get(mode,'')
        p.add_init_script('window.labSessions='+json.dumps(sessions))
        p.add_init_script('window.labPrompt='+json.dumps('TEST'+suffix+' # '))
        p.add_init_script("""window.wsLab=[];
        window.WebSocket=class extends EventTarget{
         constructor(url){super();this.readyState=0;this.url=url;this.sent=[];wsLab.push(this);
           setTimeout(()=>{if(this.readyState===3)return;
             if(window.mode==='ws-denied'){this.dispatchEvent(new Event('error'));return}
             this.readyState=1;this.dispatchEvent(new Event('open'));this.emit(window.labPrompt)},6)}
         emit(data){this.dispatchEvent(new MessageEvent('message',{data}))}
         send(item){let cmd=item.trim();this.sent.push(cmd);let data='Version: FortiOS test\\nSystem time: 10:35:00';
           if(cmd==='get system status' && window.mode==='prompt-off')data+='\\nVirtual domain configuration: disable';
           if(cmd==='get system global' && window.mode==='prompt-split')data+='\\nvdom-mode : split-vdom';
           if(window.mode==='slow-abort' && cmd==='get system status')return;
           if(window.mode==='close-details' && cmd.includes('phase1-interface Branch'))return;
           if(window.mode==='command-denied' && cmd==='get system global')data='Permission denied\\nCommand fail. Return code -37';
           if(cmd.includes('arp'))data='192.0.2.5 5 00:01:04:05:06:07 wan1';
           if(cmd.includes('ntp'))data='set server-mode enable';
           if(cmd.includes('phase1-interface'))data='config vpn ipsec phase1-interface\\n    edit '+cmd.split(' ').at(-1)+'\\n    next\\nend';
           if(cmd.includes('ike gateway'))data='name: '+cmd.split(' ').at(-1)+'\\nstatus: established';
           if(cmd.includes('phase2'))data='set phase1name Branch\\nset psksecret ENC hidden';
           if(cmd==='get router info bgp summary')data='BGP router identifier 192.0.2.1, local AS number 64500\\nNeighbor        V         AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\\n192.0.2.9       4      64501    1201    1199       12    0    0 02:10:11       14\\n192.0.2.10      4      64502       0       0        0    0    0    never Active';
           if(cmd.startsWith('diagnose sys session filter')){
             data='';
             const [,key,value]=/filter (src|dst) (.+)/.exec(cmd)||[];
             if(key && window.mode!=='tools-denied')this.filter=[key==='src'?'source ip':'dest ip',value];
             if(cmd==='diagnose sys session filter')data='session filter:\\n\\tvd: any\\n\\tsource ip: any\\n'.replace('\\tsource ip: any\\n',this.filter?'\\t'+this.filter[0]+': '+this.filter[1]+'-'+this.filter[1]+'\\n':'\\tsource ip: any\\n');
           }
           if(window.mode==='tools-rejected' && cmd.includes('filter dst'))data='Command fail. Return code -37';
           if(cmd==='diagnose sys session list')data=window.labSessions;
           if(cmd.startsWith('execute traceroute'))return;
           if(cmd.includes('crypto'))data='sha384: 20 40';
           setTimeout(()=>{this.emit(new TextEncoder().encode(cmd+'\\0'+data+'\\r\\nTE').buffer);
             this.emit(new Blob([window.labPrompt.slice(2)]));},14)}
         close(){this.readyState=3;this.dispatchEvent(new Event('close'))}
        }""")
        p.goto('https://lab.invalid:10443/ng/system'+('' if mode=='auto-vdom' or mode in prompt_cases else '?vdom=blue'))
        if mode!='no-token':p.context.add_cookies([dict(name='ccsrftoken',value='%22test-value%22',url='https://lab.invalid:10443')])
        self.load()
    def load(self):
        if self.version.startswith('v7.6'):
            self.page.evaluate(body)
        else:
            self.page.evaluate('s=>{ location.href=s; }',url)
        expect(self.page.locator('nav .page')).to_have_count(7)
    def route(self,route):
        u=urlsplit(route.request.url)
        assert u.hostname=='lab.invalid',u.hostname
        if u.path=='/ng/system':
            old='<nu-nav-entry></nu-nav-entry><div id="ng1-app"></div>' if self.version.startswith('v7.2') else ''
            return route.fulfill(status=200,headers={'Content-Security-Policy':strict} if self.version.startswith('v7.6') else {},
                    content_type='text/html',body='<!doctype html><title>FortiGate - Lab</title><body><h1 style="color:navy">FortiGate test</h1>'+old+'</body>')
        if u.path=='/favicon.ico':return route.fulfill(status=204)
        assert u.path.startswith('/api/v2/'),u.path
        path=u.path[8:]
        q=parse_qs(u.query)
        scope=q.get('vdom',[''])[0]
        self.calls.append((route.request.method,path,scope))
        version=self.version
        serial='lab-2' if self.mode=='changed-device' and sum(c[1]=='monitor/system/status' for c in self.calls)>2 else 'lab-1'
        def send(results,**extras):
            payload=dict(status='success',serial=serial,version=version,build=self.build,vdom=scope or 'blue',results=results)
            payload.update(extras)
            return route.fulfill(json=payload)
        if route.request.method=='POST':
            self.writes.append((path,scope,route.request.post_data_json,route.request.headers.get('x-csrftoken')))
            if self.mode=='forbidden':return route.fulfill(status=403,json={'status':'error'})
            if self.mode=='rejected':return route.fulfill(json={'status':'error','http_status':500})
            if path=='monitor/vpn/ike/clear':self.connections=0
            if self.mode=='phase2-rejected' and path.endswith('tunnel_up'):
                return route.fulfill(status=403,json={'status':'error'})
            if self.mode not in ('unchanged','leave-reset'):self.selector='up' if path.endswith('tunnel_up') else 'down'
            return send({})
        if path=='monitor/system/status':
            if self.mode in prompt_cases:
                result={'hostname':'TEST','model_name':'FortiGate'}
                if self.mode in ('prompt-multi','prompt-root'):result['vdom_mode']='multi-vdom'
                return send(result,vdom='blue' if self.mode=='prompt-missing' else 'root')
            return send({'model_name':'FortiGate'} if self.mode=='nohost' else dict(hostname='TEST',model_name='FortiGate',model_number='Lab',opmode='NAT',timezone='UTC'))
        if path.startswith('cmdb/firewall/local-in-policy'):
            v='6' if path.endswith('6') else '4'
            if self.mode=='v6-only' and v=='4':return send([])
            if self.mode=='v6denied' and v=='6':return route.fulfill(status=403,json={'error':-1})
            return send([dict(policyid=int(v),status='enable',intf='wan1',srcaddr=[dict(name='Test IPv'+v)],service=[dict(name='HTTPS')],action='accept',**{'srcaddr-negate':'enable'})])
        if path=='monitor/firewall/local-in':
            return send({'dns':[dict(from_zone=['vpn'],source=[dict(start='192.0.2.1',end='192.0.2.2')],services=[dict(proto_name='udp',dst_port_start=53)],action='drop')]})
        if path=='monitor/system/time':return send({'time':1700000000,'timezone':'UTC'})
        if path=='monitor/system/ntp/status':return send([{'server':'ntp.example','ip':'192.0.2.2','reachable':True,'version':4}])
        if path=='cmdb/system/ntp':return send({'server-mode':'disable','ntpsync':'enable'})
        if path=='cmdb/firewall/policy':
            if self.mode=='wrong':return send([{'name':'wrongdomain'}],vdom='red')
            start=int(q.get('start',['0'])[0])
            row=dict(name='Policy A',policyid=54,status='enable',srcintf=[{'name':'ghost'}],action='accept',comments='<b>literal</b>',custom='second column',psksecret='HUNTER')
            if start:return send([{**row,'name':'Policy B','policyid':56}],limit_reached=False)
            return send([row],limit_reached=True,next_idx=1)
        if path=='monitor/vpn/ipsec':
            if self.mode.startswith('dial-'):
                def session(index,member):
                    return dict(parent='LabHub',name='LabHub_'+str(index),dialup_index=index,type='dynamic',
                        username=member,rgwy='198.51.100.20',rport=41000+index,connection_count=self.connections,
                        incoming_bytes=540000,outgoing_bytes=1230000,
                        proxyid=[dict(p2name='LabData',p2serial=70+index,status=self.selector)])
                rows=[session(0,'Test-A'),session(1,'Test-B'),dict(name='LabHub',type='dynamic',connection_count=2,proxyid=[])]
                if self.mode=='dial-reuse' and sum(c[1]==path for c in self.calls)>1:
                    rows[1]['username']='Replacement'
                return send(rows)
            if self.mode=='badshape':return send({})
            if self.mode=='changed-tunnel' and sum(c[1]=='monitor/vpn/ipsec' for c in self.calls)>1:self.selector='down'
            return send([
                dict(name='Branch',rgwy='192.0.2.7',connection_count=self.connections,incoming_bytes=1250000,outgoing_bytes=5000,creation_time=777,proxyid=[
                    dict(p2name='Office',p2serial=4,status=self.selector,proxy_src=[dict(subnet='10.1.0.0/24')],proxy_dst=[dict(subnet='10.2.0.0/24')])]),
                dict(name='Empty',connection_count=0,proxyid=[]),
                dict(name='Partial',rgwy='192.0.2.9')],vdom=None if self.mode=='novdom' else scope)
        if path=='cmdb/system/interface':
            if self.mode=='tools-denied':return route.fulfill(status=403,json={'status':'error'})
            return send([dict(name='wan1'),dict(name='Branch')])
        raise AssertionError(path)
    def goto(self,name):
        self.page.get_by_role('button',name=name,exact=True).click()
    def done(self):
        assert not self.errors,self.errors
        self.page.close()

def smoke(b,version,build):
    lab=Lab(b,version,build);p=lab.page
    expect(p.locator('.version')).to_have_text('TEST')
    automatic(p,system)
    credits(p)
    expect(p.locator('.result table').first).to_contain_text('10:35:00')
    if build==3752:
        shot(p,'system')
        if capture:
            p.locator('.frame').screenshot(path=str(Path(capture)/'panel.png'))
        p.set_viewport_size({'width':1050,'height':510})
        credits(p)
        p.set_viewport_size({'width':1340,'height':850})
    lab.goto('ARP info')
    automatic(p,arp)
    expect(p.locator('table').first).to_contain_text('192.0.2.5')
    lab.goto('Local-in policy')
    expect(p.locator('section').nth(0)).to_contain_text('EXCEPT  Test IPv4',use_inner_text=True)
    expect(p.locator('section').nth(1)).to_contain_text('Test IPv6')
    expect(p.locator('section').nth(2)).to_contain_text('udp 53')
    if build==3752:shot(p,'local')
    lab.goto('NTP info')
    expect(p.locator('.content')).to_contain_text('ntp.example')
    automatic(p,ntp)
    expect(p.locator('pre').first).to_contain_text('server-mode enable')
    lab.goto('Firewall policy')
    expect(p.locator('table')).to_contain_text('Policy B')
    expect(p.locator('table')).to_contain_text('<b>literal</b>')
    assert p.locator('table b').count()==0
    p.get_by_role('button',name='Columns',exact=True).click()
    p.get_by_label('custom',exact=True).check()
    expect(p.locator('table')).to_contain_text('second column')
    p.get_by_label('psksecret',exact=True).check()
    expect(p.locator('table')).to_contain_text('[hidden]')
    assert 'HUNTER' not in p.locator('.content').inner_text()
    p.get_by_placeholder('Filter rows').fill('Policy B')
    expect(p.locator('tbody tr')).to_have_count(1)
    p.get_by_label('VDOM',exact=True).fill('red')
    p.get_by_role('button',name='Apply').click()
    expect(p.locator('table')).to_contain_text('Policy B')
    assert lab.calls[-1][2]=='red'
    lab.goto('CLI tools')
    expect(p.locator('.tool')).to_have_count(9)
    assert p.evaluate('wsLab.length')==3,'Opening the tool list must not run a command'
    p.get_by_role('button',name='SD-WAN',exact=True).click()
    expect(p.locator('.tool').nth(2)).to_contain_text('sdwan service4' if version!='v7.2.6' else 'sdwan service',use_inner_text=True)
    if version=='v7.2.6':expect(p.locator('.tool').nth(2)).not_to_contain_text('service4')
    if build==3752:shot(p,'tools')
    lab.goto('IPsec tunnels')
    automatic(p,crypto)
    expect(p.locator('table').first).to_contain_text('No selectors')
    expect(p.locator('table').first).to_contain_text('Partial')
    if build==3752:shot(p,'vpn')
    p.get_by_role('button',name='Details').first.click()
    assert 'vdom=red' in p.locator('dialog a').first.get_attribute('href')
    expect(p.locator('dialog')).to_contain_text('10.2.0.0/24')
    expect(p.locator('dialog .error')).to_contain_text('CLI context')
    assert p.evaluate('wsLab.at(-1).sent')==crypto
    p.get_by_role('button',name='Close',exact=True).click()
    p.get_by_role('button',name='Minimize',exact=True).click()
    lab.load()
    expect(p.locator('.frame')).to_be_visible()
    expect(p.locator('#fg-magic-tools-v030')).to_have_count(1)
    assert p.evaluate('wsLab.map(ws=>ws.sent)')==[system,arp,ntp,crypto]
    p.get_by_role('button',name='Close Tools',exact=True).click()
    expect(p.locator('#fg-magic-tools-v030')).to_have_count(0)
    assert p.locator('h1').get_attribute('style')=='color:navy'
    assert not lab.writes and all(c[2] in ('blue','red') for c in lab.calls)
    lab.done()
    print('PASS',version,build,'seven views · paging · VDOM · automatic CLI · credits · remount',flush=True)

def scenario(b,mode):
    l=Lab(b,mode=mode,width=390 if mode=='mobile' else 1280);p=l.page
    if mode in prompt_cases:
        warning='The CLI prompt does not confirm the selected REST VDOM.'
        warn=mode in ('prompt-missing','prompt-different','prompt-multi','prompt-split')
        automatic(p,system)
        expect(p.get_by_label('VDOM',exact=True)).to_have_value('blue' if mode=='prompt-missing' else 'root')
        assert (warning in p.locator('.commands').inner_text())==warn,mode
        assert len(l.calls)==1
        l.goto('ARP info')
        automatic(p,arp)
        assert (warning in p.locator('.commands').inner_text())==warn,mode
        if mode=='prompt-off':
            expect(p.locator('.result .muted').first).to_have_text('CLI prompt · TEST')
            shot(p,'vdom-off')
        l.goto('IPsec tunnels')
        automatic(p,crypto)
        p.get_by_role('button',name='Details').first.click()
        if warn:
            expect(p.locator('dialog .error')).to_contain_text('CLI context')
            assert p.evaluate('wsLab.at(-1).sent')==crypto
        else:
            expect(p.locator('dialog .cmd .good')).to_have_count(4)
            assert warning not in p.locator('dialog').inner_text()
        assert not l.writes
    elif mode=='nohost':
        expect(p.locator('.device')).to_contain_text('7.6.9')
        l.goto('Firewall policy');expect(p.locator('table')).to_contain_text('Policy A')
    elif mode=='wrong':
        l.goto('Firewall policy');expect(p.locator('.error')).to_contain_text('mismatch')
        assert 'wrongdomain' not in p.locator('.content').inner_text()
    elif mode in ('v6-only','v6denied'):
        l.goto('Local-in policy')
        expect(p.locator('section').nth(1)).to_contain_text('Test IPv6' if mode=='v6-only' else '403')
        expect(p.locator('section').last).to_contain_text('udp 53')
    elif mode=='mobile':
        automatic(p,system)
        credits(p,False)
        shot(p,'mobile')
        l.goto('IPsec tunnels')
        expect(p.locator('table').first).to_contain_text('Branch')
        assert p.locator('.frame').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        assert p.locator("nav .page").evaluate_all("bs=>bs.every(b=>b.scrollWidth<=b.clientWidth+1)")
    elif mode=='pending':
        l.goto('IPsec tunnels')
        expect(p.locator('table').first).to_contain_text('Branch')
        p.get_by_label('VDOM',exact=True).fill('green')
        expect(p.locator('.content')).to_have_attribute('inert','')
        p.get_by_label('VDOM',exact=True).fill('blue')
        assert not p.locator('.content').evaluate('e=>e.inert')
    elif mode=='slow-abort':
        until(p,'wsLab[0]?.sent.length===1')
        l.goto('NTP info')
        automatic(p,ntp)
        expect(p.locator('.content')).to_contain_text('ntp.example')
        assert p.evaluate('wsLab[0].readyState===3 && wsLab[0].sent.length===1')
    elif mode=='ws-denied':
        expect(p.locator('.commands .error')).to_contain_text('CLI unavailable')
        expect(p.locator('.cmd span')).to_have_text(['Unavailable','Skipped','Skipped'])
        assert p.evaluate('wsLab.length')==1
        l.goto('NTP info')
        expect(p.locator('.commands .error')).to_contain_text('CLI unavailable')
        expect(p.locator('.content')).to_contain_text('ntp.example')
        assert p.evaluate('wsLab.length')==2
    elif mode=='command-denied':
        expect(p.locator('.cmd span')).to_have_text(['Received','Rejected','Received'])
        assert p.evaluate('wsLab[0].sent')==system
    elif mode=='auto-vdom':
        automatic(p,system)
        expect(p.get_by_label('VDOM',exact=True)).to_have_value('blue')
        expect(p.get_by_role('button',name='Apply')).to_have_count(0)
        l.goto('NTP info')
        automatic(p,ntp)
        expect(p.locator('.content')).to_contain_text('ntp.example')
        assert not l.calls[0][2] and all(c[2]=='blue' for c in l.calls[1:])
    elif mode=='refresh':
        automatic(p,system)
        l.load()
        assert p.evaluate('wsLab.length')==1
        l.goto('Refresh')
        automatic(p,system)
        assert p.evaluate('wsLab.map(ws=>ws.sent)')==[system,system]
        assert len(l.calls)==2
    elif mode=='close-details':
        l.goto('IPsec tunnels')
        automatic(p,crypto)
        p.get_by_role('button',name='Details').first.click()
        until(p,'wsLab.at(-1).sent.length===2')
        l.goto('Close')
        assert p.evaluate('wsLab.at(-1).readyState')==3
        assert p.evaluate('wsLab.at(-1).sent')==crypto+branch[:1]
        p.get_by_role('button',name='Details').nth(1).click()
        expect(p.locator('dialog .cmd .good')).to_have_count(3)
        assert p.evaluate('wsLab.at(-1).sent')==[c.replace('Branch','Empty') for c in branch[:3]]
    elif mode.startswith('dial-'):
        l.goto('IPsec tunnels')
        automatic(p,crypto)
        inv=p.locator('section').first
        rows=inv.locator('tbody tr')
        expect(rows).to_have_count(3)
        for index,member in enumerate(['Test-A','Test-B']):
            for value in ['LabHub','Session #'+str(index),'LabHub_'+str(index),member,'198.51.100.20:'+str(41000+index),'LabData']:
                expect(rows.nth(index)).to_contain_text(value)
        expect(rows.last).to_contain_text('Shared profile')
        expect(rows.last).to_contain_text('2 sessions')
        expect(rows.last).to_contain_text('Profile only')
        expect(rows.last.locator('.good')).to_have_count(0)
        if mode=='dial-display':
            if capture:
                p.locator('.frame').screenshot(path=str(Path(capture)/'dial-up.png'))
            search=inv.get_by_placeholder('Filter rows')
            for q,amount in [('LabHub',3),('LabHub_0',1),('198.51.100.20',2),('LabData',2),('41001',1),('Test-B',1)]:
                search.fill(q)
                expect(rows).to_have_count(amount)
            rows.first.get_by_role('button',name='Details').click()
            expect(p.locator('dialog .cmd .good')).to_have_count(4)
            assert p.evaluate('wsLab.at(-1).sent')==crypto+['show vpn ipsec phase1-interface LabHub',
                'get vpn ike gateway LabHub_1','get vpn ipsec tunnel name LabHub_1','show vpn ipsec phase2-interface LabData']
            for label,name in [('Session logs','LabHub_1'),('Profile logs','LabHub')]:
                link=p.get_by_role('link',name=label).get_attribute('href')
                q=parse_qs(urlsplit(link).query)
                assert json.loads(q['filter'][0])=={'vpntunnel':'= '+name} and q['vdom']==['blue']
            if capture:p.locator('dialog.wide').screenshot(path=str(Path(capture)/'dial-details.png'))
            l.goto('Close')
            search.fill('')
            rows.last.get_by_role('button',name='Details').click()
            expect(p.locator('dialog')).to_contain_text('Select an individual session')
            expect(p.get_by_role('button',name='Reset Phase 1')).to_be_disabled()
            expect(p.get_by_role('button',name='Reset statistics')).to_be_disabled()
        else:
            rows.nth(1).get_by_role('button',name='Details').click()
            action='Reset Phase 2' if mode=='dial-phase2' else 'Reset Phase 1'
            l.goto(action)
            for value in ['LabHub_1','Test-B','198.51.100.20:41001']:
                expect(p.locator('.confirmation')).to_contain_text(value)
            l.goto('Confirm '+action.lower())
            expect(p.get_by_role('button',name='Refresh')).to_be_enabled()
            if mode=='dial-reuse':
                expect(p.locator('.banner')).to_contain_text('changed or ambiguous')
                assert not l.writes
            elif mode=='dial-phase2':
                expected={'p1name':'LabHub_1','p2name':'LabData','p2serial':71}
                assert l.writes==[('monitor/vpn/ipsec/tunnel_'+step,'blue',expected,'test-value') for step in ('down','up')]
            else:
                assert l.writes==[('monitor/vpn/ike/clear','blue',{'mkey':'LabHub_1'},'test-value')]
    elif mode=='report':
        l.goto('Firewall policy')
        expect(p.locator('table')).to_contain_text('Policy B')
        l.goto('Report')
        box=p.get_by_label('Report preview')
        expect(box).to_have_value(re.compile('# FG-Magic report · Firewall policy'))
        for secret in ('Policy A','Policy B','ghost','literal','blue'):
            assert secret not in box.input_value(),secret
        assert box.input_value().count('name-')==2
        with p.expect_download() as saved:l.goto('Save file')
        assert saved.value.suggested_filename=='fg-magic-report.md'
        assert Path(saved.value.path()).read_text(encoding='utf-8')==box.input_value()
        l.goto('Close')
        l.goto('IPsec tunnels')
        automatic(p,crypto)
        l.goto('Report')
        assert 'sha384' not in box.input_value()
        p.get_by_label('Include CLI output').check()
        expect(box).to_have_value(re.compile('sha384: 20 40'))
        assert '| profile-session-1 | public-ip-1 | Up | Up, phase-2-1 |' in box.input_value()
        for secret in ('Branch','192.0.2.7','Office'):assert secret not in box.input_value(),secret
        shot(p,'report')
        p.keyboard.press('Escape')
        expect(p.locator('dialog')).to_have_count(0)
        expect(p.locator('.frame')).to_be_visible()
    elif mode=='tools':
        l.goto('CLI tools')
        find=p.get_by_label('Find a tool or command')
        item=lambda name:p.locator('.tool').filter(has_text=name)
        sent=lambda:p.evaluate('wsLab.slice(1).flatMap(ws=>ws.sent)')
        find.fill('bgp summary')
        expect(p.locator('.tool')).to_have_count(1)
        item('BGP summary').get_by_role('button',name='Run').click()
        expect(p.locator('tbody tr')).to_have_count(2)
        expect(p.locator('tbody tr').last).to_contain_text('Active')
        find.fill('which route')
        box=p.get_by_label('IPv4 address',exact=True)
        for bad in ('','10.0.0.256','10.0.0.1 | grep','example.com','10.0.0.1/24'):
            box.fill(bad)
            box.press('Enter')
        assert sent()==['get router info bgp summary']
        box.fill('198.51.100.7')
        box.press('Enter')
        expect(p.locator('.cmd .good')).to_have_count(1)
        assert sent()[1:]==['get router info routing-table details 198.51.100.7']
        find.fill('port errors')
        name=p.get_by_label('Interface or tunnel name')
        assert name.evaluate("e=>[...e.list.options].map(o=>o.value)")==['wan1','Branch']
        find.fill('find sessions')
        p.get_by_label('Port',exact=True).fill('443')
        item('Find sessions').get_by_role('button',name='Run').click()
        assert len(sent())==2,'A port alone would match too much of the table'
        p.get_by_label('Destination IPv4').fill('198.51.100.20')
        item('Find sessions').get_by_role('button',name='Run').click()
        expect(p.locator('.cmd .good')).to_have_count(5)
        for value in ('10.1.1.5:51000','198.51.100.20:443','203.0.113.4:51000','TCP','42'):
            expect(p.locator('tbody tr').first).to_contain_text(value)
        f='diagnose sys session filter'
        expect(p.locator('details').filter(has_text='Steps')).not_to_have_attribute('open','')
        assert p.locator('.tool .cmd code').first.inner_text()=='diagnose sys session list'
        l.goto('Report')
        box=p.get_by_label('Report preview')
        assert box.input_value().count('\n## ')==2,'Only tools that ran belong in the report'
        for secret in ('10.1.1.5','198.51.100.20','203.0.113.4'):assert secret not in box.input_value(),secret
        l.goto('Close')
        assert sent()[2:]==[f+' clear',f+' dst 198.51.100.20',f+' dport 443',f,'diagnose sys session list']
        if capture:p.locator('.frame').screenshot(path=str(Path(capture)/'cli-tools.png'))
        find.fill('trace')
        p.get_by_label('IPv4 address or host name').fill('example.com')
        l.goto('Run')
        until(p,"wsLab.at(-1).sent.at(-1)==='execute traceroute example.com'")
        find.fill('conserve mode')
        l.goto('Run')
        expect(p.locator('.cmd .good')).to_have_count(1)
        assert p.evaluate('wsLab.at(-2).readyState')==3,'A new command must end the unfinished one'
        find.fill('')
        names=p.locator('.tabs button').all_inner_texts()
        for name in names:
            p.get_by_role('button',name=name,exact=True).click()
            assert p.locator('.frame').evaluate('e=>e.scrollWidth<=e.clientWidth+1'),name
    elif mode=='tools-scope':
        l.goto('CLI tools')
        p.get_by_label('VDOM',exact=True).fill('red')
        p.get_by_role('button',name='Apply').click()
        find=p.get_by_label('Find a tool or command')
        find.fill('which route')
        p.get_by_label('IPv4 address',exact=True).fill('198.51.100.7')
        l.goto('Run')
        expect(p.locator('.tool .error')).to_contain_text('CLI context')
        assert p.evaluate('wsLab.at(-1).sent')==[]
        find.fill('conserve mode')
        l.goto('Run')
        expect(p.locator('.cmd .good')).to_have_count(1)
    elif mode=='tools-denied':
        # The device ignores the filter here. The tool must not list every session.
        l.goto('CLI tools')
        p.get_by_label('Find a tool or command').fill('find sessions')
        p.get_by_label('Source IPv4').fill('10.1.1.5')
        l.goto('Run')
        expect(p.locator('.tool .error')).to_contain_text('Sessions were not listed')
        expect(p.locator('.tool details[open]')).to_have_count(1)
        assert 'diagnose sys session list' not in p.evaluate('wsLab.at(-1).sent')
    elif mode=='tools-rejected':
        # One address is accepted and the other is not. A wider search would mislead.
        l.goto('CLI tools')
        p.get_by_label('Find a tool or command').fill('find sessions')
        p.get_by_label('Source IPv4').fill('10.1.1.5')
        p.get_by_label('Destination IPv4').fill('198.51.100.20')
        l.goto('Run')
        expect(p.locator('.tool .error')).to_contain_text('The search stopped')
        expect(p.locator('.cmd span')).to_have_text(['Skipped','Received','Received','Rejected','Skipped'])
        assert p.evaluate('wsLab.at(-1).sent.length')==3
    elif mode=='leave-reset':
        # The selector never reports Down, so the tool is still waiting when the operator leaves.
        l.goto('IPsec tunnels')
        p.get_by_role('button',name='Details').first.click()
        l.goto('Reset Phase 2')
        l.goto('Confirm reset phase 2')
        expect(p.locator('.banner')).to_contain_text('Waiting for Down')
        asked=[]
        p.once('dialog',lambda d:(asked.append(d.type),d.dismiss()))
        p.evaluate('setTimeout(()=>location.reload())')
        expect(p.locator('.banner')).to_contain_text('Down was not verified')
        assert asked==['beforeunload'],asked
        assert [w[0] for w in l.writes]==['monitor/vpn/ipsec/tunnel_down']
        p.evaluate("lab=dispatchEvent(new Event('beforeunload',{cancelable:true}))")
        assert p.evaluate('lab'),'The warning must end with the operation'
    elif mode in ('token-new','token-shared'):
        name='ccsrf_token_10443_ab12'
        p.context.clear_cookies()
        jar=[dict(name=name,value='%22new-value%22',url='https://lab.invalid:10443')]
        if mode=='token-shared':jar.append(dict(name='ccsrf_token_443_cd34',value='%22other%22',url='https://lab.invalid:10443'))
        p.context.add_cookies(jar)
        l.goto('IPsec tunnels')
        p.get_by_role('button',name='Details').first.click()
        l.goto('Bring down')
        l.goto('Confirm bring down')
        expect(p.locator('.banner')).to_contain_text('Verified current')
        assert [w[3] for w in l.writes]==['new-value'],l.writes
    elif mode=='badshape':
        l.goto('IPsec tunnels');expect(p.locator('.error')).to_contain_text('list of records')
    else:
        l.goto('IPsec tunnels')
        p.get_by_role('button',name='Details').first.click()
        down=p.get_by_role('button',name='Bring down',exact=True)
        if mode=='novdom':
            expect(down).to_be_disabled()
            for key in ('Reset Phase 1','Reset Phase 2'):
                expect(p.get_by_role('button',name=key,exact=True)).to_be_disabled()
            expect(p.locator('dialog')).to_contain_text('Tunnel commands were skipped')
            automatic(p,crypto)
        elif mode in ('reset-phase1','reset-phase2','phase2-rejected','cancel-reset'):
            one=mode=='reset-phase1'
            title='Reset Phase 1' if one else 'Reset Phase 2'
            for label in ['Reset Phase 1','Reset Phase 2','Reset statistics','Bring down']:
                expect(p.get_by_role('button',name=label,exact=True)).to_be_visible()
            assert not l.writes
            l.goto(title)
            dlg=p.locator('.confirmation')
            expect(dlg).to_contain_text('blue/Branch')
            expect(dlg).to_contain_text('all its selectors' if one else 'Phase 2 · Office')
            expect(p.get_by_role('button',name='Cancel')).to_be_focused()
            assert not l.writes
            if mode=='cancel-reset':
                l.goto('Cancel')
                expect(dlg).to_have_count(0)
                assert not l.writes
            else:
                l.goto('Confirm '+title.lower())
                summary='Phase 1 cleared' if one else ('Recovery is unverified' if mode=='phase2-rejected' else 'Up → Down → Up')
                expect(p.locator('.banner')).to_contain_text(summary)
                expect(p.get_by_role('button',name='Refresh')).to_be_enabled()
                data={'p1name':'Branch','p2name':'Office','p2serial':4}
                expected=[('monitor/vpn/ike/clear','blue',{'mkey':'Branch'},'test-value')] if one else [
                    ('monitor/vpn/ipsec/tunnel_'+op,'blue',data,'test-value') for op in ('down','up')]
                assert l.writes==expected,l.writes
                if mode=='phase2-rejected':
                    expect(p.locator('section').first).to_contain_text('Operations are locked')
        elif mode=='phase2':
            expect(p.locator('dialog .cmd .good')).to_have_count(4)
            expect(p.locator('dialog pre').last).to_be_visible()
            expect(p.locator('dialog .ok')).to_contain_text('Both phases are up')
            expect(p.locator('dialog pre').last).to_contain_text('sensitive line hidden')
            assert 'ENC hidden' not in p.locator('dialog').inner_text()
            assert p.evaluate('wsLab.at(-1).sent')==crypto+branch
            shot(p,'phase2')
            if capture:p.locator('dialog.wide').screenshot(path=str(Path(capture)/'controls.png'))
        else:
            down.click()
            go=p.get_by_role('button',name='Confirm bring down')
            expect(p.locator('.confirmation')).to_contain_text('blue/Branch')
            expect(p.locator('.confirmation')).to_contain_text('Phase 2 · Office')
            expect(p.locator('.confirmation input')).to_have_count(0)
            expect(p.get_by_role('button',name='Cancel')).to_be_focused()
            expect(go).to_be_enabled()
            if mode=='cancel':
                shot(p,'confirm')
                go.evaluate('btn=>btn.click()')
                expect(go).to_be_visible()
                p.keyboard.press('Enter')
                expect(go).to_have_count(0)
                expect(down).to_be_visible()
            else:
                go.click()
                expected={'changed-device':'Device identity','changed-tunnel':'state changed','unchanged':'unverified','no-token':'CSRF','forbidden':'403','rejected':'API rejected','accepted':'Verified current'}
                expect(p.locator('.banner')).to_contain_text(expected[mode])
                expect(p.get_by_role('button',name='Refresh')).to_be_enabled()
                expect(p.locator('table').first).to_contain_text('Branch')
                if mode=='accepted':
                    expect(p.locator('table').first.locator('tbody tr').first).to_contain_text('Down')
                    assert sum(c[1]=='monitor/vpn/ipsec' for c in l.calls)==3
                    p.get_by_role('button',name='Details').first.click()
                    expect(p.get_by_role('button',name='Bring up')).to_be_enabled()
                    expect(p.get_by_role('button',name='Reset Phase 2',exact=True)).to_be_disabled()
                else:
                    expect(p.locator('section').first).to_contain_text('Operations are locked')
                if mode not in ('no-token','changed-device','changed-tunnel'):
                    assert l.writes==[('monitor/vpn/ipsec/tunnel_down','blue',{'p1name':'Branch','p2name':'Office','p2serial':4},'test-value')],l.writes
    if mode not in ('token-new','token-shared','leave-reset','dial-phase1','dial-phase2','reset-phase1','reset-phase2','phase2-rejected','unchanged','accepted','forbidden','rejected'):assert not l.writes
    l.done();print('PASS',mode,flush=True)

if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser', choices=['chromium', 'firefox'], default='chromium')
    parser.add_argument('--group', choices=['launch', 'views', 'scope', 'actions'])
    options = parser.parse_args()
    engine = options.browser
    run = lambda name: options.group in (None, name)
    with sync_playwright() as api:
        b = api.firefox.launch(headless=True) if engine == 'firefox' else api.chromium.launch(**launch)
        print(engine.capitalize(), b.version, flush=True)
        for case in unrelated+rejected+accepted if run('launch') else []:launch_check(b,case)
        for ver,build in [('v7.2.6',1575),('v7.4.4',2662),('v7.6.8',3744),('v7.6.9',3752)] if run('views') else []:smoke(b,ver,build)
        for case in prompt_cases if run('scope') else []:scenario(b,case)
        for case in ['dial-display','dial-phase1','dial-phase2','dial-reuse','nohost','wrong','v6-only','v6denied','mobile','pending','slow-abort','ws-denied','command-denied','auto-vdom','refresh','report','tools','tools-scope','tools-denied','tools-rejected','token-new','token-shared','leave-reset','close-details','badshape','novdom','phase2','reset-phase1','reset-phase2','phase2-rejected','cancel-reset','cancel','no-token','changed-device','changed-tunnel','forbidden','rejected','unchanged','accepted'] if run('actions') else []:scenario(b,case)
        b.close()
