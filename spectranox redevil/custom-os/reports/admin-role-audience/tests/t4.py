# The website connected to a (real, throwaway) Admin Center, through a door that can answer 404, 500, rubbish or refuse people.
import sys,os,json,subprocess,time,threading,unittest,urllib.request,urllib.error
from http.server import *
AC=r'D:/artex/spectranox redevil/custom-os/live-build/security/admin-center'; sys.dont_write_bytecode=True
sys.path[:0]=[AC+'/tests',AC]
import tempfile; tempfile.tempdir='F:/tmp-os-audience-test/ac-tmp'; os.makedirs(tempfile.tempdir,exist_ok=True)
import test_audience as TA
sys.path.insert(0,os.getcwd()); import t
S,sql=t.S,t.sql; PORT=8196; DOOR=8195; MODE={}; CALLS=[]
class Door(BaseHTTPRequestHandler):
    def log_message(*a): pass
    def do_POST(s):
        b=s.rfile.read(int(s.headers['Content-Length'])); name=s.path.split('/')[-1]; m=MODE.get(name,MODE.get('*')); CALLS.append((name,json.loads(b)))
        def out(c,o): s.send_response(c); s.end_headers(); s.wfile.write(o if isinstance(o,bytes) else json.dumps(o).encode())
        if callable(m): return out(*m(json.loads(b)))
        if m=='person' and b'"person"' in b: return out(403,{'error':{'code':'phone_required','message':'Verify your phone number first.'}})
        r=urllib.request.Request(MODE['base']+s.path,b,{k:v for k,v in s.headers.items() if k.lower().startswith('x-') or k.lower()=='content-type'})
        try: q=urllib.request.urlopen(r); out(q.status,q.read())
        except urllib.error.HTTPError as e: out(e.code,e.read())
def http(path,body=None,sid=None):
    h={'Content-Type':'application/json','Host':'localhost:8196'}
    if sid: h['X-Session-Id']=sid
    r=urllib.request.Request(f'http://127.0.0.1:{PORT}/api/{path}',None if body is None else json.dumps(body).encode(),h)
    try: q=urllib.request.urlopen(r,timeout=60); c=q.status
    except urllib.error.HTTPError as e: q=e; c=e.code
    raw=q.read().decode()
    try: return c,json.loads(raw)
    except ValueError: return c,{'raw':raw}
ed=lambda d,i='security':{e['id']:e for e in d['editions']}.get(i)
class Connected(TA.AudienceCase):
    @classmethod
    def setUpClass(c):
        super().setUpClass(); c.door=ThreadingHTTPServer(('127.0.0.1',DOOR),Door); threading.Thread(target=c.door.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(c): c.door.shutdown(); c.door.server_close(); super().tearDownClass()
    def setUp(s):
        super().setUp(); s.app.offers.clock=time.time; MODE.clear(); MODE['base']=s.base; CALLS.clear()
        s.ok(s.root.put('/api/settings/site',{'enabled':True,'identity':'website'}))
        k=s.ok(s.root.post('/api/settings/site/keys',{'name':'Website (t4)'}))['created']
        env=dict(os.environ,SPECTRANOX_LICENCE_BASE=f'http://127.0.0.1:{DOOR}',SPECTRANOX_LICENCE_KEY_ID=k['id'],SPECTRANOX_LICENCE_SECRET=k['secret'],SPECTRANOX_SITE_URL='http://localhost:8196')
        p=subprocess.Popen(['C:/xampp/php/php.exe','-d','error_log=F:/tmp-os-audience-test/logs/php4.log','-d','log_errors=1','-S',f'127.0.0.1:{PORT}','-t','F:/tmp-os-audience-test/site'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); s.addCleanup(lambda:(p.terminate(),p.wait(10)))
        for _ in range(60):
            try: urllib.request.urlopen(f'http://127.0.0.1:{PORT}/api/none.php',timeout=2)
            except urllib.error.HTTPError: break
            except Exception: time.sleep(.1)
        t.clear(); sql('update licence_edition set synced_at=now()-interval 1 day, ac_card=null'); sql('update licence_edition set price_paise=700000 where edition_id="security"'); sql('delete from licence_order'); s.who={n:t.login(n) for n in('asha','bela','boss')}
    def pub(s,q=''): c,d=http('security-os.php?editions=1'+q); s.assertEqual(c,200,d); return d
    def so(s,n,**k): return http('security-os.php',k,s.who[n])
    def test_shown(s):
        s.prices(); s.ok(s.root.put('/api/plans/security',{'lines':['Best for students','2 computers'],'months':6}))
        c,d=s.so('asha',action='overview'); s.assertEqual(c,200,d); uid=s.store.one("SELECT id FROM users WHERE email LIKE 'asha.%'")['id']
        s.offer(id='ny',price_paise=499900); g=s.group('G',('user',uid)); s.offer(id='grp',price_paise=599900,scope='group',groups=[g]); s.banner(audience=TA.ALL,title='For all'); s.banner(audience=TA.groups(g),title='For G'); n=s.notice(TA.groups(g))
        d=s.pub(); e=ed(d); s.assertEqual((e['price_paise'],e['months'],e['offer']['id'],[l['text'] for l in e['lines']]),(749900,6,'ny',['Best for students','2 computers'])); s.assertEqual(e['lines'][0]['kind'],'more'); s.assertEqual([b['title'] for b in d['banners']],['For all']); s.assertEqual(d['notices'],[]); s.assertRegex(d['today'],r'^\d{4}-\d\d-\d\d$')
        c,d=s.so('asha',action='overview'); s.assertEqual((ed(d)['offer']['id'],ed(d)['offer']['scope'],[b['title'] for b in d['banners']],[x['id'] for x in d['notices']]),('grp','group',['For G','For all'],[n]))
        c,d=s.so('asha',action='checkout',edition='security'); s.assertEqual((d['edition']['offer']['id'],len(d['banners'])),('grp',2))
        # by the licence of a computer
        h=s.licence('security',owner=uid); d=s.pub('&device='+'e'*24+'&licence='+h); s.assertEqual((ed(d)['offer']['id'],len(d['notices'])),('grp',1)); s.assertEqual(CALLS[-1][1],{'device':'e'*24,'licence':h})
        s.pub('&licence='+h); s.assertNotIn('licence',CALLS[-1][1])
    def test_price_and_hidden(s):
        s.prices(); s.so('asha',action='overview'); a=s.store.one("SELECT id FROM users WHERE email LIKE 'asha.%'")['id']; s.so('bela',action='overview')
        s.ok(s.root.post('/api/plans/overrides',{'edition':'security','audience':{'kind':'person','user_id':a},'price_paise':500000}))
        q=lambda n,**k:s.so(n,action='quote',edition='security',**k)[1]
        s.assertEqual((q('asha')['price_paise'],q('bela')['price_paise'],ed(s.pub())['price_paise']),(500000,749900,749900))
        s.offer(id='for-asha',price_paise=400000,scope='user',user_id=a); s.assertEqual(q('asha',offer='for-asha')['price_paise'],400000); d=q('bela',offer='for-asha'); s.assertEqual((d['price_paise'],d['offer']),(749900,None)); s.assertTrue(d['offer_message'])
        c,d=s.so('bela',action='order',edition='security',offer='for-asha',total=400000); s.assertEqual((c,d['code']),(409,'price_changed')); c,d=s.so('bela',action='order',edition='security',total=500000); s.assertEqual(c,409)
        c,d=s.so('asha',action='order',edition='security',offer='for-asha',total=400000); s.assertEqual(c,200,d); o=d['orders'][0]; s.assertEqual((o['price_paise'],o['list_paise'],o['discount_paise'],o['offer']),(400000,500000,100000,'for-asha')); s.so('asha',action='order_cancel',id=o['id'])
        s.assertFalse([b for n,b in CALLS if n=='offer-check' and 'prices' in b])
        s.ok(s.root.post('/api/plans/overrides',{'edition':'enterprise','audience':{'kind':'person','user_id':a},'for_sale':False})); c,d=s.so('asha',action='overview'); s.assertIsNone(ed(d,'enterprise')); s.assertEqual(s.so('asha',action='order',edition='enterprise')[0],422); s.assertEqual(s.so('asha',action='checkout',edition='enterprise')[0],404); s.assertTrue(ed(s.pub(),'enterprise'))
    def test_faults(s):
        s.prices(); s.assertEqual(ed(s.pub())['price_paise'],749900)
        for m in (lambda b:(500,{'error':{}}),lambda b:(200,b'<html>'),lambda b:(200,{'editions':'x'}),lambda b:(200,[1])):
            MODE['*']=m; d=s.pub(); s.assertEqual((ed(d)['price_paise'],d['banners'],d['notices'],'offer' in ed(d)),(749900,[],[],False)); s.assertEqual([s.so('asha',action=x,edition='security')[0] for x in('quote','order')],[503,503]); s.assertEqual(sql('select count(*) from licence_order'),[['0']])
        MODE['*']=lambda b:(200,{'editions':[7,{'id':'security','label':'Security Edition','rank':2,'price_paise':-5,'lines':[1,'ok','x'*300],'offer':{'id':'<b>'}},{'id':"a'b",'label':'x'}],'banners':['x',{'id':5}]+[{'id':f'b{i}'} for i in range(9)],'notices':{'a':1},'today':'<b>'})
        d=s.pub(); s.assertEqual((len(d['editions']),ed(d)['price_paise'],[l['text'] for l in ed(d)['lines']],len(d['banners']),d['notices']),(1,None,['ok'],6,[])); s.assertRegex(d['today'],r'^\d{4}-')
        # only the check of the price fails: no order at a guessed price
        MODE.pop('*'); MODE['offer-check']=lambda b:(200,{'list_paise':'1','price_paise':1}); s.assertEqual(s.so('asha',action='order',edition='security',total=1)[0],503); MODE['offer-check']=lambda b:(200,{}); s.assertEqual(s.so('asha',action='order',edition='security')[0],503)
    def test_person_refused(s):
        s.prices(); s.offer(id='ny',price_paise=499900); MODE['for-device']='person'; c,d=s.so('asha',action='overview'); s.assertEqual((c,ed(d)['offer']['id']),(200,'ny'))
    def test_old_console(s):
        s.prices(); MODE['plans']=MODE['for-device']=lambda b:(404,{'error':{'code':'not_found','message':'x'}}); s.offer(id='ny',price_paise=499900)
        d=s.pub(); s.assertEqual((ed(d)['price_paise'],ed(d)['offer']['id'],d['banners']),(700000,'ny',[])); s.assertEqual(s.so('asha',action='quote',edition='security',offer='ny')[1]['price_paise'],499900); c,d=s.so('asha',action='order',edition='security',total=700000); s.assertEqual((c,d['orders'][0]['price_paise']),(200,700000),d)
        c,d=http('licence-orders.php',sid=s.who['boss']); s.assertEqual(d['prices_note'],''); s.assertEqual(http('licence-orders.php',{'action':'edition','edition':'security','price':'7000','for_sale':True},s.who['boss'])[0],200)
    def test_read_only(s):
        s.prices(); c,d=http('os-audience.php',sid=s.who['boss']); s.assertEqual((c,d['read_only'],d['groups'],d['offers'],d['message']),(200,True,[],[],'Offers and messages are managed in the Admin Center.'))
        for b in ({'action':'preview','audience':{'kind':'all'}},{'action':'banner_create'},{'action':'group_delete','id':'x'}): c,d=http('os-audience.php',b,s.who['boss']); s.assertEqual((c,d['code']),(409,'read_only'))
        s.assertEqual(http('os-audience.php?people=asha',sid=s.who['boss'])[1]['people'],[]); s.assertEqual(http('os-audience.php',{},s.who['asha'])[0],403)
        c,d=http('licence-orders.php',sid=s.who['boss']); s.assertEqual(d['prices_note'],'Prices are set in the Admin Center, Plans.'); c,d=http('licence-orders.php',{'action':'edition','edition':'security','price':'1'},s.who['boss']); s.assertEqual(c,409)
    def test_role_not_touched(s):
        sql(f"update users set role='admin' where id={S['asha']}"); sql('update licence_engine set role_tick_at=null'); r=lambda:urllib.request.urlopen('http://127.0.0.1:8198/ctl/log').read(); r(); s.pub(); time.sleep(.5); s.assertEqual(r(),b'[]'); sql(f"update users set role='client' where id={S['asha']}")
    def test_role_by_hand_reaches_the_website(s):
        # What the button of the Admin Center really writes, put before a website that is its own licence server.
        H=S['L1']['hash']; rec=lambda v=None:json.loads(urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:8198/spectranox/licenses/{H}.json',None if v is None else json.dumps(v).encode(),{'X-Test':'1'},method='GET' if v is None else 'PATCH')).read())
        def check(): sql('update licence set rec_checked_at=now()-interval 7 hour'); sql('update licence_engine set role_tick_at=null'); t.http('security-os.php?editions=1'); time.sleep(.5); return rec().get('role')
        h=s.issue(1,'security')[0]['hash']; s.ok(s.root.elevate())
        for account,on in (('client',True),('admin',False)):
            sql(f"update users set role='{account}' where id={S['asha']}"); rec({'role':None,'role_by':None}); s.assertEqual(check(),'admin' if account=='admin' else None)
            s.ok(s.root.put(f'/api/licenses/{h}/os-admin',{'on':on})); mine=s.record(h); rec({k:mine.get(k) for k in('role','role_by')}); s.assertEqual([check(),check()],['admin' if on else None]*2)
        sql(f"update users set role='client' where id={S['asha']}"); s.assertIsNone(check()); s.assertNotIn('role_by',rec())
    def test_computers(s):
        # The number of computers, decided by the Admin Center; the website passes it on.
        from concurrent.futures import ThreadPoolExecutor; from acenter.accounts import account_token
        s.so('asha',action='overview'); a=s.store.one("SELECT id FROM users WHERE email LIKE 'asha.%'")['id']; h=s.issue(1,'security',user_id=a)[0]['hash']; s.ok(s.root.patch(f'/api/licenses/{h}',{'max_devices':2})); M=['%024x'%(0xabc000+i) for i in range(12)]
        tok=account_token(s.backend.key_of(h),s.m.canonical_key); os_=lambda m,act='take',**k:http('os-device.php',{'action':act,'key_hash':h,'machine':m,'token':tok,**k})
        yes,no=(200,{'ok':True,'place':True}),(200,{'ok':False,'reason':'limit','limit':2}); s.assertEqual(os_(M[0]),yes)
        w=os_(M[1],token='0'*64); s.assertEqual((w[0],w[1]['error']['code']),(403,'proof_failed')); s.assertEqual(w,os_(M[1],key_hash='0'*32))
        with ThreadPoolExecutor(6) as p: r=list(p.map(os_,M[1:7]))
        s.assertEqual((r.count(yes),r.count(no)),(1,5),r); won=M[1+r.index(yes)]
        mine=lambda:next(l for l in s.so('asha',action='overview')[1]['licences'] if l['hash']==h); l=mine(); s.assertEqual(([d['place'] for d in l['devices']],l['removals_left']),([True,True],3))
        c,d=s.so('asha',action='device_remove',hash=h,machine=won); s.assertEqual((c,d['name'],d['removals_left']),(200,'Computer '+won[:6].upper(),2),d); s.assertEqual(os_(won,'check'),(200,{'ok':False,'reason':'removed'})); s.assertEqual(os_(M[8],'check'),(200,{'ok':True,'place':False})); s.assertEqual(os_(won),yes)
        s.so('bela',action='overview'); c,d=s.so('bela',action='device_remove',hash=h,machine=won); s.assertEqual((c,d['code']),(404,'not_yours'),d)
        for m in (won,M[0]): s.assertEqual(s.so('asha',action='device_remove',hash=h,machine=m)[0],200)
        s.assertEqual(os_(M[9]),yes); c,d=s.so('asha',action='device_remove',hash=h,machine=M[9]); s.assertEqual((c,d['code']),(409,'removals_used'),d); s.assertEqual(mine()['removals_left'],0)
        # an older Admin Center, one that is down, rubbish: no verdict, and no button on the page
        for m in (lambda b:(404,{'error':{'code':'not_found','message':'x'}}),lambda b:(500,b'<html>'),lambda b:(200,{'ok':'yes'}),lambda b:(200,[1]),lambda b:(200,{'ok':False,'reason':'<b>'})):
            MODE['device-place']=m; c,d=os_(M[9],'check'); s.assertEqual((c,d['error']['code'],'ok' in d),(503,'unavailable',False),d)
        MODE['licences']=MODE['account']=lambda b:(200,{'account':{'id':a},'licences':[{'hash':h,'edition':'security','edition_label':'Security Edition','state':'active','max_devices':2,'devices':[{'machine':M[9],'blocked':False},{'machine':M[8],'blocked':True}]}],'free':{}}); l=mine(); s.assertEqual((l['removals_left'],[d['place'] for d in l['devices']]),(None,[True,False]))
if __name__=='__main__': unittest.main(argv=['t4','Connected.test_shown','Connected.test_computers','Connected.test_price_and_hidden','Connected.test_faults','Connected.test_person_refused','Connected.test_old_console','Connected.test_read_only','Connected.test_role_not_touched','Connected.test_role_by_hand_reaches_the_website'])
