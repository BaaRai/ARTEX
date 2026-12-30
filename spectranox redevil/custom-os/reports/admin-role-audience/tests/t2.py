from t import *
clear(); L=Laptop(); asha=login('asha'); connect(L,asha); s=lsess(L)
print('-- laptop session against every endpoint')
J=lambda **k:k
calls={ # what reaches the session check of each file: (query, json body) ; None = this file has no session of its own
 'activity-log':('',None),'analytics':('',None),'cms-transfer':('?action=export',None),'get-leads':('',None),'get-project-detail':('?id=1',None),'get-projects':('',None),
 'licence-orders':('',None),'os-audience':('',None),'manage-users':('',None),'manage_internships':('',None),'manage_job_applications':('',None),'manage_page_media':('?action=list',None),
 'manage_review_videos':('',J(action='delete',id=1)),'manage_reviews':('',J(action='delete',id=1)),'manage_showcase_projects':('',J(action='delete',id=1)),'manage_social_links':('',J(action='save')),
 'phone-code':None,'portal-messages':('',None),'project-lifecycle':('?list=1',None),'request-quote':('',J(service_name='x')),'save-contact-details':('',J(phone='+919999999999')),
 'security-ops':('',None),'submit-payment':('',J(project_id=1,action_type='payment')),'two-step':('',None),'update_profile':('',J(name='Changed Name')),'verification':('',None),'file':('?kind=licence_qr&id=1',None),
}
OPT={'get-users','logout','security-os','os-link'}
for f in sorted(os.path.basename(x)[:-4] for x in glob.glob('F:/tmp-os-audience-test/site/api/*.php')):
    if f.startswith('_') or f.startswith('config') or f in('connection','licence-vault.local'): continue
    if f in OPT: print('OPTS ',f); continue
    q=calls.get(f)
    if q:
        c,d=http(f+'.php'+q[0],q[1],s); ok(f'{f}: 401 confirm_needed',c==401 and isinstance(d,dict) and d.get('code')=='confirm_needed',(c,d))
    else:
        outs=[]
        for b in (None,{}):
            a=http(f+'.php',b); z=http(f+'.php',b,s); outs.append((a[0],z[0])); assert a[0]==z[0],(f,a,z)
        ok(f'{f}: reads no session, same answer with and without: {outs}',True)
c,d=http('two-step.php',{'action':'start'},s); ok('two-step start refused',err(d)=='confirm_needed')
c,d=http('portal-messages.php?session_id='+s); ok('session in the address refused too',err(d)=='confirm_needed')
c,d=http('update_profile.php',form={'session_id':s,'name':'X Y'}); ok('session in a form refused too',err(d)=='confirm_needed')
for a in ['tier','remote','picture_sync','site_add','site_remove','order_cancel','free','recovery','nonsense','reveal']:
    c,d=http('security-os.php',{'action':a,'hash':S['L1']['hash'],'machine':'a'*24},s); ok(f'security-os {a}: confirm_needed',c==401 and err(d)=='confirm_needed',(c,d))
for a in ['connect','check','laptops','remove']:
    c,d=ol(a,s,connect='0'*64,id=1); ok(f'os-link {a}: confirm_needed',c==401 and err(d)=='confirm_needed',(c,d))
print('-- what it may see'); so=lambda sid,**k:http('security-os.php',k,sid)
c,d=so(s,action='overview'); t=json.dumps(d); ok('overview: editions, no licences/keys/computers',c==200 and d['licences']==[] and len(d['editions'])==3 and d['laptop_edition']=='security' and 'aaaaaaaa' not in t and S['L1']['hash'] not in t and S['L1']['key'][-5:] not in t and 'asha.' not in t,t)
print('-- order and pay')
c,d=so(s,action='checkout',edition='enterprise'); ok('checkout',c==200 and d['can_pay'] and d['phone_ok'],d)
ok('quote',so(s,action='quote',edition='enterprise')[1].get('price_paise')==1649900)
c,d=so(s,action='order',edition='enterprise',total=1649900); o=d['orders'][0]; ok('order made',o['status']=='awaiting_payment' and d['pay']['upi_id']=='test@bank',d)
c,d=http('security-os.php',sid=s,form={'action':'order_paid','id':o['id'],'reference':'T1','proof':('p.png',PNG+secrets.token_bytes(8))}); ok('screenshot sent',c==200 and d['orders'][0]['status']=='payment_reported' and d['orders'][0].get('proof_url'),d)
c,p=http(d['orders'][0]['proof_url'][4:]); ok('own screenshot opens',c==200 and p[:4]==b'\x89PNG',c)
s2=lsess(L); c,d=so(s2,action='overview'); ok('another laptop session sees the order, not its screenshot',d['orders'][0]['id']==o['id'] and 'proof_url' not in d['orders'][0],d['orders'][0])
c,d=so(s,action='reveal'); ok('no key before it is issued',err(d)=='confirm_needed')
boss=login('boss')
for a in ({'action':'confirm_payment','id':o['id']},{'action':'issue','id':o['id'],'expires':''}): c,d=http('licence-orders.php',a,boss); assert d['success'],d
c,d=so(s,action='overview'); ok('overview now has the ordered licence only',[l['edition'] for l in d['licences']]==['enterprise'] and d['licences'][0]['devices']==[],d['licences'])
c,d=so(s,action='reveal'); ok('key of that order shown, and no other',c==200 and len(d['keys'])==1 and S['L1']['hash'] not in d['keys'],d)
c,d=so(s2,action='reveal'); ok('not in another laptop session',err(d)=='confirm_needed',d)
c,d=so(s2,action='overview'); ok('nor its licence',d['licences']==[])
c,d=so(asha,action='reveal'); ok('full session still sees all keys',len(d.get('keys',{}))==2,d)
print('-- sign out'); http('logout.php',{},s2); ok('laptop session ended',http('get-users.php',sid=s2)[0]==401); ok('other laptop session goes on',http('get-users.php',sid=s)[0]==200); ok('full session goes on',http('get-users.php',sid=asha)[0]==200)
print('-- ends by itself'); h=lambda t:f"token_hash=sha2('{t}',256)"; clear()
x=lsess(L); sql(f"update os_link_session set last_seen=now()-interval 7201 second where {h(x)}"); ok('2 h idle',http('get-users.php',sid=x)[0]==401)
x=lsess(L); sql(f"update os_link_session set created_at=now()-interval 43201 second where {h(x)}"); ok('12 h',http('get-users.php',sid=x)[0]==401)
uid=S['asha']; linked=lambda K=L:K.call('status')[1].get('linked')
print('-- account'); 
x=lsess(L); sql(f"update users set role='admin' where id={uid}"); ok('role changed to admin: refused at once',http('get-users.php',sid=x)[0]==401); sql(f"update users set role='client' where id={uid}"); ok('link ended',linked() is False)
def relink():
    global asha; clear(); asha=login('asha'); L.fin=None; connect(L,asha); assert linked(); return lsess(L)
x=relink(); c,d=http('manage-users.php',{'action':'disable','id':uid},boss); ok('disable (portal)',d.get('success'),d); ok('disabled: session refused',http('get-users.php',sid=x)[0]==401); 
c,d=L.call('status'); ok('disabled licence owner: laptop refused',err(d)=='licence_inactive',d); http('manage-users.php',{'action':'enable','id':uid},boss); ok('enabled again: still not linked',linked() is False)
# an account that is not the licence owner
M=Laptop('L2','b'); asha=login('asha'); connect(M,asha); x=lsess(M); sql(f"update users set disabled_at=now() where id={uid}"); ok('disabled in the database: session refused',http('get-users.php',sid=x)[0]==401); ok('disabled: open gives connect',ol('open',ticket=M.t())[1]['state']=='connect'); sql(f"update users set disabled_at=null where id={uid}")
x=relink(); tok=secrets.token_hex(32); sql(f"insert into password_reset (user_id,token_hash,expires_at,requested_ip) values ({uid},sha2('{tok}',256),now()+interval 10 minute,'')")
c,d=http('password-reset.php',{'action':'confirm','token':tok,'password':'Papaya-tree-902'}); ok('password changed',d.get('success'),d); ok('password change ends session',http('get-users.php',sid=x)[0]==401); ok('and link',linked() is False)
c,d=http('login.php',{'email':'asha.oslinktest@example.com','password':'Papaya-tree-902'}); L.fin=None; connect(L,d['user']['session_id']); x=lsess(L)
hh=subprocess.run(['C:/xampp/php/php.exe','-r',"echo password_hash('Mango-tree-417',PASSWORD_DEFAULT);"],capture_output=True,text=True).stdout.strip()[-60:]
sql(f"update users set password='{hh}' where id={uid}"); ok('password changed straight in the database ends it',http('get-users.php',sid=x)[0]==401 and linked() is False)
x=relink(); 
h2=subprocess.run(['C:/xampp/php/php.exe','-r',"echo password_hash('Mango-tree-417',PASSWORD_BCRYPT,['cost'=>5]);"],capture_output=True,text=True).stdout.strip()[-60:]
sql(f"update users set password='{h2}' where id={uid}"); sql(f"update os_link set password_mark=sha2(concat('os-link|',{uid},'|','{h2}'),256) where user_id={uid} and ended_at is null"); login('asha'); ok('same password hashed anew keeps it',linked() and http('get-users.php',sid=x)[0]==200)
c,d=http('manage-users.php',{'action':'sign_out','id':uid},boss); ok('signed out of all devices by the team',d.get('success') and http('get-users.php',sid=x)[0]==401 and linked() is False,d)
print('-- licence and device'); LH=S['L1']['hash']; lic=lambda **k:http('licence-orders.php',{'action':'licence','hash':LH,**k},boss)
x=relink(); c,d=lic(do='suspend'); ok('paused: session ends',d.get('success') and http('get-users.php',sid=x)[0]==401,d); ok('paused: ticket refused',err(L.ticket()[1])=='licence_inactive'); lic(do='resume'); ok('resumed: still connected',linked())
x=lsess(L); lic(do='block',machine='a'*24); ok('blocked: session and link end',http('get-users.php',sid=x)[0]==401 and err(L.ticket()[1])=='licence_inactive'); lic(do='unblock',machine='a'*24); ok('unblocked: must connect again',linked() is False)
x=relink(); lic(do='revoke'); ok('revoked: ends',http('get-users.php',sid=x)[0]==401); lic(do='unrevoke'); ok('restored: must connect again',linked() is False)
x=relink(); urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8198/spectranox/licenses/'+LH+'.json',b'{"revoked":true}',method='PATCH')); ok('withdrawn in the Admin Center: open session works until the next look',http('get-users.php',sid=x)[0]==200); sql(f"update os_link_session set checked_at=now()-interval 601 second where {h(x)}"); ok('ends at the next look (10 min)',http('get-users.php',sid=x)[0]==401); urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8198/spectranox/licenses/'+LH+'.json',b'{"revoked":null}',method='PATCH')); ok('link gone',linked() is False)
print('-- list, remove, unlink'); x=relink(); c,d=ol('laptops',asha); ok('list',[l['name'] for l in d['laptops']][0]=='Computer AAAAAA',d); i=d['laptops'][0]['id']
b=login('bela'); ol('remove',b,id=i); ok("somebody else cannot remove it",linked()); c,d=ol('remove',asha,id=i); ok('remove',all(l['id']!=i for l in d['laptops']) and linked() is False and http('get-users.php',sid=x)[0]==401)
x=relink(); ok('unlink on the laptop',L.call('unlink')==(200,{'ok':True}) and linked() is False and http('get-users.php',sid=x)[0]==401); 
print('-- limits'); clear(); rs=[L.call('status')[0] for _ in range(33)]; ok('laptop limit 30 in 5 min',rs[:30]==[200]*30 and rs[30:]==[429]*3,rs)
clear(); print([r for r in sql("select action,summary from activity_log where action like 'os_link%' or action='login.laptop' group by action,summary")])
t=' '.join(' '.join(r) for r in sql("select ifnull(meta,''),ifnull(summary,'') from activity_log")+sql("select path from web_log")); ok('no secret in the logs',L.secret not in t and x not in t and S['L1']['key'] not in t)
print('-- device-remote.php as before')
def dr(K): return http('device-remote.php',{**K.p})
FB='http://127.0.0.1:8198/spectranox/licenses/'+S['L2']['hash']+'.json'; patch=lambda v:urllib.request.urlopen(urllib.request.Request(FB,json.dumps(v).encode(),method='PATCH'))
K=Laptop('L2'); ok('works',dr(K)[1].get('uid')==f"spx-w{S['bela']}" and dr(K)[1]['id_token']=='IDTOKEN',dr(K)); W=Laptop('L2'); W.p['token']='0'*64; ok('wrong proof',err(dr(W)[1])=='proof_failed' and dr(W)[0]==403); ok('not activated',err(dr(Laptop('L2','c'))[1])=='not_activated')
patch({'features/remote':False}); ok('off',dr(K)[1]=={'ok':False,'reason':'off'}); ok('os-link does not need remote control',K.ticket()[0]==200); patch({'features/remote':None,'status':'suspended'}); ok('blocked',dr(K)[1]=={'ok':False,'reason':'blocked'}); patch({'status':None})
clear(); print(sum(R),'of',len(R))
