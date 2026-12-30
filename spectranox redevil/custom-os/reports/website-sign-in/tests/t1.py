from t import *
clear(); http.h=None
L=Laptop(); asha=login('asha'); other=login('bela')
c,d=L.ticket('buy:security:ny2027'); ok('ticket',c==200 and d['ok'] and d['linked'] is False and d['url'].startswith('http://localhost:8097/os#t=') and len(d['url'].split('=')[1])==64,d)
ok('no-store',http.h['Cache-Control'].startswith('no-store'))
raw=d['url'].split('=')[1]; ok('ticket stored hashed',sql(f"select count(*) from os_link_ticket where ticket_hash=sha2('{raw}',256)")==[['1']] )
c,d=ol('open',ticket=raw); ok('open -> connect, plan and offer kept',c==200 and d['state']=='connect' and d['to']=='/portal/security-os/buy/security?offer=ny2027' and len(d['connect'])==64,d)
con=d['connect']
ok('connect signed out -> 401 sign_in',(lambda x:(x[0],err(x[1])))(ol('connect',connect=con))==(401,'sign_in'))
c,r=ol('connect',asha,connect=con); ok('connect -> return',c==200 and r['return'].startswith(f'http://127.0.0.1:{L.port}/done?code='),r)
ok('status still not linked before finish',L.call('status')[1]=={'ok':True,'linked':False})
c,x=ol('check',asha,connect=con); ok('check false before finish',x=={'done':False},x)
go(r['return']); 
for _ in range(40):
    if L.fin: break
    time.sleep(.05)
ok('finish',L.fin==(200,{'ok':True,'name':'Asha Oslinktest','email':'a***@example.com'}),L.fin)
ok('check true after finish',ol('check',asha,connect=con)[1]=={'done':True})
ok('check by another person false',ol('check',other,connect=con)[1]=={'done':False})
ok('status linked',L.call('status')[1]=={'ok':True,'linked':True,'name':'Asha Oslinktest','email':'a***@example.com'},L.call('status'))
c,d=L.ticket('account'); ok('second ticket says linked',d['linked'] is True)
c,d=ol('open',ticket=d['url'].split('=')[1]); ok('second visit signed in by itself',d['state']=='signed_in' and d['to']=='/portal/settings' and len(d['session_id'])==64 and d['email']=='a***@example.com',d)
ls=d['session_id']; ok('laptop session stored hashed',sql(f"select count(*) from os_link_session where token_hash=sha2('{ls}',256)")==[['1']])
ok('phone/other device stays signed in',http('get-users.php',sid=asha)[1].get('success') is True)
c,u=http('get-users.php',sid=ls); ok('laptop get-users masked',u['user']['email']=='a***@example.com' and u['user']['phone']=='******5010' and u['user']['laptop'] is True,u)
c,d=ol('open',asha,ticket=L.t()); ok('browser with own full session keeps it',d['state']=='signed_in' and d['session_id']=='' ,d)
c,d=ol('open',other,ticket=L.t()); ok('browser with other account: both named',d.get('current')=={'name':'Bela Oslinktest','email':'b***@example.com'} and d['session_id'],d)
c,d=ol('open',ls,ticket=L.t()); ls2=d['session_id']; ok('new laptop session replaces the old one',http('get-users.php',sid=ls)[0]==401 and http('get-users.php',sid=ls2)[0]==200)
c,d=ol('open',ticket=Laptop().t(port=0)); ok('port 0 -> sign_in',d=={'state':'sign_in','to':'/portal/security-os'},d)
print('-- refusals')
def bad(n,res,code,slug): ok(n,res[0]==code and err(res[1])==slug,res)
B=Laptop(secret=L.secret); B.p['token']='0'*64; bad('wrong proof',B.ticket(),403,'proof_failed')
B=Laptop(); B.p['key_hash']='0'*32; bad('unknown licence, same answer',B.ticket(),403,'proof_failed')
bad('not activated machine',Laptop(m='c').ticket(),403,'not_activated')
t=L.t(); ol('open',ticket=t); bad('ticket reused',ol('open',ticket=t),410,'ticket_ended')
t=L.t(); sql(f"update os_link_ticket set expires_at=now()-interval 1 second where ticket_hash=sha2('{t}',256)"); bad('ticket expired',ol('open',ticket=t),410,'ticket_ended')
bad('unknown ticket',ol('open',ticket='1'*64),410,'ticket_ended')
clear(); t=L.t()
with ThreadPoolExecutor(12) as p: rs=list(p.map(lambda _:ol('open',ticket=t),range(5)))
ok('5 at once: one wins',sum(r[0]==200 for r in rs)==1,[r[0] for r in rs])
for k,v in {'to':'https://evil.example','port':80,'laptop':'x','key_hash':'A'*32}.items():
    body={'action':'ticket',**L.p,'laptop':L.secret,'to':'plans','port':5000,k:v}; bad(f'bad {k}',http('os-link.php',body),400,'bad_request')
bad('port as text',L.ticket(port='5000'),400,'bad_request'); bad('to with newline',L.ticket('buy:security\n'),400,'bad_request')
bad('GET',http('os-link.php'),405,'bad_request'); 
bad('not a loopback host over http',http('os-link.php',{'action':'status'},hdr={'Host':'10.0.2.2'}),403,'https_needed')
# connect / finish
A2=Laptop(m='b'); c,d=ol('open',ticket=A2.t()); con=d['connect']
with ThreadPoolExecutor(12) as p: rs=list(p.map(lambda _:ol('connect',asha,connect=con),range(6)))
g=[r for r in rs if r[0]==200]; ok('connect used 6 at once: one wins',len(g)==1,rs); code=g[0][1]['return'].split('code=')[1]
bad('connect reused',ol('connect',asha,connect=con),410,'connect_ended')
E=Laptop(m='b'); bad("finish with another laptop's secret",E.call('finish',code=code),403,'code_ended')
E=Laptop(m='a',secret=A2.secret); bad('finish from another machine',E.call('finish',code=code),403,'code_ended')
E=Laptop('L2','b',secret=A2.secret); bad('finish with another licence',E.call('finish',code=code),403,'code_ended')
with ThreadPoolExecutor(12) as p: rs=list(p.map(lambda _:A2.call('finish',code=code),range(6)))
ok('finish 6 at once: one wins',sum(r[0]==200 for r in rs)==1,rs); ok('one link row',sql(f"select count(*) from os_link where laptop_hash=sha2('{A2.secret}',256)")==[['1']])
A3=Laptop(m='b'); d=ol('open',ticket=A3.t())[1]; r=ol('connect',asha,connect=d['connect'])[1]; sql("update os_link_ticket set code_expires_at=now()-interval 1 second where code_used_at is null"); bad('code expired',A3.call('finish',code=r['return'].split('code=')[1]),403,'code_ended')
d=ol('open',ticket=A3.t())[1]; sql(f"update os_link_ticket set connect_expires_at=now()-interval 1 second where connect_hash=sha2('{d['connect']}',256)"); bad('connect expired',ol('connect',asha,connect=d['connect']),410,'connect_ended')
print('-- attacker link, victim presses Connect')
clear(); K=Laptop('L2','a'); d=ol('open',ticket=K.t())[1]; r=ol('connect',asha,connect=d['connect'])[1]
srv_code=r['return'].split('code=')[1]
ok('attacker laptop is not linked',K.call('status')[1]['linked'] is False); 
d2=ol('open',ticket=K.t())[1]; ok('attacker gets no session',d2['state']=='connect',d2)
ok('no link row for attacker',sql(f"select count(*) from os_link where laptop_hash=sha2('{K.secret}',256)")==[['0']])
ok('the laptop session may not connect a laptop',(lambda x:(x[0],err(x[1])))(ol('connect',ls2,connect=d2['connect']))==(401,'confirm_needed'))
print('-- staff, disabled')
for n in ['staff','boss','extra']:
    s=login(n); d=ol('open',ticket=Laptop('L2').t())[1]; bad(f'{n} cannot connect',ol('connect',s,connect=d['connect']),403,'account_refused')
sql("update security_setting set value='1' where name='team_two_step'"); sql("insert ignore into security_setting (name,value) values ('team_two_step','1')")
d=ol('open',ticket=Laptop('L2').t())[1]; s=login('staff'); ok('two-step rule makes staff look like client',http('get-users.php',sid=s)[1]['user']['role']=='client'); bad('still refused',ol('connect',s,connect=d['connect']),403,'account_refused'); sql("delete from security_setting where name='team_two_step'")
clear(); json.dump({'L':L.secret,'asha':asha,'ls':ls2},open('state.json','w')); print(sum(R),'of',len(R))
