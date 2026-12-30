import json,hmac,hashlib,secrets,threading,subprocess,sys,glob,os,urllib.request,urllib.error,time
from http.server import *
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse,parse_qs
API='http://127.0.0.1:8197/api/'; S=json.load(open('../seed.json')); R=[]
def ok(n,c,x=''):
    R.append(bool(c)); print(('PASS ' if c else 'FAIL ')+n+('' if c else '   -> '+str(x)[:300]))
def http(path,body=None,sid=None,method=None,form=None,hdr={}):
    h={'Host':'localhost:8197',**hdr}; d=None
    if body is not None: d=json.dumps(body).encode(); h['Content-Type']='application/json'
    if form is not None:
        b='XXbXX'; d=b''.join((f'--{b}\r\nContent-Disposition: form-data; name="{k}"'+(f'; filename="{v[0]}"\r\nContent-Type: image/png' if isinstance(v,tuple) else '')+'\r\n\r\n').encode()+(v[1] if isinstance(v,tuple) else str(v).encode())+b'\r\n' for k,v in form.items())+f'--{b}--\r\n'.encode(); h['Content-Type']='multipart/form-data; boundary='+b
    if sid: h['X-Session-Id']=sid
    r=urllib.request.Request(API+path,d,h,method=method or ('POST' if d is not None else 'GET'))
    try: q=urllib.request.urlopen(r,timeout=40); c=q.status
    except urllib.error.HTTPError as e: q=e; c=e.code
    t=q.read(); http.h=q.headers
    try: return c,json.loads(t)
    except Exception: return c,t
def sql(q):
    r=subprocess.run(['C:/xampp/mysql/bin/mysql.exe','-h127.0.0.1','-P3399','-uroot','--default-character-set=utf8mb4','-N','osa_test','-e',q],capture_output=True,text=True,encoding='utf-8')
    if r.returncode: raise Exception(r.stderr)
    return [l.split('\t') for l in r.stdout.splitlines()]
def clear(): sql('delete from rate_limit; delete from security_block')
def login(n,pw='Mango-tree-417'):
    c,d=http('login.php',{'email':n+'.oslinktest@example.com','password':pw}); assert d.get('success'),d; return d['user']['session_id']
class Laptop:
    def __init__(s,lic='L1',m='a',secret=None):
        s.secret=secret or secrets.token_hex(32); s.key=S[lic]['key']; s.p={'key_hash':S[lic]['hash'],'machine':m*24,'token':hmac.new(s.key.encode(),b'spectranox-account-v1',hashlib.sha256).hexdigest()}
        s.code=None; me=s
        class H(BaseHTTPRequestHandler):
            def log_message(*a): pass
            def do_GET(h):
                u=urlparse(h.path); c=parse_qs(u.query).get('code',[''])[0]
                me.code=c; h.send_response(302); h.send_header('Location','http://localhost:8197/os'); h.end_headers()
                if u.path=='/done': me.fin=me.call('finish',code=c)
        s.srv=ThreadingHTTPServer(('127.0.0.1',0),H); s.port=s.srv.server_port; threading.Thread(target=s.srv.serve_forever,daemon=True).start(); s.fin=None
    def call(s,a,**k): return http('os-link.php',{'action':a,**s.p,'laptop':s.secret,**k})
    def ticket(s,to='plans',port=None): return s.call('ticket',to=to,port=s.port if port is None else port)
    def t(s,*a,**k):
        c,d=s.ticket(*a,**k); assert c==200,d; return d['url'].split('#t=')[1]
def ol(a,sid=None,**k): return http('os-link.php',{'action':a,**k},sid)
def go(url):
    class N(urllib.request.HTTPRedirectHandler):
        def redirect_request(*a): return None
    try: urllib.request.build_opener(N).open(url)
    except urllib.error.HTTPError as e: return e.code,e.headers['Location']
def connect(L,sid,to='plans'):
    c,d=ol('open',ticket=L.t(to)); assert d['state']=='connect',d
    c,r=ol('connect',sid,connect=d['connect']); assert c==200,r
    go(r['return']); time.sleep(.05)
    for _ in range(40):
        if L.fin: break
        time.sleep(.05)
    return d,r
def lsess(L): c,d=ol('open',ticket=L.t()); assert d['state']=='signed_in',d; return d['session_id']
err=lambda d:(d.get('error') or {}).get('code') if isinstance(d,dict) else d
PNG=bytes.fromhex('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360000002000001e221bc330000000049454e44ae426082')
