# Stand-in for Google's token service and the licence database (tests only).
import json,sys
from http.server import *
from urllib.parse import urlparse,parse_qs
DB={}
def node(p,make=False):
    d=DB
    for k in p[:-1]:
        if k not in d or not isinstance(d[k],dict):
            if not make: return None,None
            d[k]={}
        d=d[k]
    return d,p[-1]
class H(BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def out(s,o,c=200):
        b=json.dumps(o).encode(); s.send_response(c); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
    def go(s):
        u=urlparse(s.path); n=int(s.headers.get('Content-Length') or 0); b=s.rfile.read(n)
        if u.path=='/token': return s.out({'access_token':'T','expires_in':3600})
        if 'signInWithCustomToken' in u.path: return s.out({'idToken':'IDTOKEN','expiresIn':'3600'})
        p=[x for x in u.path.replace('.json','').split('/') if x]
        d,k=node(p,s.command!='GET')
        if s.command=='GET':
            v=d.get(k) if d else None
            if 'shallow=true' in u.query and isinstance(v,dict): v={x:True for x in v}
            return s.out(v)
        v=json.loads(b) if b else None
        def put(d,k,v):
            if v is None: d.pop(k,None)
            else: d[k]=v
        if s.command=='PUT': put(d,k,v)
        elif s.command=='PATCH':
            for kk,vv in v.items():
                dd,x=node(p+kk.split('/'),True); put(dd,x,vv)
        return s.out(v)
    do_GET=do_PUT=do_PATCH=do_POST=do_DELETE=go
ThreadingHTTPServer(('127.0.0.1',8098),H).serve_forever()
