"""Review page for the Spectranox OS screens. Only this computer can open it: http://127.0.0.1:8898
Changes are kept in changes.json and written to the Excel file. If the Excel file was edited later, that wins."""
import json,os,threading,webbrowser,sys
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
import build as B
PORT=8898; J=os.path.join(B.HERE,"changes.json"); LOCK=threading.Lock(); IDS=[str(n) for n,_,_ in B.S]
def current():
    d=json.load(open(J,encoding="utf-8")) if os.path.exists(J) else {}
    if os.path.exists(B.XLSX) and os.path.getmtime(B.XLSX)>d.get("excel",0)+1:
        try: d={"rows":B.read(),"excel":os.path.getmtime(B.XLSX)}; keep(d)
        except PermissionError: pass
    return d.get("rows",{})
def keep(d):
    t=J+".tmp"
    with open(t,"w",encoding="utf-8") as f: json.dump(d,f,ensure_ascii=False,indent=1)
    os.replace(t,J)
def clean(x):
    if not isinstance(x,dict): raise ValueError
    return {i:[{"text":str(r.get("text",""))[:5000].strip(),"priority":r.get("priority") if r.get("priority") in ("High","Medium","Low") else ""}
              for r in x.get(i,[])[:200] if str(r.get("text","")).strip()] for i in IDS}
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def out(self,code,body,kind="application/json"):
        if not isinstance(body,bytes): body=json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type",kind); self.send_header("Content-Length",str(len(body))); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(body)
    def ours(self): return self.headers.get("Host","") in (f"127.0.0.1:{PORT}",f"localhost:{PORT}")
    def do_GET(self):
        if not self.ours(): return self.out(403,{})
        p=self.path.split("?")[0]
        if p=="/": return self.out(200,open(os.path.join(B.HERE,"review.html"),"rb").read(),"text/html; charset=utf-8")
        if p=="/data":
            with LOCK: return self.out(200,{"screens":[{"id":str(n),"title":t} for n,_,t in B.S],"rows":current()})
        i=p[len("/image/"):] if p.startswith("/image/") else ""
        if i in IDS: return self.out(200,open(os.path.join(B.SRC,i+".png"),"rb").read(),"image/png")
        self.out(404,{})
    def do_POST(self):
        o=self.headers.get("Origin","")
        if not self.ours() or self.path!="/save" or o not in (f"http://127.0.0.1:{PORT}",f"http://localhost:{PORT}"): return self.out(403,{})
        try: sent=json.loads(self.rfile.read(min(int(self.headers.get("Content-Length",0)),5_000_000))); rows=clean(sent)
        except Exception: return self.out(400,{"ok":False})
        with LOCK:
            was=json.load(open(J,encoding="utf-8")) if os.path.exists(J) else {}; old=was.get("excel",0)
            for i in IDS:   # a page opened before a screen was added does not know it
                if i not in sent: rows[i]=was.get("rows",{}).get(i,[])
            keep({"rows":rows,"excel":old}); excel=True
            try: B.build(rows); keep({"rows":rows,"excel":os.path.getmtime(B.XLSX)})
            except PermissionError: excel=False
            finally:
                if os.path.exists(B.XLSX+".tmp"): os.remove(B.XLSX+".tmp")
        self.out(200,{"ok":True,"excel":excel})
if __name__=="__main__":
    ThreadingHTTPServer.allow_reuse_address=False   # a second start must fail, not share the port
    s=ThreadingHTTPServer(("127.0.0.1",PORT),H)
    if "--open" in sys.argv: webbrowser.open(f"http://127.0.0.1:{PORT}/")
    s.serve_forever()
