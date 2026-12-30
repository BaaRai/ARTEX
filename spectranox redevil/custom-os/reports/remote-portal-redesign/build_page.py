# Builds the portal's chat page from the owner's reference design (the version backed up on 2026-12-24).
import re
OLD=r"D:/artex/spectranox redevil/custom-os/reports/remote-deploy/portal-remote-control.before-refresh.html"
OUT=r"D:/newprojects/spectranoxs-7-8-26/frontend/src/remote/remote-control.html"
s=open(OLD,encoding="utf-8").read()
def sub(a,b,n=1):
    global s
    assert s.count(a)>=1,("missing",a[:90]); assert n==0 or s.count(a)==n,("count",s.count(a),a[:90])
    s=s.replace(a,b)

# ---- notes at the top
s=re.sub(r"        person, logo, mark \}[^\n]*\n","""        mark,                         // optional: a picture as a data: address
        theme,                        // 'light' | 'dark'; a later change arrives as a message { theme }
        locked, order }               // no paid licence: an example is shown and nothing connects
""",s,count=1)
sub('<title>Spectranox remote control</title>','<title>Spectranox AI</title>')
sub('<meta name="color-scheme" content="dark">','<meta name="color-scheme" content="dark light">')
sub('  Set before this file\'s script runs.','''  It is a section of the portal: the portal's own header and menu stay around it, so it has neither.

  Set before this file's script runs.''')

# ---- colours: the portal's own, in both themes
a=s.index(':root{'); b=s.index('*{box-sizing:border-box}')
s=s[:a]+''':root{color-scheme:dark;--bg:#070c17;--side:#0a1120;--card:#0f1828;--card2:#0c1423;--line:#182540;--line2:#2a3d63;--hover:#121d33;--text:#eef2fb;--say:#dbe3f1;--soft:#b2bfd6;--dim:#92a2be;
  --blue:#215df6;--blue2:#3b75ff;--sky:#7db5ff;--sel:#15274a;--ok:#4ade9b;--okbg:#0d2a22;--bad:#ff8593;--badbg:#431a24;--warn:#f5c069;--tellbg:#101c34;--tell:#c5d8f8;--badline:#502431;--badtext:#ffd3d8;
  --askbg:#101b31;--off:#1a2740;--offtext:#7385a3;--shade:rgba(3,6,12,.62);--bar:#2b3a58;
  --sans:"DM Sans Variable","DM Sans","Segoe UI",system-ui,sans-serif;--mono:ui-monospace,"Cascadia Mono","JetBrains Mono",Menlo,Consolas,monospace}
:root[data-theme=light]{color-scheme:light;--bg:#f6f9fe;--side:#eef3fb;--card:#fff;--card2:#fff;--line:#d9e2f0;--line2:#b9c9e2;--hover:#e3ebf8;--text:#0f1a2e;--say:#24324a;--soft:#43536e;--dim:#5a6a85;
  --blue:#215df6;--blue2:#174fe0;--sky:#1a5fd8;--sel:#dbe7ff;--ok:#0b7f52;--okbg:#e2f6ec;--bad:#c02a3e;--badbg:#fde8eb;--warn:#a96400;--tellbg:#e6eefd;--tell:#1d3f7d;--badline:#f3bcc4;--badtext:#8c1d2d;
  --askbg:#eef4ff;--off:#dbe3f0;--offtext:#6b7a93;--shade:rgba(20,34,62,.38);--bar:#b9c6db}
'''+s[b:]
# ---- layout
sub('display:grid;grid-template-rows:auto 1fr auto;overflow:hidden','overflow:hidden')
a=s.index('/* top */'); b=s.index('/* columns */'); s=s[:a]+s[b:]
sub('''#cols{display:grid;grid-template-columns:276px minmax(0,1fr) 440px;min-height:0;position:relative}
body.noside #cols{grid-template-columns:minmax(0,1fr) 440px}
body.nopanel #cols{grid-template-columns:276px minmax(0,1fr)}
body.noside.nopanel #cols{grid-template-columns:minmax(0,1fr)}
body.noside #side,body.nopanel #panel{display:none}''','''#cols{display:grid;grid-template-columns:252px minmax(0,1fr) 372px;grid-template-rows:minmax(0,1fr);height:100%;position:relative;overflow:hidden}
body.noside #cols{grid-template-columns:minmax(0,1fr) 372px}
body.nopanel #cols,body.notools #cols{grid-template-columns:252px minmax(0,1fr)}
body.noside.nopanel #cols,body.noside.notools #cols{grid-template-columns:minmax(0,1fr)}
body.noside #side,body.nopanel #panel,body.notools #panel,body.notools #tPanel{display:none}''')
sub('padding:20px 14px 0}','padding:12px 12px 0}')
sub('min-height:46px;padding:0 15px;border-radius:9px;background:var(--blue)','min-height:44px;padding:0 14px;border-radius:10px;background:var(--blue)')
sub('margin:14px 0 0;padding:0 15px;color:var(--soft);border-radius:9px}','margin:8px 0 0;padding:0 14px;color:var(--soft);border-radius:10px}')
sub('margin:14px 0 6px;padding:18px 8px 0;border-top:1px solid var(--line)}','margin:12px 0 2px;padding:14px 8px 0;border-top:1px solid var(--line)}')
a=s.index('#me{display:flex'); b=s.index('/* conversation */')
s=s[:a]+'''#link{display:flex;align-items:center;gap:9px;min-height:44px;padding:0 8px;border-top:1px solid var(--line);font-size:13px;color:var(--dim)}
#ver{margin-left:auto}

'''+s[b:]
sub('#head{display:flex;align-items:center;gap:12px;min-height:60px;padding:0 26px;','#head{display:flex;align-items:center;gap:6px;min-height:60px;padding:0 14px 0 10px;')
sub('#head h1{font-size:18px;font-weight:650;margin:0;line-height:1.3}','#head h1{font-size:17px;font-weight:650;margin:0 auto 0 4px;line-height:1.3}\n#go{display:flex;align-items:center;gap:9px;height:40px;padding:0 12px;border-radius:9px;color:var(--soft);font-size:14px}\n#go:hover{background:var(--hover);color:var(--text)}#go kbd{font:12px var(--mono);color:var(--dim);border:1px solid var(--line2);border-radius:5px;padding:1px 6px}')
sub('#stop{margin-left:auto;','#stop{')
sub('background:#2b210f;color:#ffe0a3;font-size:14px;border-bottom:1px solid #43351a}','background:var(--tellbg);color:var(--tell);font-size:14px;border-bottom:1px solid var(--line)}')
sub('background:#321720;color:#ffd3d8;border-color:#502431','background:var(--badbg);color:var(--badtext);border-color:var(--badline)')
sub('#mk,.turn>img,.start img{mix-blend-mode:lighten}','') if '#mk,.turn>img' in s else None
s=s.replace('.turn>img,.turn>i{width:32px;height:32px}','.turn>img,.turn>i{width:32px;height:32px;border-radius:8px}',1)
# composer: which laptop does the work
sub('/* results */','''#on{position:relative;display:flex;align-items:center;min-width:0;height:36px;border-radius:8px}
#on:hover{background:var(--hover)}
#on select{appearance:none;background:none;border:0;padding:0 26px 0 0;height:36px;max-width:210px;color:var(--text);font-weight:600;font-size:14px;text-overflow:ellipsis;cursor:pointer}
#on select:disabled{opacity:1;cursor:default;padding-right:0}
#on option{background:var(--card);color:var(--text)}
#on .ch{position:absolute;right:6px;width:14px;height:14px;pointer-events:none}
/* without a paid licence: the way in, where the message box would be */
#gate{display:flex;align-items:center;gap:20px;margin:0 26px 22px;max-width:820px;width:calc(100% - 52px);align-self:center;border:1px solid var(--line2);border-radius:14px;background:var(--card);padding:18px 20px}
#gate b{display:block;font-size:16.5px;font-weight:650;line-height:1.35}#gate span{color:var(--soft);font-size:14.5px}
#gate div{flex:1;min-width:0}
#gate button{min-height:46px;padding:0 20px;border-radius:10px;background:var(--blue);color:#fff;font-weight:650;white-space:nowrap}
#gate button:hover{background:var(--blue2)}
/* search and commands */
#pal{position:fixed;inset:0;z-index:9;background:var(--shade);display:grid;justify-items:center;align-items:start;padding:9vh 16px 16px}
#pal>div{width:min(600px,100%);background:var(--card);border:1px solid var(--line2);border-radius:14px;overflow:hidden;box-shadow:0 24px 60px rgba(0,0,0,.35)}
#pq{width:100%;height:56px;padding:0 20px;background:none;border:0;border-bottom:1px solid var(--line);outline:0;font-size:16px}
#pq::placeholder{color:var(--dim);opacity:1}
#pl{max-height:min(52vh,400px);overflow:auto;padding:8px}
#pl button{display:flex;align-items:center;gap:12px;width:100%;min-height:44px;padding:0 12px;border-radius:9px;text-align:left}
#pl button svg{color:var(--sky)}#pl button small{margin-left:auto;padding-left:12px;font-size:13px;color:var(--dim);white-space:nowrap}
#pl button.on{background:var(--sel)}
#pl p{margin:0;padding:20px;text-align:center;color:var(--dim)}

/* results */''')
sub('padding:0 12px 0 22px;border-bottom','padding:0 10px 0 18px;border-bottom')
sub('#cards{flex:1;overflow:auto;padding:20px 22px;','#cards{flex:1;overflow:auto;padding:16px 16px;')
sub('#sum{display:flex;align-items:center;gap:12px;margin:0 22px;','#sum{display:flex;align-items:center;gap:12px;margin:0 18px;')
sub('margin:0 22px;padding:16px 0 22px}','margin:0 18px;padding:16px 0 22px}')
a=s.index('/* bottom */'); b=s.index('#scrim{'); s=s[:a]+s[b:]
sub('background:rgba(3,6,12,.62);z-index:4','background:var(--shade);z-index:4')
# narrow
sub('  #logo,#logoText{display:none}\n  #pick select{max-width:220px}\n','')
sub('#cols,body.noside #cols,body.nopanel #cols,body.noside.nopanel #cols{grid-template-columns:260px minmax(0,1fr)}\n  body.noside #cols,body.noside.nopanel #cols{','#cols,body.nopanel #cols,body.notools #cols{grid-template-columns:240px minmax(0,1fr)}\n  body.noside #cols,body.noside.nopanel #cols,body.noside.notools #cols{')
sub('  #cols,body.noside #cols,body.nopanel #cols,body.noside.nopanel #cols{grid-template-columns:minmax(0,1fr)}','  #cols,body.noside #cols,body.nopanel #cols,body.notools #cols,body.noside.nopanel #cols,body.noside.notools #cols{grid-template-columns:minmax(0,1fr)}')
sub('#panel,body.nopanel #panel{display:flex;','#panel,body.nopanel #panel,body.notools #panel{display:flex;')
s=re.sub(r"  #top\{grid-template-columns:auto.*?\n  #mk,#logo.*?\n  #pick\{.*?\n  #pick select\{.*?\n","  #go span,#go kbd{display:none}#go{padding:0 11px}\n  #on select{max-width:140px}\n  #gate{flex-direction:column;align-items:stretch;gap:14px;margin:0 12px 12px;width:calc(100% - 24px);padding:16px}\n",s,1,re.S)
sub('  #head{padding:0 18px;min-height:54px}#head h1{font-size:17px}','  #head{padding:0 8px 0 6px;min-height:54px}#head h1{font-size:16px}')
# colours written out in the rules
for x,y in (('#1a2130','var(--hover)'),('#161d2a','var(--hover)'),('#131924','var(--hover)'),('#3b75ff;','#3b75ff;'),('#2b3445','var(--bar)'),('#2d3646','var(--line2)'),('color:#dbe2ee;margin','color:var(--say);margin'),
            ('#3a4a6b','var(--line2)'),('#121a2b','var(--askbg)'),('#333d50','var(--line2)'),('#161c28','var(--card)'),('color:#dbe2ee;flex','color:var(--say);flex'),('#202838','var(--hover)'),('#35507f','var(--line2)'),
            ('#1c2636','var(--off)'),('#6d7a90','var(--offtext)'),('#262e3d','var(--sel)'),('#8fb6f5','var(--sky)'),('#101d33','var(--askbg)'),('#d5dce8','var(--say)'),('#5b667a','var(--dim)')):
    s=s.replace(x,y)
s=re.sub(r"(:hover\{[^}]*?)color:#fff",r"\1color:var(--text)",s)
s=s.replace('background:var(--sel);color:#fff}','background:var(--sel);color:var(--text)}')
s=s.replace('.two .y:hover{background:var(--blue2)','.two .y:hover{background:var(--blue2)').replace(':hover{background:#3b75ff}',':hover{background:var(--blue2)}')

# ---- markup
a=s.index('<header id="top">'); b=s.index('<div id="cols">'); s=s[:a]+s[b:]
a=s.index('    <div id="me">'); b=s.index('  </aside>',a)
s=s[:a]+'    <div id="link"><i class="dot" id="cd"></i><span id="cs">Connecting</span><span id="ver"></span></div>\n'+s[b:]
a=s.index('    <div id="head">'); b=s.index('    <div id="tell"')
s=s[:a]+'''    <div id="head"><button class="ib" id="tSide" aria-label="Show or hide conversations" title="Conversations"><svg viewBox="0 0 24 24"><rect x="3.5" y="4" width="17" height="16" rx="2"/><path d="M9.5 4v16"/></svg></button>
      <h1 class="cut" id="title">New conversation</h1>
      <button id="stop" hidden><svg viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>Stop</button>
      <button id="go" aria-label="Commands"><svg viewBox="0 0 24 24"><path d="M5 7l4.5 5L5 17M12.5 17H19"/></svg><span>Commands</span><kbd>Ctrl K</kbd></button>
      <button class="ib" id="tPanel" aria-label="Show or hide results" title="Results"><svg viewBox="0 0 24 24"><rect x="3.5" y="4" width="17" height="16" rx="2"/><path d="M14.5 4v16"/></svg></button></div>
'''+s[b:]
a=s.index('      <div class="r"><span class="s">'); b=s.index('        <button id="send"')
s=s[:a]+'''      <div class="r"><span class="w0"><i class="dot" id="wd"></i><label id="on"><select id="lap" aria-label="Laptop that does the work"></select><svg class="ch" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></svg></label></span>
        <span class="s cut" id="ws"></span>
'''+s[b:]
sub('</button></div>\n    </div>\n  </main>','''</button></div>
    </div>
    <div id="gate" hidden><div><b></b><span></span></div><button></button></div>
  </main>''')
a=s.index('<footer id="foot">'); b=s.index('<script src="https://www.gstatic.com')
s=s[:a]+'<div id="pal" hidden><div role="dialog" aria-modal="true" aria-label="Commands"><input id="pq" type="text" placeholder="Find a command or a conversation" aria-label="Find a command or a conversation" autocomplete="off"><div id="pl"></div></div></div>\n\n'+s[b:]
sub('#box .r .w{margin-left:auto}','#box .r #send{margin-left:auto}#ws{font-size:13.5px;color:var(--dim);display:block!important}')
s=s.replace('#box .r{gap:12px}#box .r .w b{display:none}','#box .r{gap:10px}').replace('@media (max-width:360px){#box .r .s b{display:none}}\n','')
s=s.replace('#box .r span svg{color:var(--sky)}\n','')

# ---- script
a=s.index("  if(R&&pic(R.logo))"); b=s.index("  const mark=()=>")
s=s[:a]+'''  const DEMO=!!(R&&R.locked), up2=m=>parent.postMessage('spectranox-remote:'+m,'*');
  const theme=t=>{document.documentElement.dataset.theme=t==='light'?'light':'dark'};
  theme(R&&R.theme);
  addEventListener('message',e=>{if(e.source===parent&&e.data&&typeof e.data.theme==='string')theme(e.data.theme)});
'''+s[b:]
a=s.index("  const person="); b=s.index("  const shut=()=>"); s=s[:a]+s[b:]
sub("$('#tPanel').onclick=()=>{if(over())","$('#tPanel').onclick=()=>{if(over())")
sub("addEventListener('keydown',e=>{if(e.key==='Escape')shut()});","addEventListener('keydown',e=>{if(e.key==='Escape'){if($('#pal').hidden)shut();else palette(false)}\n    else if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();palette($('#pal').hidden)}});")
sub("t.textContent=told||off;t.className=told?'bad':'';t.hidden=!(told||off);","const ex=DEMO?'This is an example conversation. Nothing here runs on your laptop.':'';t.textContent=told||ex||off;t.className=told?'bad':'';t.hidden=!(told||ex||off);")
sub("$('#acc').textContent='Not connected';",'')
sub("  if(!R||!R.firebase||!R.customToken){","  if(!DEMO){\n  if(!R||!R.firebase||!R.customToken){")
sub("  firebase.initializeApp(R.firebase);\n  const db=firebase.database(), at=","  firebase.initializeApp(R.firebase);\n  }\n  const db=DEMO?null:firebase.database(), at=")
sub("  firebase.auth().signInWithCustomToken(R.customToken).then(()=>{\n    $('#acc').textContent='Signed in';","  if(!DEMO)firebase.auth().signInWithCustomToken(R.customToken).then(()=>{")
sub("fail('Your sign-in has ended. Go back and open remote control again.')","fail('Your sign-in has ended. Open Spectranox AI from the menu again.')")
sub("$('#pick .ch')","$('#on .ch')")
a=s.index("    $('#wd').className='dot'"); b=s.index("    $('#ver').textContent=")
s=s[:a]+"""    $('#wd').className='dot'+(up?' on':'');
    $('#ws').textContent=!mac?'':up?'Asks you before risky steps':d.seen?'Offline, last seen '+(ago(d.seen)==='now'?'just now':ago(d.seen)+' ago'):'Offline';
"""+s[b:]
sub("const tools=items.filter(i=>i.t==='tool');","const tools=items.filter(i=>i.t==='tool');B.toggle('notools',!tools.length&&!pending);if(!tools.length&&!pending)B.remove('showpanel');")
sub("['Check this laptop for updates','List the open ports on this laptop']","STARTS.map(x=>x[1])")
sub("  function hello(){","  const STARTS=[['Check for updates','Check this laptop for updates'],['List open ports','List the open ports on this laptop'],['Check my Wi-Fi','Check whether my Wi-Fi is secure'],['System status','Show the system status of this laptop']];\n  const fill=x=>{$('#in').value=x;size();state();$('#in').focus()};\n  function hello(){")
sub("b.onclick=()=>{$('#in').value=x;size();state();$('#in').focus()};","b.onclick=()=>fill(x);")
sub("  function post(msg){","  function post(msg){\n    if(DEMO)return example(msg);")
sub("  $('#q').oninput=side;\n  side();draw();state();","""  $('#q').oninput=side;

  /* -- commands: Ctrl K, the button, or / in an empty message -- */
  let found=[], at0=0, from=null;
  function palette(on){if(on){from=document.activeElement;$('#pal').hidden=false;$('#pq').value='';look();$('#pq').focus()}else{$('#pal').hidden=true;if(from&&from.focus)from.focus()}}
  function look(){const q=$('#pq').value.trim().toLowerCase(), all0=[];
    if(!DEMO&&mac){all0.push(['New conversation','','chev',()=>$('#new').click()]);if(!$('#stop').hidden)all0.push(['Stop the laptop','','no',()=>$('#stop').click()]);
      STARTS.forEach(x=>all0.push([x[0],'Fills the message box','term',()=>fill(x[1])]));all0.push(['Scan a website','Fills the message box','term',()=>fill('Scan my website ')])}
    laps().forEach(m=>{if(laps().length>1)all0.push([lname(m),online(live[m])?'Online':'Offline','lap',()=>pick(m)]);list(m).forEach(c=>all0.push([c.title||'New conversation',lname(m),'chev',()=>show(m,c.sid)]))});
    if(DEMO)all0.push([$('#gate button').textContent,'','yes',()=>$('#gate button').click()]);
    found=all0.filter(x=>(x[0]+' '+x[1]).toLowerCase().includes(q)).slice(0,40);at0=0;paint()}
  function paint(){$('#pl').replaceChildren(...(found.length?found.map((x,i)=>{const b=el('button',i===at0?'on':'');b.append(ic(x[2]),el('span','cut',x[0]));if(x[1])b.append(el('small','',x[1]));b.onmousemove=()=>{if(at0!==i){at0=i;[...$('#pl').children].forEach((c,j)=>c.className=j===i?'on':'')}};b.onclick=()=>{palette(false);x[3]()};return b}):[el('p','','Nothing found')]));const o=$('#pl .on');if(o)o.scrollIntoView({block:'nearest'})}
  $('#pq').oninput=look;
  $('#pq').onkeydown=e=>{const d={ArrowDown:1,ArrowUp:-1}[e.key];if(d&&found.length){e.preventDefault();at0=(at0+d+found.length)%found.length;paint()}else if(e.key==='Enter'&&found[at0]){e.preventDefault();palette(false);found[at0][3]()}else if(e.key==='Tab')e.preventDefault()};
  $('#pal').onclick=e=>{if(e.target===$('#pal'))palette(false)};
  $('#go').onclick=()=>palette(true);

  /* -- no paid licence: the real screen with an example in it; nothing connects -- */
  function example(m){if(m.k!=='answer')return;const it=all[mac][sid].items, n=Math.max(...Object.keys(it).map(Number)), ts=Math.floor(Date.now()/1000);
    it[n+1]={t:'answer',ask:m.ask,allow:m.allow,ts};
    if(m.allow)it[n+2]={t:'tool',name:'turn_on_firewall',args:'{}',text:'Default: deny incoming, allow outgoing\\nStatus: active',ts};
    it[n+3]={t:'ai',text:m.allow?'The firewall is on. Programs on your laptop can still reach the internet; nothing outside can connect in.':'I left the firewall as it is. You can ask me to turn it on later.',ts};
    all[mac][sid].meta.state='idle';side();setTimeout(()=>draw(true),0)}
  if(DEMO){
    const m='e'.repeat(24), t=Math.floor(Date.now()/1000), talk=(title,ago0,state,rows)=>({meta:{title,created:t-ago0-60,updated:t-ago0,state},items:Object.fromEntries(rows.map((r,i)=>[i+1,{ts:t-ago0-(rows.length-i)*9,...r}]))});
    live[m]={on:true,seen:t+1e7,name:'Example laptop'};
    all[m]={
      a:talk('Website headers and firewall',40,'waiting',[
        {t:'user',from:'remote',text:'Check my website for missing security headers'},
        {t:'ai',text:'I will read the headers your website sends. This changes nothing.'},
        {t:'tool',name:'check_headers',args:'{"site":"my-website.example"}',text:'strict-transport-security   present\\nx-content-type-options      present\\ncontent-security-policy     missing\\nreferrer-policy             missing'},
        {t:'ai',text:'Two headers are missing:\\n\\n**content-security-policy** limits where scripts can load from.\\n\\n**referrer-policy** controls how much of an address other sites see.\\n\\nAdd the second one first. It is one line and rarely breaks a page.'},
        {t:'user',from:'remote',text:'Is the firewall on this laptop on?'},
        {t:'tool',name:'firewall_status',args:'{}',text:'Status: inactive'},
        {t:'ai',text:'No, it is off. I can turn it on for you.'},
        {t:'ask',ask:'x1',name:'turn_on_firewall',args:'{}',why:'This changes a setting on your laptop, so it needs your permission.'}]),
      b:talk('Open ports on this laptop',7500,'idle',[
        {t:'user',from:'remote',text:'List the open ports on this laptop'},
        {t:'tool',name:'list_ports',args:'{}',text:'PORT   PROGRAM   REACHABLE FROM\\n22     sshd      your network\\n631    cupsd     this laptop only'},
        {t:'ai',text:'Two programs are listening. Port `22` lets other computers on your network try to sign in. If you do not use it, I can turn it off.'}]),
      c:talk('Is my Wi-Fi safe?',90000,'idle',[
        {t:'user',from:'laptop',text:'Is my Wi-Fi safe?'},
        {t:'tool',name:'check_wifi',args:'{}',text:'Security   WPA2\\nSignal     strong\\nWPS        on'},
        {t:'ai',text:'Your Wi-Fi uses WPA2, which is fine. WPS is on, which makes the password easier to guess. Turn it off in your router settings.'}])};
    B.add('demo');open[m]=true;mac=m;sid='a';
    const o=R.order||{}, name=o.edition_label||'Security OS', W=o.status==='awaiting_payment'?['Finish your '+name+' order','Spectranox AI opens here once your licence is issued.','Continue to payment']
      :o.status?['Your '+name+' licence is being prepared','Spectranox AI opens here as soon as it is issued.','View your order']
      :['Use Spectranox AI on your own laptop','Included with the Security and Ultimate editions.','See editions'];
    $('#gate b').textContent=W[0];$('#gate span').textContent=W[1];$('#gate button').textContent=W[2];$('#gate button').onclick=()=>up2('upgrade');
    $('#gate').hidden=false;$('#box').hidden=true;$('#new').hidden=true;$('#link').hidden=true;
  }
  side();draw(true);state();if(DEMO)$('#log').scrollTop=0;up2('ready');""")
sub("$('#stop').hidden=!(sid&&","$('#stop').hidden=DEMO||!(sid&&")
sub("if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();send()}","if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();send()}else if(e.key==='/'&&!$('#in').value){e.preventDefault();palette(true)}")
# the page is shown even when it stops early
sub("  function fail(t){","  function fail(t){up2('ready');")
s=s.replace("<main id=\"main\">","<div id=\"main\" role=\"main\">").replace("  </main>","  </div>")
open(OUT,"w",encoding="utf-8",newline="\n").write(s)
import subprocess,tempfile,os
js=s[s.rindex("<script>")+8:s.rindex("</script>")]
p=os.path.join(tempfile.gettempdir(),"rc.js");open(p,"w",encoding="utf-8").write(js)
print(subprocess.run(["node","--check",p],capture_output=True,text=True).stderr or "script OK",len(s))
import collections
print("ids used but absent:",sorted({i for i in re.findall(r"\$\('#([A-Za-z0-9]+)",js)}-set(re.findall(r'id="([A-Za-z0-9]+)"',s))))
print("hex left in css:",collections.Counter(re.findall(r"#[0-9a-f]{3,6}\b",s[s.index("*{box-sizing"):s.index("</style>")])))
