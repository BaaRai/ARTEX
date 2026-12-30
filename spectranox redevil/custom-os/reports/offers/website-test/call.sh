#!/bin/sh
# call.sh <a|b|c> '<json body>'   -> POST to security-os.php as that test user
U=http://localhost/spectranox/api
tok() { python -c "import json,sys;print(json.load(open('tokens.json'))[sys.argv[1]]['token'])" "$1"; }
show() { python -c "
import sys,json
t=sys.stdin.read()
try:
    d=json.loads(t)
except Exception:
    print('NOT JSON:',t[:300]);sys.exit()
for k in ('orders','pay'):
    if k=='orders' and isinstance(d.get(k),list):
        d[k]=[{x:o[x] for x in ('ref','edition','status','price_paise','list_paise','discount_paise','coupon','offer')} for o in d[k]]
    elif k in d: d[k]='(left out)'
if 'edition' in d and isinstance(d['edition'],dict): d['edition']={x:d['edition'].get(x) for x in ('id','price_paise','offer')}
print(json.dumps(d,ensure_ascii=False))"; }
