import sys, sqlite3, types, functools, os, json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))
from datetime import datetime, timedelta
from flask import Flask, g
os.environ['AMBASSADOR_LOOP']='0'
import net365_ambassadors as A
app=Flask(__name__); path='/tmp/amb_t.db'
if os.path.exists(path): os.remove(path)
def conn():
    c=sqlite3.connect(path); c.row_factory=sqlite3.Row; return c
codes={}
db=types.SimpleNamespace(get_db_connection=conn, get_referral_code_by_user_id=lambda u: codes.get(str(u)), create_referral_code=lambda u: codes.setdefault(str(u),'REF'+str(u)))
CUR={'u':'100'}
def lr(f):
    @functools.wraps(f)
    def w(*a,**k): g.current_user_id=CUR['u']; return f(*a,**k)
    return w
c=conn()
c.executescript("CREATE TABLE users(id INTEGER PRIMARY KEY, referred_by TEXT, created_at TEXT, email TEXT);CREATE TABLE transactions(reference TEXT, user_id TEXT, tx_type TEXT, amount REAL, currency TEXT, status TEXT, payload TEXT, created_at TEXT);")
def ago(d): return (datetime.utcnow()-timedelta(days=d)).strftime('%Y-%m-%d %H:%M:%S')
c.execute("INSERT INTO users(id,created_at) VALUES(100,?)",(ago(90),))
uid=1000
def add_user(ref, d=5): 
    global uid; uid+=1; c.execute("INSERT INTO users(id,referred_by,created_at) VALUES(?,?,?)",(uid,ref,ago(d))); return uid
n=0
def add_tx(u, amt, typ='topup', d=3, st='completed'):
    global n; n+=1; c.execute("INSERT INTO transactions VALUES(?,?,?,?,?,?,?,?)",(f'R{n}',str(u),typ,amt,'NGN',st,json.dumps({'service_amount':amt,'fee_amount':0}),ago(d)))
for i in range(30):   # 30 sign-ups for ambassador 100
    u=add_user('100')
    if i<12: add_tx(u,2000)           # 12 buy airtime
    if i<2: add_tx(u,40000,'electricity')   # two business-like spenders
add_tx(add_user('100'),5000,'wallet_funding')  # must not count
add_tx(add_user('100'),3000,'topup',st='failed')  # must not count
c.commit()
amb=A.init_ambassadors(app, db, lr, lr, notify=lambda u,t,m: notes.append((u,t,m))) if (notes:=[]) is not None else None
cl=app.test_client()
def J(m,u,b=None):
    r=cl.open(u,method=m,json=b); return r.status_code, r.get_json()
s,r=J('POST','/api/ambassador/apply',{'type':'influencer','handle':'@x','phone':'08012345678','accept_terms':True}); print('apply while disabled',s)
assert s==403
s,r=J('POST','/api/admin/ambassadors/settings',{'settings':{'enabled':'1','probation_days':'0'}}); assert r['success']
s,r=J('POST','/api/ambassador/apply',{'type':'bad','phone':'08012345678','accept_terms':True}); assert s==400
s,r=J('POST','/api/ambassador/apply',{'type':'influencer','handle':'@x','phone':'08012345678'}); assert s==400, 'terms'
s,r=J('POST','/api/ambassador/apply',{'type':'influencer','handle':'@x','platform':'TikTok','followers':5000,'phone':'08012345678','accept_terms':True}); print('apply',s,r); assert r['success']
s,r=J('POST','/api/ambassador/apply',{'type':'influencer','handle':'@x','phone':'08012345678','accept_terms':True}); assert s==400
s,r=J('GET','/api/ambassador/me'); print('me',r['status'])
s,r=J('POST','/api/admin/ambassadors/100/action',{'action':'approve'}); assert r['success']; print('notes',notes[-1][1])
s,r=J('GET','/api/ambassador/me'); m=r['metrics']; print('me active',r['tier'],'signups',m['signups'],'active',m['active'],'new',m['new_active'],'sme',m['sme'],'gmv',m['gmv'],'net',m['net'],'attain',r['attain'],'pay',r['pay'],'link',r['link'])
assert m['active']==12 and m['signups']==32 and m['sme']==2 and m['gmv']==12*2000+2*40000, m
assert r['pay']['pay']<=r['pay']['cap']+0.01
print('tips',r['tips'])
s,r=J('GET','/api/ambassador/materials'); print('captions',len(r['captions']))
# review: attainment 12/20=0.6 -> nudge or caution boundary
s,r=J('POST','/api/admin/ambassadors/review',{'user_id':'100'}); print('review1',r['results'])
s,r=J('POST','/api/admin/ambassadors/review',{'user_id':'100'}); print('review2',r['results'])
s,r=J('POST','/api/admin/ambassadors/review',{'user_id':'100'}); print('review3',r['results'])
s,r=J('GET','/api/admin/ambassadors'); print('list',[(a['user_id'],a['status'],a.get('attain'),a.get('pay')) for a in r['ambassadors']],'pending',[(a['action'],a['reason'][:50]) for a in r['actions']])
# make ambassador underperform: second ambassador with zero customers
CUR['u']='200'; c.execute("INSERT INTO users(id,created_at) VALUES(200,?)",(ago(30),)); c.commit()
s,r=J('POST','/api/ambassador/apply',{'type':'affiliate','phone':'08011112222','accept_terms':True}); assert r['success']
CUR['u']='100'; J('POST','/api/admin/ambassadors/200/action',{'action':'approve'})
res=[J('POST','/api/admin/ambassadors/review',{'user_id':'200'})[1]['results'][0]['action'] for _ in range(6)]; print('underperformer review actions',res)
s,r=J('GET','/api/admin/ambassadors'); acts=r['actions']; print('pending',[(a['id'],a['user_id'],a['action']) for a in acts])
pa=[a for a in acts if a['action']=='pause']; assert pa
s,r=J('POST',f"/api/admin/ambassadors/actions/{pa[0]['id']}",{'decision':'approve'}); assert r['success']
s,r=J('GET','/api/admin/ambassadors/200'); print('200 status',r['ambassador']['status'],'warnings',r['ambassador']['warnings'])
assert r['ambassador']['status']=='paused'
# user table untouched
print('user rows untouched',c.execute("SELECT COUNT(*) FROM users WHERE id=200").fetchone()[0])
# good performer promotes (proposal) after streak
for u in range(25):
    x=add_user('100'); add_tx(x,2000)
c.commit()
for _ in range(2): res=J('POST','/api/admin/ambassadors/review',{'user_id':'100'})[1]['results'][0]
print('promo review',res)
s,r=J('GET','/api/admin/ambassadors'); print('pending',[(a['action'],a['detail']) for a in r['actions']])
s,r=J('GET','/api/admin/ambassadors/economics'); print('economics',r['orders'],r['customers'],r['net'],r['net_per_customer_month'],r['safe_rate_per_customer'],[(k['category'],k['orders']) for k in r['categories']])
s,r=J('POST','/api/admin/ambassadors/review',{'scorecards':True}); print('scorecards',r)
s,r=J('GET','/api/admin/ambassadors/settings'); print('tiers',[t['name'] for t in r['tiers']])
for u in ('/net365-ambassador.js','/admin_ambassadors.js'): print(u, cl.get(u).status_code)
print('ALL OK')
