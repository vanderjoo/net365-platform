import sys, sqlite3, types, functools, os, json
from pathlib import Path
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))
from flask import Flask, g
import net365_places as P
app=Flask(__name__); path='/tmp/places_t.db'
if os.path.exists(path): os.remove(path)
def conn():
    c=sqlite3.connect(path); c.row_factory=sqlite3.Row; return c
db=types.SimpleNamespace(get_db_connection=conn)
CUR={'u':'1'}
def lr(f):
    @functools.wraps(f)
    def w(*a,**k): g.current_user_id=CUR['u']; return f(*a,**k)
    return w
c=conn(); c.execute("CREATE TABLE dealers(user_id TEXT, status TEXT)"); c.execute("INSERT INTO dealers VALUES('2','approved')"); c.commit(); c.close()
notes=[]
P.init_places(app, db, lr, lr, notify=lambda u,t,m: notes.append((u,t,m)))
cl=app.test_client()
def J(m,u,b=None):
    r=cl.open(u,method=m,json=b); 
    try: return r.status_code, r.get_json()
    except Exception: return r.status_code, None
LAT,LNG=6.5000,3.3500
s,r=J('POST','/api/admin/places/demo',{'lat':LAT,'lng':LNG}); print('demo',s,r)
s,r=J('GET',f'/api/places/nearby?lat={LAT}&lng={LNG}&radius_km=5'); print('nearby',s,len(r['items']),'sponsored',[x['name'] for x in r['sponsored']],'radius',r['radius_km'],'widened',r['widened'])
assert r['sponsored'] and r['sponsored'][0]['sponsored'] and all(x['id']!=r['sponsored'][0]['id'] for x in r['items'])
d=[x['distance_km'] for x in r['items']]; assert d==sorted(d); print('sorted ok')
s,r=J('GET',f'/api/places/nearby?lat={LAT}&lng={LNG}&radius_km=5&dealer=1'); print('dealer filter',[x['name'] for x in r['items']+r['sponsored']])
s,r=J('GET',f'/api/places/nearby?lat={LAT}&lng={LNG}&radius_km=5&offers=1'); print('offers',[x['name'] for x in r['items']])
s,r=J('GET',f'/api/places/nearby?lat={LAT}&lng={LNG}&radius_km=5&category=pharmacy'); print('pharmacy',[x['name'] for x in r['items']])
s,r=J('GET',f'/api/places/nearby?lat=9.0&lng=7.4&radius_km=1'); print('far away (widen)',s,len(r['items']),r['radius_km'],r['widened'])
s,r=J('GET','/api/places/nearby?lat=x&lng=1'); print('bad',s)
# owner flow
s,r=J('POST','/api/places',{'name':'Test Shop','category':'shops','lat':LAT,'lng':LNG,'phone':'08031234567','is_dealer':True}); print('create',s,r)
pid=r['id']
s,r=J('GET',f'/api/places/{pid}'); print('pending hidden',s)
s,r=J('POST',f'/api/admin/places/{pid}/action',{'action':'approve'}); print('approve',s, notes[-1])
s,r=J('GET',f'/api/places/{pid}'); print('visible',s,r['place']['phone'],r['place']['dealer'])
CUR['u']='2'
s,r=J('POST','/api/places',{'name':'Dealer Biz','category':'agent','lat':LAT,'lng':LNG,'is_dealer':True}); pid2=r['id']; 
s,r=J('GET','/api/places/mine'); print('mine dealer flag',r['dealer'],[ (p['name'],p['status']) for p in r['places']])
CUR['u']='1'
s,r=J('PATCH',f'/api/places/{pid}',{'name':'Renamed Shop'}); print('edit -> pending',s,r)
s,r=J('PATCH',f'/api/places/{pid2}',{'name':'x'}); print('not owner',s)
s,r=J('POST','/api/places',{'name':'Bad','category':'nope','lat':LAT,'lng':LNG}); print('bad cat',s,r['error'])
s,r=J('POST',f'/api/places/{pid}/report',{'reason':'scam'}); print('report',s)
s,r=J('POST',f'/api/places/{pid}/event',{'kind':'call'}); print('event',s)
s,r=J('GET','/api/admin/places?status=pending'); print('admin pending',[p['name'] for p in r['places']],r['counts'],r['open_reports'])
s,r=J('POST','/api/admin/places/boosts',{'place_id':pid,'radius_km':3,'days':7,'price':1400}); print('boost',s,r)
s,r=J('POST','/api/admin/places/settings',{'auto_approve':True,'max_radius_km':30}); print('settings',s)
s,r=J('POST','/api/places',{'name':'Auto Shop','category':'shops','lat':LAT,'lng':LNG}); print('autoapprove',r.get('status'))
s,r=J('POST','/api/admin/places/demo',{'action':'remove'}); print('remove demo',r)
for u in ('/net365-places.js','/admin_places.js'): print(u, cl.get(u).status_code)
# ---- slug / public page / label
s,r=J('POST','/api/admin/places/demo',{'lat':LAT,'lng':LNG})
s,r=J('GET',f'/api/places/nearby?lat={LAT}&lng={LNG}&radius_km=5'); it=r['items'][0]; print('slug',it['slug'],it['url'])
h=cl.get('/business/'+it['slug']); t=h.get_data(as_text=True); print('page',h.status_code,'og' ,'og:title' in t,'jsonld','LocalBusiness' in t, 'xss-safe', '<script>alert' not in t)
print('missing page',cl.get('/business/nope-nope').status_code)
s,r=J('POST','/api/places',{'name':'<script>alert(1)</script> Shop','category':'shops','lat':LAT,'lng':LNG}); pid=r['id']; J('POST',f'/api/admin/places/{pid}/action',{'action':'approve'})
s,r=J('GET','/api/places/mine'); sl=[p for p in r['places'] if p['id']==pid][0]['slug']; print('xss slug',sl); t=cl.get('/business/'+sl).get_data(as_text=True); print('escaped', '&lt;script&gt;' in t and '<script>alert(1)' not in t)
J('POST','/api/admin/places/settings',{'label':'Discover'}); s,r=J('GET','/api/places/config'); print('label',r['label'])
s,r=J('POST','/api/admin/places/demo',{'action':'remove'})
