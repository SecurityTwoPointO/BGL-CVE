"""Build the complete static site. Keep annual baseline separate from rolling updates."""
import json,gzip,datetime,zoneinfo,os,re,time,urllib.request,shutil
from pathlib import Path
import ijson
tz=zoneinfo.ZoneInfo('America/New_York')
now=datetime.datetime.now(tz)
today=now.date().isoformat()
base=Path('baseline.json.gz')
out=Path('dist')
out.mkdir(exist_ok=True)
fixture=os.getenv('LOCAL_FEEDS')
def download(key):
 if fixture:return Path(fixture,{'2026':'year.gz','kev':'kev'}.get(key,key+'.gz')).read_bytes()
 url='https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json' if key=='kev' else 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-'+key+'.json.gz'
 for attempt in range(4):
  try:
   with urllib.request.urlopen(url,timeout=120) as response:return response.read()
  except OSError:
   if attempt==3:raise
   time.sleep(5*(attempt+1))
def update(key):
 import io
 raw=download(key)
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
  total=next(ijson.items(f,'totalResults'))
  f.seek(0)
  n=0
  for item in ijson.items(f,'vulnerabilities.item',use_float=True):
   n+=1
   c=item['cve']
   if c['published']<'2026-01-01T05':continue
   i=c['id']
   if not re.fullmatch(r'CVE-\d{4}-\d+',i):raise ValueError(i)
   if c['vulnStatus']=='Rejected':D.pop(i,None);continue
   d=datetime.datetime.fromisoformat(c['published'].rstrip('Z')+'+00:00').astimezone(tz).date().isoformat()
   m=next((a['cvssData'] for k in ['V40','V31','V30','V2'] for a in sorted(c.get('metrics',{}).get('cvssMetric'+k,[]),key=lambda a:a['type']!='Primary')), {})
   s=next((x['value'] for x in c.get('descriptions',[]) if x['lang']=='en'),'')
   w=','.join(dict.fromkeys(x['value'] for v in c.get('weaknesses',[]) for x in v['description'] if x['value'].startswith('CWE-')))
   D[i]=[i,d,m.get('baseScore'),m.get('version',''),'', ' '.join(s.split()),w]
  if n!=total or not n:raise ValueError('Incomplete feed '+key)
  print(key,n,flush=True)
if base.exists() and time.time()-base.stat().st_mtime<4*86400:
 with gzip.open(base) as f:D=json.load(f)
else:
 D={}
 for year in range(2002,now.year+1):update(str(year))
 with gzip.open('new.gz','wt',compresslevel=3) as f:json.dump(D,f)
 Path('new.gz').replace(base)
update('recent')
update('modified')
catalog=json.loads(download('kev'))
kev={v['cveID']:v for v in catalog['vulnerabilities']}
if len(kev)!=catalog['count'] or len(kev)<1000 or len(D)<100000:raise ValueError('Incomplete snapshot')
groups={}
for r in sorted(D.values(),key=lambda r:(r[1],r[2] or -1,r[0]),reverse=True):
 entry=kev.get(r[0])
 r[4]=entry['dateAdded'] if entry else ''
 if entry:
  r=r[:7]+[entry['vulnerabilityName'],entry.get('knownRansomwareCampaignUse','Unknown')]
 groups.setdefault(r[1][:7],[]).append(r)
stamp=now.strftime('%Y%m%d%H%M')
for key,rows in groups.items():
 (out/(key+'.json')).write_text(json.dumps(rows,ensure_ascii=False,separators=(',',':')))
meta=dict(stamp=stamp,date=today,time=now.strftime('%b %d, %Y · %I:%M %p ET'),kev=catalog['dateReleased'][:10],months=list(groups),total=len(D))
# Keep the discovery clock tied to published IDs, independently of build time.
def previous_state():
 if fixture:
  path=out/'discovery.json'
  return json.loads(path.read_text()) if path.exists() else None
 site='https://securitytwopointo.github.io/BGL-CVE/'
 def read(name):
  for attempt in range(4):
   try:
    with urllib.request.urlopen(site+name+'?v='+stamp,timeout=45) as response:
     return json.load(response)
   except (OSError,ValueError):
    if attempt==3:raise
    time.sleep(5*(attempt+1))
 # The first deployment upgrades an existing status file without a discovery clock.
 status=read('status.json')
 if 'lastNew' not in status:return None
 state=read('discovery.json')
 if state['lastNew']!=status['lastNew'] or len(state['ids'])<status['total']:
  raise ValueError('Inconsistent discovery snapshot')
 return state

def discovery_state(previous,ids,checked):
 seen=set(previous['ids']) if previous else set()
 changed=not seen.issuperset(ids)
 seen.update(ids)
 return dict(lastNew=checked if changed or not previous else previous['lastNew'],ids=sorted(seen))

state=discovery_state(previous_state(),D,meta['time'])
meta['lastNew']=state['lastNew']
(out/'discovery.json').write_text(json.dumps(state,separators=(',',':')))
(out/'index.html').write_text(Path('template.html').read_text().replace('SITE_META',json.dumps(meta)))
(out/'status.json').write_text(json.dumps(meta))
print(meta)
