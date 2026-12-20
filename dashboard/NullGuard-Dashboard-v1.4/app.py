import os, sqlite3, hashlib, re, math, time
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import pandas as pd
import plotly.express as px
import streamlit as st
import data as db
import health_metrics as hm
from mitre_display import TACTICS,ORDER,DESCRIPTIONS
from evaluation_report import render_evaluation

st.set_page_config(page_title='NullGuard | Security Operations',page_icon='🛡️',layout='wide')
DB=Path(os.environ.get('NULLGUARD_DB',str(Path.home()/'nullguard/database/nullguard.db'))).expanduser()
st.markdown('''<style>.block-container {padding-top:2rem;max-width:1700px;} [data-testid="stMetric"] {background:#152131;border:1px solid #26384b;border-radius:12px;padding:14px;} [data-testid="stSidebar"] {border-right:1px solid #26384b;} [data-testid="stAppDeployButton"] {display:none;} </style>''',unsafe_allow_html=True)
st.sidebar.title('NULLGUARD');st.sidebar.caption('SECURITY OPERATIONS / v1.4')
page=st.sidebar.radio('Workspace',['Overview','Live Events','Incident Investigation','MITRE ATT&CK','Network Security','File Integrity','System Health','Evaluation'])
period=st.sidebar.selectbox('Time window',['24 hours','1 hour','7 days','All history'],index=3)
hours={'1 hour':1,'24 hours':24,'7 days':168,'All history':None}[period]
clock=st.sidebar.radio('Display time',['UTC','Europe/Sofia'],horizontal=True)
refresh=st.sidebar.selectbox('Auto-refresh',['Off','10 seconds','30 seconds','60 seconds'],index=1)
interval={'Off':None,'10 seconds':10,'30 seconds':30,'60 seconds':60}[refresh]
st.sidebar.caption('Read-only analytics · No active response')
LABELS={'timestamp_utc':'Time','event_id':'Event ID','incident_id':'Incident ID','rule_id':'Rule ID','actor_username':'Actor','target_username':'Target user','hostname':'Host / agent name','source_ip':'Source IP','destination_ip':'Destination IP','process_name':'Process','object_path':'Object path','mitre_ids':'MITRE IDs','first_seen_utc':'First seen','last_seen_utc':'Last seen','sequence_seconds':'Sequence (s)','engine_version':'Engine version','file_action':'Action','object_type':'Object type','whodata':'Who-data','address_family':'IP family','audit_actor':'Actor','audit_process':'Process','audit_pid':'PID','memory_mib':'Memory (MiB)','cpu_seconds':'CPU time (s)','cpu_core_pct':'CPU (% of one core)','uptime_s':'Uptime (s)'}
COLORS={'Raw / unscored':'#64748b','0':'#94a3b8','Low':'#60a5fa','Medium':'#fbbf24','High':'#fb923c','Critical':'#ef4444','Phase 1':'#64748b','Phase 2':'#fbbf24','Phase 3':'#22c55e','Created':'#34d399','Modified':'#fbbf24','Deleted':'#f87171','Other':'#94a3b8','Denylisted upload':'#ef4444','Denylisted connection':'#fb923c','Suspected upload':'#fbbf24','Outbound connection':'#38bdf8','Diagnostic':'#64748b'}
EVENT_VIEW=['timestamp_utc','category','rule_id','severity','hostname','description','actor_username','target_username','source_ip','destination_ip','process_name','object_path','mitre_ids','event_id']
NET_VIEW=['timestamp_utc','category','rule_id','severity','description','source_ip','destination_ip','address_family','process_name','actor_username','event_id']
FIM_VIEW=['timestamp_utc','hostname','file_action','object_type','object_path','severity','whodata','audit_actor','audit_process','audit_pid','rule_id','event_id']

def short(v):
    v=str(v);return v if len(v)<=28 else v[:16]+'…'+v[-8:]
def ts(v):
    if v is None or pd.isna(v) or not v:return '—'
    try:return datetime.fromisoformat(str(v).replace('Z','+00:00')).astimezone(ZoneInfo(clock)).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
    except (ValueError,TypeError):return str(v)
def display_frame(records,cols=None):
    frame=pd.DataFrame(records)
    if cols:frame=frame[[c for c in cols if c in frame]]
    for k in frame:
        if k.endswith('_utc') or k=='timestamp_utc':frame[k]=frame[k].map(ts)
        elif k=='event_id':frame[k]=frame[k].map(short)
        elif k=='incident_id':frame[k]=[db.incident_label(r['incident_id'],r['scenario']) if 'scenario' in r else short(r['incident_id']) for r in records]
        elif k=='scenario':frame[k]=frame[k].map(db.scenario_label)
        elif k=='status' and all('phase' in r for r in records):frame[k]=[db.phase_status(r['phase'],r['status']) for r in records]
        elif k=='summary' and all('phase' in r and 'scenario' in r for r in records):frame[k]=[db.reached_summary(r['scenario'],r['phase']) for r in records]
        elif k=='whodata':frame[k]=frame[k].map(lambda v:'Yes' if v else '—')
        elif k=='mitre_ids':frame[k]=frame[k].map(lambda v:', '.join(db.ids_from_json(v)) or '—')
        else:
            if pd.api.types.is_numeric_dtype(frame[k]) and k not in ('agent_id',):
                if k in ('rule_id','severity','phase','count','events','rules','phase_1','phase_2','phase_3','uptime_s','ingest_age_seconds'):frame[k]=frame[k].astype('Int64')
            else:frame[k]=frame[k].map(lambda v:'—' if v is None or (isinstance(v,float) and math.isnan(v)) else str(v))
    return frame.rename(columns=lambda c:LABELS.get(c,c.replace('_',' ').capitalize()))
def sev_style(v):
    try:n=float(v)
    except (ValueError,TypeError):return 'color:#94a3b8'
    if not math.isfinite(n):return 'color:#94a3b8'
    return 'color:'+COLORS['Critical' if n>=12 else 'High' if n>=10 else 'Medium' if n>=5 else 'Low' if n>0 else '0']+';font-weight:bold'
def table(records,cols=None,key=None,idfield=None):
    if not records:st.info('No matching records.');return None
    f=display_frame(records,cols);sty=f.style.format(na_rep='—')
    if 'Severity' in f:sty=sty.map(sev_style,subset=['Severity']) if hasattr(sty,'map') else sty.applymap(sev_style,subset=['Severity'])
    if 'State' in f:
        fun=lambda v:'color:'+({'active':'#34d399','failed':'#f87171','inactive':'#94a3b8'}.get(str(v),'#fbbf24'))
        sty=sty.map(fun,subset=['State']) if hasattr(sty,'map') else sty.applymap(fun,subset=['State'])
    if not idfield:st.dataframe(sty,use_container_width=True,hide_index=True);return None
    ids=[r[idfield] for r in records];sig=hashlib.sha256('\0'.join(ids).encode()).hexdigest()[:16]
    # A changed ordered result gets a fresh selection identity, preventing selection drift.
    selection=st.dataframe(sty,use_container_width=True,hide_index=True,key=key+'-'+sig,on_select='rerun',selection_mode='single-row')
    pos=selection.selection.rows
    if pos and 0<=pos[0]<len(ids):return ids[pos[0]]
    return None

def plot(records,x,y,kind='bar',color=None,log=False):
    if not records:st.caption('No data in selected range.');return
    f=pd.DataFrame(records)
    if x=='hour':f[x]=pd.to_datetime(f[x],utc=True,errors='coerce').dt.tz_convert(clock)
    kwargs=dict(x=x,y=y,color=color)
    if color:kwargs['color_discrete_map']=COLORS
    fig=(px.line if kind=='line' else px.bar)(f,**kwargs)
    if log:fig.update_yaxes(type='log')
    fig.update_layout(template='plotly_dark',paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',margin=dict(l=12,r=12,t=12,b=12),height=290,legend_title_text='')
    st.plotly_chart(fig,use_container_width=True)
def metrics(items):
    for col,(k,v) in zip(st.columns(len(items)),items):col.metric(k,v)
def fmt(n):return f'{n:,}'
def detail(c,eid,fim=False):
    r=db.event_detail(c,eid)
    if not r:st.warning('Referenced event missing.');return
    r=r[0];st.subheader('Event details');st.code(eid,language=None)
    fields=['timestamp_utc','hostname','category','rule_id','severity','description','actor_username','target_username','actor_uid','source_ip','destination_ip','process_name','object_path','action','mitre_ids']
    pairs=[]
    for k in fields:
        v=r.get(k);v=ts(v) if k.endswith('_utc') else (', '.join(db.ids_from_json(v)) if k=='mitre_ids' else v)
        pairs.append({'field':LABELS.get(k,k.replace('_',' ').title()),'value':str(v) if v is not None and v!='' else '—'})
    table(pairs)
    if fim or r.get('category')=='FIM':
        f=db.fim_detail(r);st.subheader('Who-data & integrity');st.write('Object path: '+str(f['path'] or '—'))
        if f['audit']:st.json(f['audit'])
        else:st.caption('Who-data not recorded for this event.')
        table(f['hashes'])
    with st.expander('Normalized record'):st.json({k:v for k,v in r.items() if k!='raw_json'})
    if st.checkbox('Show original raw JSON (sensitive telemetry)',key='raw-'+eid):st.code(r['raw_json'],language='json')
def choose(c,ev,view,key,fim=False):
    eid=table(ev,view,key,'event_id')
    if not ev:return
    ids={r['event_id']:r for r in ev};st.caption('Select a row to inspect, or use the selector. Pause auto-refresh to keep a changing result stable.')
    old=st.session_state.get(key+'-chosen')
    if eid and eid!=st.session_state.get(key+'-last-row'):st.session_state[key+'-chosen']=eid
    elif old not in ids:st.session_state[key+'-chosen']=None
    st.session_state[key+'-last-row']=eid
    chosen=st.selectbox('Inspect event',[None]+list(ids),format_func=lambda x:f"{short(x)} · {str(ids[x].get('description') or '')[:60]}" if x else 'Select event',key=key+'-chosen')
    if chosen:detail(c,chosen,fim)

def overview(c):
    t,cats,trend,sevs=db.overview(c,hours);ic=db.incident_counts(c,hours)
    metrics([('Events',fmt(t['events'])),('Rule-bearing alerts',fmt(t['alerts'])),('Severity ≥12',fmt(t['high_events'])),('Phase 3 records',sum(r['count'] for r in ic if r['phase']==3))])
    a,b=st.columns([2,1]);
    with a:st.subheader('Event activity · '+clock);plot(trend,'hour','count','line')
    with b:st.subheader('Event sources');plot(cats,'category','count')
    for r in sevs:
        n=r['severity'];r['level']='Raw / unscored' if n is None else str(n);r['band']='Raw / unscored' if n is None else 'Critical' if n>=12 else 'High' if n>=10 else 'Medium' if n>=5 else 'Low' if n>0 else '0'
    for r in ic:r['phase']=f"Phase {r['phase']}";r['scenario']=db.scenario_label(r['scenario'])
    a,b=st.columns(2)
    with a:st.subheader('Severity distribution');plot(sevs,'level','count',color='band')
    with b:st.subheader('Incident phases');plot(ic,'scenario','count',color='phase')
    st.subheader('Latest events');kind=st.radio('Event type',['Alerts','All','Raw telemetry'],horizontal=True,key='overview_kind');_,ev,_,_=db.selected(c,hours,kind=kind,limit=20);table(ev,EVENT_VIEW)

def event_page(c,scope):
    opts={}
    if scope=='all':opts['kind']=st.radio('Event type',['All','Alerts','Raw telemetry'],horizontal=True,key='all-kind')
    a,b=st.columns(2)
    choices=db.source_choices(c,scope,hours)
    def source_label(x):
        if x is None:return 'All sources'
        cat,agent=x; platform={'000':'Linux','001':'Windows'}.get(agent,agent)
        return f'{platform} · {agent}' if scope!='all' else f'{platform} · {agent} / {cat}'
    with a:source=st.selectbox('Source / agent',[None]+choices,format_func=source_label,key=scope+'-source')
    cat,agent=source if source else (None,None)
    levels=db.severity_choices(c,scope,hours,cat,agent,opts.get('kind','All'))
    with b:sev=st.selectbox('Minimum event severity',levels,format_func=lambda x:'Any (includes unscored)' if x==0 else str(x),key=scope+'-severity-'+str(source)+'-'+opts.get('kind','All')+'-'+','.join(map(str,levels)))
    a,b=st.columns(2)
    with a:search=st.text_input('Search records (literal text)')
    with b:rule=st.text_input('Rule ID (exact)')
    if rule and not re.fullmatch(r'[0-9]{1,9}',rule):st.warning('Enter a numeric rule ID.');return
    if scope=='all':pass
    elif scope=='network':
        st.caption('Rule hits are indicators, not verified transfers. Multiple hits may share one source event.')
        a,b,d=st.columns(3)
        with a:opts['family']=st.selectbox('IP family',['All','IPv4','IPv6','Unknown'])
        with b:opts['nettype']=st.selectbox('Detection type',['All']+list(dict.fromkeys(db.NETWORK.values())))
        with d:opts['process']=st.text_input('Process contains')
        a,b=st.columns(2)
        with a:opts['source']=st.text_input('Source IP contains')
        with b:opts['destination']=st.text_input('Destination IP contains')
    elif scope=='fim':
        a,b,d=st.columns(3)
        with a:opts['action']=st.selectbox('Action',['All','Created','Modified','Deleted','Other'])
        with b:opts['object_type']=st.selectbox('Object type',['All','File','Registry','Other / unknown'])
        with d:opts['path']=st.text_input('Object path contains')
        opts['who']=st.checkbox('Who-data recorded only')
    limit=st.selectbox('Maximum displayed rows',[100,500,1000,2000],index=1)
    n,ev,w,args=db.selected(c,hours,cat,agent,sev,search,scope,limit,rule=int(rule) if rule else None,**opts)
    if scope=='network':
        counts,groups,ips,processes,trend,families=db.network_stats(c,w,args)
        metrics([('Rule hits',fmt(n)),('Denylist hits',fmt(counts['deny'])),('Upload hits',fmt(counts['uploads'])),('Distinct destination IPs',fmt(counts['destinations']))]);st.caption(f"{counts['identified_sources']} distinct identified source events; {counts['unlinked']} hits without a source reference. Not a total of unique connections.")
        a,b=st.columns(2)
        with a:st.subheader('Detection categories');plot(groups,'type','count',color='type')
        with b:st.subheader('IP families');plot(families,'family','count')
        a,b=st.columns(2)
        with a:st.subheader('Top destinations · hits');table(ips)
        with b:st.subheader('Top processes · hits');table(processes)
        st.subheader('Network activity');plot(trend,'hour','count','line')
    elif scope=='fim':
        counts,groups,paths,trend=db.fim_stats(c,w,args);g={x:sum(r['count'] for r in groups if r['action']==x and r['object_type']=='File') for x in ('Created','Modified','Deleted')}
        metrics([('FIM events',fmt(n)),('Files created',g['Created']),('Files modified',g['Modified']),('Files deleted',g['Deleted'])]);st.caption(f"Who-data recorded: {counts['whodata']}/{n} ({counts['whodata']/n:.1%})" if n else 'No matching FIM records.')
        a,b=st.columns(2)
        with a:st.subheader('Object activity');plot(groups,'object_type','count',color='action')
        with b:st.subheader('Most active object paths');table(paths)
        st.subheader('FIM activity');plot(trend,'hour','count','line')
    st.caption(f'{n:,} matching records · showing {len(ev):,} latest')
    choose(c,ev,{'all':EVENT_VIEW,'network':NET_VIEW,'fim':FIM_VIEW}[scope],scope,fim=scope=='fim')

def incident_page(c):
    a,b=st.columns(2)
    with a:phase=st.selectbox('Phase',[0,1,2,3],format_func=lambda x:'All' if x==0 else f'Phase {x} — {db.PHASE_LABELS[x]}')
    with b:scenario=st.selectbox('Scenario',['All']+list(db.SCENARIOS),format_func=lambda x:x if x=='All' else db.scenario_label(x)+' · '+db.SCENARIOS[x])
    inc=db.incidents(c,hours,phase,None if scenario=='All' else scenario)
    st.caption('Phase 1 = initial indicator; Phase 2 = related second stage; Phase 3 = all three conditions met. Neither phase nor severity proves malicious intent. Sequence duration is not detection latency.')
    selected=table(inc,['incident_id','scenario','phase','severity','status','hostname','first_seen_utc','last_seen_utc','sequence_seconds','engine_version','summary'],'inc-table','incident_id')
    if not inc:return
    lookup={r['incident_id']:r for r in inc};key='inc-chosen'
    if selected and selected!=st.session_state.get('inc-last-row'):st.session_state[key]=selected
    elif st.session_state.get(key) not in lookup:st.session_state[key]=None
    st.session_state['inc-last-row']=selected
    chosen=st.selectbox('Investigate incident',[None]+list(lookup),format_func=lambda x:f"{db.incident_label(x,lookup[x]['scenario'])} | P{lookup[x]['phase']}" if x else 'Select incident',key=key)
    if not chosen:return
    r=lookup[chosen];st.subheader(db.SCENARIOS[r['scenario']]);metrics([('Correlation',f"{r['phase']}/3"),('Severity',r['severity']),('Sequence (s)',r['sequence_seconds']),('Status',db.phase_status(r['phase'],r['status']))]);st.write(db.reached_summary(r['scenario'],r['phase']));st.caption('Observed stages only. Incident severity is assigned by the engine, not copied from an event.')
    with st.expander('Full incident & anchor identifiers'):st.code(r['incident_id']+'\n'+r['anchor_identity'],language=None);st.caption('Stored status: '+r['status'])
    for n,col in enumerate(st.columns(3),1):
        eid=r.get(f'phase{n}_event_id');col.markdown(f'**Phase {n} · {db.PHASE_LABELS[n]}**');col.caption(db.PHASE_STEPS[r['scenario']][n-1])
        v=db.event_detail(c,eid) if eid and n<=r['phase'] else []
        if v:
            v=v[0];col.write(v.get('description') or 'Recorded event');col.caption(f"{ts(v['timestamp_utc'])} · Rule {v.get('rule_id') or '—'}");col.code(short(eid),language=None)
        else:col.caption('Not reached' if n>r['phase'] or not eid else 'Evidence record missing')
    ev=db.evidence(c,chosen);st.subheader('Evidence timeline · '+clock)
    ids=sorted({t for e in ev for t in db.ids_from_json(e['mitre_ids'])});st.write('Recorded evidence MITRE IDs: '+(', '.join(ids) or '—'))
    choose(c,list({e['event_id']:dict(e,role=', '.join(sorted({x['role'] for x in ev if x['event_id']==e['event_id']}))) for e in ev}.values()),['timestamp_utc','role','rule_id','severity','description','actor_username','target_username','event_id'],'evidence')

def mitre_page(c):
    a,b=st.columns(2)
    with a:cat=st.selectbox('Category',['All','WINDOWS','LINUX','FIM','OTHER'])
    with b:origin=st.selectbox('Rule origin',['All','Custom','Built-in'])
    cat=None if cat=='All' else cat;totals,m=db.mitre(c,hours,cat,origin);ratio=totals['mapped']/totals['total'] if totals['total'] else 0
    metrics([('Recorded technique IDs',len(m)),('Mapped events',fmt(totals['mapped'])),('Event mapping share',f'{ratio:.1%}')]);st.caption('Stored IDs only; associations are not confirmed attacks. Historical tactic vocabulary; multi-tactic techniques repeat across columns.')
    log=st.checkbox('Logarithmic count scale');plot(m[:20],'technique','events',log=log)
    if m:
        st.subheader('Observed ATT&CK matrix');rows=[]
        for r in m:
            for tactic in TACTICS.get(r['technique'],['Uncataloged']):rows.append({'tactic':tactic,'technique':r['technique'],'name':r['name'],'events':r['events']})
        f=pd.DataFrame(rows);pivot=f.pivot(index='technique',columns='tactic',values='events').reindex(columns=[t for t in ORDER if t in set(f.tactic)])
        st.dataframe(pivot.style.apply(lambda col: ['background-color:#1d4e78;color:#e4edf7' if pd.notna(v) and v>=1000 else 'background-color:#16334d;color:#e4edf7' if pd.notna(v) and v>=100 else 'background-color:#142333;color:#e4edf7' if pd.notna(v) else '' for v in col]).format(precision=0,na_rep='—'),use_container_width=True)
        table(m);t=st.selectbox('Technique reference',[r['technique'] for r in m]);r=next(x for x in m if x['technique']==t);st.write(r['name']+' · '+', '.join(TACTICS.get(t,['Uncataloged'])));st.write(DESCRIPTIONS.get(t,'See the official technique reference for details.'));st.caption('Observed events do not establish malicious intent.')
        if re.fullmatch(r'T\d{4}(?:\.\d{3})?',t):st.markdown(f'[Official MITRE ATT&CK technique description](https://attack.mitre.org/techniques/{t.replace(".","/")}/)')
        n,ev,_,_=db.selected(c,hours,cat,limit=100,technique=t,origin=origin);st.caption(f'{n:,} associated events · latest 100');choose(c,ev,EVENT_VIEW,'mitre')

@st.cache_resource(show_spinner=False)
def sampler():return hm.MetricSampler()

def health_page(c):
    h,u,age=sampler().snapshot();sizes=hm.db_sizes(DB);st.subheader('System status: '+(hm.overall(u,h) if u else 'Collecting'));st.caption('Resource samples: '+('waiting for first sample' if age is None else f'{age:.1f} s old')+' · background collection, independent of browser refresh')
    if h:
        metrics([('System CPU',f"{h['cpu_pct']:.1f}%"),('System memory',f"{h['ram_pct']:.1f}%"),('System drive usage',f"{h['storage_pct']:.1f}%"),('System uptime',f"{h['uptime_s']/3600:.1f} h")]);st.caption(f"Physical Windows host · {ts(h['timestamp'])} · Memory {(h['total_bytes']-h['free_bytes'])/2**30:.2f} / {h['total_bytes']/2**30:.2f} GiB")
        history=st.session_state.setdefault('resource_history',[])
        if not history or history[-1]['timestamp']!=h['timestamp']:history.append({'timestamp':h['timestamp'],'CPU %':h['cpu_pct'],'RAM %':h['ram_pct']});del history[:-240]
        f=pd.DataFrame(history);f['timestamp']=pd.to_datetime(f['timestamp'],utc=True).dt.tz_convert(clock);st.line_chart(f.set_index('timestamp'));st.caption('Session samples only; no benchmark or persistent history.')
    else:st.warning('Physical host metrics unavailable. No guest values substituted.')
    metrics([('Database main',f"{sizes['main']/2**20:.1f} MiB"),('WAL',f"{sizes['wal']/2**20:.1f} MiB"),('SHM',f"{sizes['shm']/2**20:.2f} MiB"),('Events',fmt(c.execute('SELECT COUNT(*) FROM events').fetchone()[0]))])
    if st.button('Run read-only database quick check'):st.write('Database quick check: '+', '.join(r[0] for r in c.execute('PRAGMA quick_check')))
    st.subheader('Service resources & state')
    previous=st.session_state.get('unit_samples',{})
    fresh={}
    for unit in u:
        name=unit['service'];cpu=unit['cpu_seconds'];sample=unit['sample_monotonic'];old=previous.get(name);unit['cpu_core_pct']=None
        if old and cpu is not None and old[0] is not None and sample>old[1] and cpu>=old[0] and unit['activation']==old[2] and unit['state']=='active':
            unit['cpu_core_pct']=round(100*(cpu-old[0])/(sample-old[1]),2)
        fresh[name]=(cpu,sample,unit['activation'])
    if not previous or any(fresh[k][1]!=previous.get(k,(None,None,None))[1] for k in fresh):st.session_state['unit_samples']=fresh
    known=[x['memory_mib'] for x in u if x['service'].endswith('.service') and x['memory_mib'] is not None]
    st.caption(f'Measured service memory subtotal: {sum(known):.1f} MiB across {len(known)} units' if known else 'Service memory accounting unavailable.')
    regular=[x for x in u if x['service']!='nullguard-correlation-v2.service']
    table(regular,['service','state','substate','result','exit_status','memory_mib','cpu_core_pct','cpu_seconds','uptime_s','last_exit','last_trigger','next_run'])
    corr=next((x for x in u if x['service']=='nullguard-correlation-v2.service'),None)
    st.subheader('Scheduled correlation engine')
    if corr:table([dict(corr,state=hm.correlation_state(corr))],['state','result','exit_status','last_exit','cpu_seconds'])
    else:st.caption('Status not sampled yet.')
    st.caption('CPU % is the change in cgroup CPU time between distinct samples, relative to one logical CPU; it may exceed 100% and is unavailable for new or restarted units. Cumulative CPU time is also shown. Inactive oneshot is normal between successful runs. Service metrics are separate from physical host totals.')
    st.subheader('Latest telemetry · all history');r=db.health(c)
    for e in r:
        for k in ('latest_ingest_jd','latest_event_jd'):
            jd=e.pop(k);e[k.removesuffix('_jd')+'_utc']=datetime.fromtimestamp((jd-2440587.5)*86400,timezone.utc).isoformat() if jd is not None else None
        e['ingest_age_seconds']=round((datetime.now(timezone.utc)-datetime.fromisoformat(e['latest_ingest_utc'])).total_seconds()) if e['latest_ingest_utc'] else None
    table(r);st.caption('Age is informational: quiet sources do not necessarily indicate an outage.')

def evaluation(c):
    counts=db.incident_counts(c);lookup={(r['scenario'],r['phase']):r['count'] for r in counts};report=[]
    for s,n in db.SCENARIOS.items():
        p=[lookup.get((s,i),0) for i in (1,2,3)];report.append({'scenario':s,'description':n,'phase_1':p[0],'phase_2':p[1],'phase_3':p[2],'observation':'Phase 3 present' if p[2] else ('Partial only' if sum(p) else 'No records')})
    completed=sum(r['phase_3']>0 for r in report);metrics([('In-scope scenarios',len(report)),('Scenarios with Phase 3',completed),('Scenario coverage',f'{completed/len(report):.1%}')]);table(report)
    st.caption('Phase counts are mutually exclusive: each incident contributes once, at its highest recorded phase. Phase 1 = initial indicator; Phase 2 = related second stage; Phase 3 = full sequence. Counts are not labeled attack trials.')
    st.subheader('Incident phase distribution');plot([{'scenario':db.scenario_label(r['scenario']),'phase':f'Phase {n}','count':r[f'phase_{n}']} for r in report for n in (1,2,3)],'scenario','count',color='phase')
    render_evaluation(st, pd, px)


@st.fragment(run_every=interval)
def live():
    start=time.monotonic();previous=st.session_state.get('last-render-'+page);st.session_state['last-render-'+page]=start
    st.title(page);st.caption('Read-only snapshot · '+ts(datetime.now(timezone.utc).isoformat())+' '+clock + (' · since previous render: %.1f s'%(start-previous) if previous is not None else ''))
    try:
        with db.connect(DB) as c:
            if page=='Overview':overview(c)
            elif page=='Live Events':event_page(c,'all')
            elif page=='Network Security':event_page(c,'network')
            elif page=='File Integrity':event_page(c,'fim')
            elif page=='Incident Investigation':incident_page(c)
            elif page=='MITRE ATT&CK':mitre_page(c)
            elif page=='System Health':health_page(c)
            else:evaluation(c)
    except (sqlite3.Error,OSError):st.error('Local database or resource unavailable. Check the local service console.')
    st.caption(f'Render time: {time.monotonic()-start:.2f} s · refresh target: {refresh}')
live()
