"""Read-only host and unit measurements. No shell, no elevation, fixed arguments."""
import json, math, subprocess, time
from pathlib import Path
from datetime import datetime, timezone

SERVICES=['wazuh-manager','nullguard-ingest','nullguard-archive-ingest','nullguard-upload-ingest','nullguard-linux-ebpf','nullguard-pam-shadow','nullguard-correlation-v2.timer','nullguard-correlation-v2.service']
PS=r'''$ErrorActionPreference='Stop'; $os=Get-CimInstance Win32_OperatingSystem; $cpu=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"; $disk=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$os.SystemDrive+"'"); [pscustomobject]@{cpu_pct=[double]$cpu.PercentProcessorTime; total_bytes=[double]$os.TotalVisibleMemorySize*1024; free_bytes=[double]$os.FreePhysicalMemory*1024; disk_total=[double]$disk.Size; disk_free=[double]$disk.FreeSpace; uptime_s=[double]((Get-Date)-$os.LastBootUpTime).TotalSeconds} | ConvertTo-Json -Compress'''

def host_metrics():
    try:
        exe='/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'
        p=subprocess.run([exe,'-NoLogo','-NoProfile','-NonInteractive','-Command',PS],capture_output=True,timeout=12,check=True)
        r=json.loads(p.stdout.decode('utf-8-sig').strip())
        keys=('cpu_pct','total_bytes','free_bytes','disk_total','disk_free','uptime_s')
        if any(not isinstance(r.get(k),(float,int)) or not math.isfinite(r[k]) for k in keys):raise ValueError('invalid values')
        if not (0<=r['cpu_pct']<=100 and 0<=r['free_bytes']<=r['total_bytes'] and r['total_bytes']>0 and 0<=r['disk_free']<=r['disk_total'] and r['disk_total']>0 and r['uptime_s']>=0):raise ValueError('invalid range')
        r['ram_pct']=100*(1-r['free_bytes']/r['total_bytes']);r['storage_pct']=100*(1-r['disk_free']/r['disk_total']);r['timestamp']=datetime.now(timezone.utc).isoformat();return r
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):return None

def number(s):
    try:
        n=int(s)
        return n if 0<=n<2**63 else None
    except (TypeError,ValueError):return None

def unit_metrics():
    props='Id,ActiveState,SubState,Result,ExecMainStatus,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestampMonotonic,ExecMainExitTimestamp,NextElapseUSecRealtime,NextElapseUSecMonotonic,LastTriggerUSec'
    units=[s if s.endswith(('.timer','.service')) else s+'.service' for s in SERVICES]
    try:
        p=subprocess.run(['systemctl','show','--no-pager','--property='+props,*units],capture_output=True,text=True,timeout=5)
        blocks=[dict(line.split('=',1) for line in b.splitlines() if '=' in line) for b in p.stdout.split('\n\n')]
        lookup={b.get('Id'):b for b in blocks}
    except (OSError,subprocess.SubprocessError):lookup={}
    out=[];sample=time.monotonic()
    for unit in units:
        b=lookup.get(unit,{})
        mem=number(b.get('MemoryCurrent'));cpu=number(b.get('CPUUsageNSec'));start=number(b.get('ActiveEnterTimestampMonotonic'));nxt=number(b.get('NextElapseUSecMonotonic'))
        out.append({'service':unit,'sample_monotonic':sample,'activation':b.get('ActiveEnterTimestampMonotonic'),'state':b.get('ActiveState','unavailable'),'substate':b.get('SubState'),'result':b.get('Result'),'exit_status':b.get('ExecMainStatus'),'memory_mib':round(mem/1048576,2) if mem is not None else None,'cpu_seconds':round(cpu/1e9,3) if cpu is not None else None,'uptime_s':max(0,round(time.monotonic()-start/1e6)) if start and b.get('ActiveState')=='active' else None,'last_exit':b.get('ExecMainExitTimestamp'),'last_trigger':b.get('LastTriggerUSec'),'next_run':b.get('NextElapseUSecRealtime') if b.get('NextElapseUSecRealtime') not in ('','n/a',None) else (f'in {max(0,round(nxt/1e6-time.monotonic()))} s' if nxt else (b.get('NextElapseUSecMonotonic') or None))})
    return out

def overall(units,host):
    if any(u['state']=='failed' for u in units):return 'Critical'
    if not host or any(u['state']!='active' for u in units if not u['service'].endswith('v2.service')):return 'Degraded'
    corr=next((u for u in units if u['service'].endswith('v2.service')),None)
    if not corr or corr['state'] not in ('active','activating','inactive') or corr.get('result')!='success' or corr.get('exit_status')!='0' or corr.get('last_exit') in (None,'','n/a'):return 'Degraded'
    return 'Healthy'

def db_sizes(path):
    p=Path(path);out={}
    for key,suffix in [('main',''),('wal','-wal'),('shm','-shm')]:
        try:out[key]=Path(str(p)+suffix).stat().st_size
        except FileNotFoundError:out[key]=0
    return out

def correlation_state(unit):
    if unit.get('state')=='failed' or unit.get('result') not in ('success',None) or unit.get('exit_status') not in ('0',None):return 'Failed / check logs'
    if unit.get('state') in ('active','activating'):return 'Running'
    if unit.get('state')=='inactive' and unit.get('result')=='success' and unit.get('exit_status')=='0' and unit.get('last_exit') not in (None,'','n/a'):return 'Waiting for timer (last run OK)'
    return 'Unavailable / not yet run'

class MetricSampler:
    """One read-only background sampler per dashboard process; no blocking CIM in UI."""
    def __init__(self,interval=5):
        import threading
        self.interval=interval;self.lock=threading.Lock();self.h=None;self.u=[];self.last=None
        # Separate workers prevent slow CIM from delaying unit state refresh.
        for fn in (self._host,self._units):threading.Thread(target=fn,daemon=True).start()
    def _host(self):
        while True:
            h=host_metrics()
            with self.lock:self.h=h
            time.sleep(self.interval)
    def _units(self):
        while True:
            u=unit_metrics()
            with self.lock:self.u=u;self.last=time.monotonic()
            time.sleep(self.interval)
    def snapshot(self):
        import copy
        with self.lock:return copy.deepcopy(self.h),copy.deepcopy(self.u),None if self.last is None else time.monotonic()-self.last
