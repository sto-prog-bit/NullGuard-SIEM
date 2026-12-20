#!/usr/bin/env python3
"""Report PAM collector health without blocking unrelated correlation scenarios."""
import json
from datetime import datetime, timezone
from pathlib import Path

def check_health(path, boot, now):
    try:
        h=json.loads(Path(path).read_text())
        if h['state']!='ready' or h['boot_id']!=boot:
            return False, 'collector not ready or boot mismatch'
        age=(now-datetime.fromisoformat(h['heartbeat_utc'])).total_seconds()
        if not 0<=age<35:
            return False, f'heartbeat age {age:.1f}s'
        return True, f'capture={h["capture_id"]} heartbeat age={age:.1f}s'
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as e:
        return False, f'health unavailable: {e}'

def main():
    from correlation_service import main as correlate
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    ok, detail=check_health(Path.home()/'nullguard/logs/pam-shadow/health.json',boot,datetime.now(timezone.utc))
    print(('PAM HEALTH: READY | ' if ok else 'WARNING: PAM TELEMETRY COVERAGE DEGRADED | ')+detail,flush=True)
    # Keep processing already recorded PAM observations and all other scenarios.
    # Never infer missing failures from journal logs after cutover.
    correlate()

if __name__=='__main__': main()
