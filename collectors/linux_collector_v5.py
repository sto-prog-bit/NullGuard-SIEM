#!/usr/bin/env python3
"""NullGuard v3: namespace-scoped, bounded context and curl/TCP candidates."""
import argparse
import ipaddress
import re
import json
import socket
import struct
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

LABELS = {0: 'other', 1: '/usr/bin/curl', 2: 'bash', 3: 'sh', 4: 'dash',
          5: 'zsh', 6: 'sudo', 7: 'sshd', 8: 'sshd-session', 9: 'python3'}
WINDOW = 300
MAX_CACHE = 4096

def valid_upload_path(value):
    # Conservative attribution: ASCII, absolute, no ambiguity or truncation.
    # Does not resolve symlinks or prove that curl read/transferred this file.
    if not isinstance(value, str) or not 1 < len(value) <= 93:
        return None
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", value):
        return None
    if any(part in ('', '.', '..') for part in value[1:].split('/')):
        return None
    return value

class Collector:
    def __init__(self, boot, namespace, emit, clock=time.monotonic):
        self.boot, self.ns, self.emit, self.clock = boot, namespace, emit, clock
        self.cache = OrderedDict()

    def identity(self, pid, start):
        return f'{self.boot}:{self.ns}:{pid}:{start}' if pid > 0 and start > 0 else None

    def context(self, fields):
        kpid, lpid, kppid, lppid, uid, euid, ns, start, pstart, sid, orig, opid, ostart = map(int, fields)
        if ns != self.ns or min(kpid, lpid, start) <= 0 or min(kppid, lppid, uid, euid, pstart, sid, opid, ostart) < 0 or orig < -1:
            raise ValueError('invalid process identity or foreign namespace')
        original_identity = self.identity(opid, ostart) if orig > 0 else None
        original_uid = orig if original_identity else None
        return dict(context_version=3, boot_id=self.boot, pid_namespace=ns,
                    pid=kpid, kernel_pid=kpid, local_pid=lpid, kernel_ppid=kppid,
                    local_ppid=lppid or None, uid=uid, euid=euid,
                    process_start_ns=start, parent_start_ns=pstart or None,
                    session_id=sid or None, process_identity=self.identity(lpid, start),
                    parent_process_identity=self.identity(lppid, pstart),
                    original_uid=original_uid, original_process_identity=original_identity,
                    original_uid_source=('self_real_uid' if uid != 0 else 'nearest_nonroot_ancestor') if original_identity else None)

    def consume(self, line):
        if line.startswith('NG_FORK|'):
            ns,k,l,start,pk,pl,ps=map(int,line.rstrip('\n').split('|')[1:])
            if ns!=self.ns or min(k,l,start,pk,pl,ps)<=0 or k==pk or l==pl or ps>start:
                raise ValueError('invalid fork edge')
            self.emit(dict(event_type='linux_process_fork', context_version=3,
                boot_id=self.boot, pid_namespace=ns, pid=k, kernel_pid=k,
                local_pid=l, process_start_ns=start, kernel_ppid=pk,
                local_ppid=pl, parent_start_ns=ps,
                process_identity=self.identity(l,start),
                parent_process_identity=self.identity(pl,ps),
                observation='sched_process_fork'))
            return
        if not line.startswith(('NG_EXEC3|', 'NG_EXEC3P|', 'NG_TCP43|', 'NG_TCP63|')):
            return
        pieces = line.removesuffix('\n').split('|', 16)
        path_record = pieces[0] == 'NG_EXEC3P'
        if len(pieces) != (17 if path_record else 16):
            raise ValueError('invalid record field count')
        typ, context, a, b = pieces[0], pieces[1:14], pieces[14], pieces[15]
        c = self.context(context)
        key = c['process_identity']
        now = self.clock()
        while self.cache and now - next(iter(self.cache.values()))[0] > WINDOW:
            self.cache.popitem(last=False)
        if typ in ('NG_EXEC3', 'NG_EXEC3P'):
            name = LABELS[int(a)]
            if b not in ('0','1') or (b == '1' and name != '/usr/bin/curl'):
                raise ValueError('invalid upload flag')
            path = valid_upload_path(pieces[16]) if path_record and b == '1' else None
            extra = dict(upload_file_path=path, upload_file_path_source='execve_upload_argument', upload_file_path_verified=False) if path else {}
            self.cache.pop(key, None)  # invalidate any prior exec of this process
            if name == 'other':
                return
            if name == '/usr/bin/curl':
                self.cache[key] = (now, b == '1', extra)
                while len(self.cache) > MAX_CACHE:
                    self.cache.popitem(last=False)
            self.emit(dict(c, event_type='linux_process_execution', process_name=name,
                           upload_candidate=b == '1', observation='execve_entry_attempt', **extra))
            return
        if typ == 'NG_TCP43':
            ip, port, family, name = str(ipaddress.IPv4Address(a)), int(b), 'IPv4', 'curl'
        else:
            name = a
            if name not in ('curl','python3'):
                raise ValueError('unexpected network process')
            data = bytes.fromhex(b)
            if len(data) != 28 or struct.unpack_from('<H', data)[0] != socket.AF_INET6:
                raise ValueError('invalid IPv6 sockaddr')
            ip, port, family = socket.inet_ntop(socket.AF_INET6, data[8:24]), struct.unpack_from('!H',data,2)[0], 'IPv6'
        if not 0 <= port <= 65535:
            raise ValueError('invalid port')
        network = dict(c, process_name=name, destination_ip=ip, destination_port=port, address_family=family)
        self.emit(dict(network, event_type='linux_tcp_connection_attempt'))
        previous = self.cache.get(key)
        if name == 'curl' and previous and previous[1] and 0 <= now-previous[0] <= WINDOW:
            self.emit(dict(network, event_type='linux_upload_connection_candidate',
                           process_name='/usr/bin/curl', correlation='execve_pid_tcp',
                           correlation_identity='boot_namespace_local_pid_start_ns', transfer_confirmed=False, **previous[2]))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--log', type=Path, default=Path.home()/'nullguard/logs/linux_ebpf_events.jsonl')
    p.add_argument('--namespace', type=int, default=None)
    args = p.parse_args()
    ns = args.namespace if args.namespace is not None else Path('/proc/self/ns/pid').stat().st_ino
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with args.log.open('a', encoding='utf-8', buffering=1) as log:
        def emit(event):
            event.update(timestamp_utc=datetime.now(timezone.utc).isoformat(), source='linux_ebpf')
            line = json.dumps(event, ensure_ascii=False)
            log.write(line+'\n')
            print(line, flush=True)
        collector = Collector(boot, ns, emit)
        for raw in sys.stdin:
            try:
                record = json.loads(raw)
                if isinstance(record, dict) and record.get('type') == 'printf' and isinstance(record.get('data'), str):
                    collector.consume(record['data'])
            except (ValueError, KeyError, TypeError, struct.error) as error:
                print(f'NG-COLLECTOR5 INVALID: {error}', file=sys.stderr, flush=True)

if __name__ == '__main__':
    main()
