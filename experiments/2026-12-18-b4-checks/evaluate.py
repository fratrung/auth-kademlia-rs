"""Audit the design and group by activation policy, fan-out and seed state."""
from collections import defaultdict
import gzip
import json
from pathlib import Path
from statistics import mean, median
import sys


def load(path):
    with gzip.open(path, 'rt') as f:
        return [json.loads(line) for line in f]


def expected():
    for trial in range(3):
        for early in (False, True):
            for case in ('healthy', 'slow', 'isolated'):
                for width, same in [(1, False), (4, False), (16, False), (32, False), (32, True)]:
                    yield case, trial, early, width, same
            for case in ('seed', 'offline', 'return'):
                yield case, trial, early, 16, False
        yield 'stop', trial, True, 16, False
    for trial in range(15):
        for early in (False, True):
            for same in (False, True):
                for case in ('open', 'four'):
                    yield case, trial, early, 32, same


def audit(row):
    case = row['case']
    iso = row['initial_isolation']
    identity = (case, row['trial'], row['early'], row['width'], row['same'])

    def require(ok, label):
        if not ok:
            raise ValueError((identity, label))

    require(row['node'] == [13, 105, 67][row['trial'] % 3], 'receiver')
    require(row['after_stop'] == 0 and row['storage'] == 0, 'cleanup or unexpected copy')
    if case in ('offline', 'stop', 'return'):
        require(row['nearest'] == 0 and iso['direct']['miss'] and iso['live'] == 0
                and not iso['sync_started'], 'bootstrap with no seeds')
    else:
        require(row['nearest'] == 20 and iso is None, 'incomplete join')
    if case in ('offline', 'stop'):
        require(not row['reads'] and not row['live'] and not row['trace']['passes']
                and set(row['sent']) == {'Ping'}, 'unexpected network work')
    else:
        require(len(row['reads']) == row['width'] and row['trace']['finished']
                and row['live'] and not row['pending'], 'completion')
        for attempts in row['reads']:
            first = attempts[0]
            require(len(attempts) == 1 + int(first['during'] and first['miss']), 'retry count')
            require(row['early'] or not first['during'], 'baseline before join')
            if len(attempts) == 2:
                require(attempts[1]['start'] >= max(first['end'], row['joined'])
                        and not attempts[1]['during'], 'retry order')
            require(all(q['start'] <= q['end'] and q['ok'] != q['miss'] for q in attempts),
                    'incorrect record')
    return identity


def summarize(rows):
    calls = [a for r in rows for a in r['reads']]
    def stat(values):
        return dict(avg=round(mean(values), 2), median=round(median(values), 3), min=min(values), max=max(values))
    def ms(values):
        return stat([round(v / 1000, 3) for v in values])
    def traffic(r):
        return sum(m['bytes'] for m in r['sent'].values()) + sum(m[0] for m in r['peers_sent'].values())
    result = dict(runs=len(rows), reads=len(calls), valid=sum(a[-1]['ok'] for a in calls),
                  started_during=sum(a[0]['during'] for a in calls),
                  initial_misses=sum(a[0]['miss'] for a in calls),
                  retried_ok=sum(len(a)==2 and a[1]['ok'] for a in calls),
                  drop_runs=sum(r['drops'] > 0 for r in rows), drops=sum(r['drops'] for r in rows),
                  peak_rpc=stat([r['peak_rpc'] for r in rows]),
                  rss_kib=stat([r['final'][1] for r in rows]),
                  wire_kib=stat([round(traffic(r)/1024, 3) for r in rows]),
                  join_ms=ms([r['joined'] for r in rows]),
                  stop_ms=ms([r['stop_us'] for r in rows]))
    if calls:
        result.update(first_ms=ms([min(a[-1]['end'] for a in r['reads']) for r in rows]),
                      last_ms=ms([max(a[-1]['end'] for a in r['reads']) for r in rows]))
    if rows[0]['initial_isolation']:
        result.update(pending_at_join=stat([r['initial_isolation']['pending'] for r in rows]),
                      pending_before_stop=stat([r['pending'] for r in rows]),
                      pings=stat([r['sent']['Ping']['datagrams'] for r in rows]))
    return result


root = Path(sys.argv[1])
rows = load(root/'checks.gz') + load(root/'contrast.gz')
if sorted(map(audit, rows)) != sorted(expected()):
    raise ValueError('incomplete or duplicated scenarios')
groups = defaultdict(list)
for r in rows:
    policy = 'background' if r['early'] else 'wait'
    kind = 'same' if r['same'] else 'distinct'
    if r['case'] in ('open', 'four'):
        groups[f"{r['case']}/{policy}/combined/32"].append(r)
    groups[f"{r['case']}/{policy}/{kind}/{r['width']}"].append(r)
print(json.dumps({k:summarize(v) for k,v in sorted(groups.items())},indent=2))
