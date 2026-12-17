"""Audit the complete delay grid and separate synchronization from maintenance."""
import json
import statistics
import sys
from pathlib import Path


def times(values):
    xs = [v for v in values if v is not None]
    if not xs:
        return None
    return dict(min=min(xs), median=statistics.median(xs), max=max(xs),
                mean=round(statistics.mean(xs), 2))


def delta(t, methods, field):
    return sum(t["final"].get(m, [0,0])[field]-t["first"].get(m, [0,0])[field]
               for m in methods)


rows = [json.loads(s[6:]) for s in Path(sys.argv[1]).read_text().splitlines()
        if s.startswith("TRIAL ")]
windows = (5,10,30)
outages = (2,5,10,15,25,40)
grid = {(w,o,w*1000+250+500*i) for w in windows for o in outages for i in range(10)}
if len(rows)!=len(grid) or {(r["window"],r["outage"],r["delay_ms"]) for r in rows}!=grid:
    raise ValueError("Incomplete or duplicated grid")

methods = ("ListKeys","KeyList","FindValue","FindValueHit")
for r in rows:
    ok = r["fetched_ms"] is not None
    if (r["selected"] != 9+int(ok) or r["healthy_ms"] < r["returned_ms"]
            or not 0 <= r["returned_ms"]-1000*r["outage"] < 100
            or abs(r["finished_ms"]-r["delay_ms"]) > 100
            or delta(r,("FindValue",),0)!=int(ok)
            or delta(r,("ListKeys",),0)!=r["selected"]
            or delta(r,("KeyList",),0)!=r["selected"]):
        raise ValueError(r)


def report(subset):
    return dict(n=len(subset), recovered=sum(t["fetched_ms"] is not None for t in subset),
                healthy_ms=times(t["healthy_ms"] for t in subset),
                fetched_ms=times(t["fetched_ms"] for t in subset),
                retry_datagrams=times(delta(t,methods,0) for t in subset),
                retry_bytes=times(delta(t,methods,1) for t in subset),
                probe_bytes=times(delta(t,("Ping","Pong"),1) for t in subset))


out = dict(first_ms=times(t["first_ms"] for t in rows),
           windows={w:report([t for t in rows if t["window"]==w]) for w in windows},
           by_outage={o:dict(healthy_ms=times(t["healthy_ms"] for t in rows if t["outage"]==o),
                             recovered=[sum(t["fetched_ms"] is not None for t in rows
                                            if t["window"]==w and t["outage"]==o) for w in windows])
                      for o in outages},
           by_result={label:report([t for t in rows if (t["fetched_ms"] is not None)==ok])
                      for label,ok in (("hit",True),("miss",False))})
print(json.dumps(out,indent=2))
