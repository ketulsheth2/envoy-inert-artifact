# Candidate law: on HTTP/2 the body is delivered in max-frame-size chunks; the last chunk carries
# END_STREAM. ext_authz buffers only the NON-terminal chunks against the watermark, so
#     413  iff  F * (ceil(B/F) - 1) > L
# with F = 16384 (HTTP/2 default SETTINGS_MAX_FRAME_SIZE).
# HTTP/1.1 control:  413 iff B > L   (exact)
import math
F = 16384

def h2(B, L):
    if B == 0: return 200
    pre = F * (math.ceil(B / F) - 1)   # bytes arriving before END_STREAM
    return 413 if pre > L else 200

def h1(B, L):
    return 413 if B > L else 200

# Every observation from all three experiment runs.
obs = []
# run 1 (published control), limit 32
for B in [0,1,16,31,32,33,48,70]:
    obs.append((32, B, 200 if B<=32 else 413, 200))
# run 2 (multiframe), limit 65536
for B,a,b in [(32768,200,200),(65535,200,200),(65536,200,200),
              (65537,413,200),(100000,413,413),(200000,413,413)]:
    obs.append((65536,B,a,b))
# run 3a limit 32
for B,a,b in [(1024,413,200),(16384,413,200),(32768,413,413),(65535,413,413),
              (65536,413,413),(65537,413,413),(98304,413,413),(131072,413,413)]:
    obs.append((32,B,a,b))
# run 3b limit 1024
for B,a,b in [(1024,200,200),(16384,413,200),(32768,413,413),(65535,413,413),
              (65536,413,413),(65537,413,413),(98304,413,413),(131072,413,413)]:
    obs.append((1024,B,a,b))
# run 3c limit 65536
for B,a,b in [(65537,413,200),(70000,413,200),(80000,413,200),(90000,413,413),(98304,413,413)]:
    obs.append((65536,B,a,b))

bad1 = bad2 = 0
print(f"{'limit':>7} {'body':>8} | {'H1 obs':>6} {'pred':>5} | {'H2 obs':>6} {'pred':>5}")
for L,B,o1,o2 in obs:
    p1, p2 = h1(B,L), h2(B,L)
    m1 = '' if p1==o1 else '  <-- H1 MISMATCH'
    m2 = '' if p2==o2 else '  <-- H2 MISMATCH'
    if m1: bad1+=1
    if m2: bad2+=1
    print(f"{L:>7} {B:>8} | {o1:>6} {p1:>5} | {o2:>6} {p2:>5}{m1}{m2}")
print(f"\nobservations: {len(obs)}   H1 mismatches: {bad1}   H2 mismatches: {bad2}")
if bad1==0 and bad2==0:
    print("\nMODEL FITS EVERY OBSERVATION.")
    print("Effective HTTP/2 bound = F * (floor(L/F) + 1)  i.e. L rounded UP to the next frame multiple:")
    for L in [32,1024,16383,16384,16385,65536]:
        print(f"    limit {L:>6} -> effective HTTP/2 bound {F*(L//F+1):>7}  (overshoot {F*(L//F+1)-L})")
