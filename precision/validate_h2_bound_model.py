# Candidate law: on HTTP/2 the body is delivered in frames of size f; the last frame carries
# END_STREAM. ext_authz buffers only the NON-terminal frames against the watermark, so
#     413  iff  f * (ceil(B/f) - 1) > L
# Equivalently the effective bound is L_eff(f) = f * (floor(L/f) + 1).
#
# f is the frame size the SENDER chooses, bounded above by the peer's SETTINGS_MAX_FRAME_SIZE
# (F = 16384 by default, RFC 9113 s4.2). Runs 1-3 all used makeRequestWithBody, which hands the codec
# the whole body at once, so the codec emitted maximal frames and f = F throughout. Run 4 drives the
# encoder directly to set f explicitly, which is what tests the general form rather than the f = F
# special case.
# HTTP/1.1 control:  413 iff B > L   (exact, no frames)
import math
F = 16384

def h2(B, L, f=F):
    if B == 0: return 200
    pre = f * (math.ceil(B / f) - 1)   # bytes arriving before END_STREAM
    return 413 if pre > L else 200

def h1(B, L):
    return 413 if B > L else 200

# Every observation from all four experiment runs, as (limit, body, h1_status, h2_status, frame).
obs = []
def add(L, B, a, b, f=F):
    obs.append((L, B, a, b, f))

# run 1 (published control), limit 32
for B in [0,1,16,31,32,33,48,70]:
    add(32, B, 200 if B<=32 else 413, 200)
# run 2 (multiframe), limit 65536
for B,a,b in [(32768,200,200),(65535,200,200),(65536,200,200),
              (65537,413,200),(100000,413,413),(200000,413,413)]:
    add(65536,B,a,b)
# run 3a limit 32
for B,a,b in [(1024,413,200),(16384,413,200),(32768,413,413),(65535,413,413),
              (65536,413,413),(65537,413,413),(98304,413,413),(131072,413,413)]:
    add(32,B,a,b)
# run 3b limit 1024
for B,a,b in [(1024,200,200),(16384,413,200),(32768,413,413),(65535,413,413),
              (65536,413,413),(65537,413,413),(98304,413,413),(131072,413,413)]:
    add(1024,B,a,b)
# run 3c limit 65536
for B,a,b in [(65537,413,200),(70000,413,200),(80000,413,200),(90000,413,413),(98304,413,413)]:
    add(65536,B,a,b)

# ---------------------------------------------------------------------------------------------
# run 4: frame-size dependence. L = 1024 throughout; only the client's framing changes. This is the
# arm that distinguishes "F because the protocol says so" from "f because the sender chose it".
SWEEP = [1024,1100,1152,1153,1200,2000,2048,2049,2100,3000,8192,16384,16385,17000,20000]
# 4a: maximal frames (the legacy path), flip observed at 16385
for B in SWEEP:
    add(1024, B, 200 if B<=1024 else 413, 200 if B<=16384 else 413, F)
# 4b: f = 1024, flip observed at 2049
for B in SWEEP:
    add(1024, B, 200 if B<=1024 else 413, 200 if B<=2048 else 413, 1024)
# 4c: f = 128, flip observed at 1153
for B in SWEEP:
    add(1024, B, 200 if B<=1024 else 413, 200 if B<=1152 else 413, 128)

bad1 = bad2 = 0
print(f"{'limit':>7} {'frame':>6} {'body':>8} | {'H1 obs':>6} {'pred':>5} | {'H2 obs':>6} {'pred':>5}")
for L,B,o1,o2,f in obs:
    p1, p2 = h1(B,L), h2(B,L,f)
    m1 = '' if p1==o1 else '  <-- H1 MISMATCH'
    m2 = '' if p2==o2 else '  <-- H2 MISMATCH'
    if m1: bad1+=1
    if m2: bad2+=1
    print(f"{L:>7} {f:>6} {B:>8} | {o1:>6} {p1:>5} | {o2:>6} {p2:>5}{m1}{m2}")
print(f"\nobservations: {len(obs)}   H1 mismatches: {bad1}   H2 mismatches: {bad2}")

# Rival forms, kept so the fit is a discrimination and not just a curve that happens to pass.
def rival_ceil(B,L,f):            # f*ceil(B/f) > L  -- ignores the END_STREAM exemption
    return 413 if (f*math.ceil(B/f) if B else 0) > L else 200
def rival_exact(B,L,f):           # B > L  -- i.e. HTTP/2 behaves like HTTP/1.1
    return 413 if B > L else 200
def rival_window(B,L,f):          # threshold at the 65536 flow-control window, limit-independent
    return 413 if B > 65536 else 200
print("\nRival forms on the same 80 observations (lower is better):")
for name, fn in [("f*(ceil(B/f)-1) > L   [ours]", lambda B,L,f: h2(B,L,f)),
                 ("f*ceil(B/f) > L", rival_ceil),
                 ("B > L  (no quantisation)", rival_exact),
                 ("B > 65536 (window)", rival_window)]:
    miss = sum(1 for L,B,o1,o2,f in obs if fn(B,L,f) != o2)
    print(f"    {name:<30} mismatches: {miss:>2}/{len(obs)}")

if bad1==0 and bad2==0:
    print("\nMODEL FITS EVERY OBSERVATION.")
    print("Effective bound = f * (floor(L/f) + 1), f = the sender's frame size.")
    print("  At f = F = 16384 (maximal frames, the permissive extreme):")
    for L in [32,1024,16383,16384,16385,65536]:
        print(f"    limit {L:>6} -> effective bound {F*(L//F+1):>7}  (overshoot {F*(L//F+1)-L})")
    print("  At L = 1024, varying the sender's frame size:")
    for f in [16384,1024,128,16,1]:
        print(f"    f {f:>6} -> effective bound {f*(1024//f+1):>7}")
