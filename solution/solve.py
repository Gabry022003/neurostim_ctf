#!/usr/bin/env python3
import hashlib
import math
import os
import random
import secrets
import socket
import sys

MAGIC = b"NS3\x01"
OP_HELLO = 0x00
OP_CALIB = 0x11
OP_CHAL = 0x33
OP_OVERRIDE = 0x44
OP_SELFCHECK = 0x55
OP_QUIT = 0x66

PLEN = 9
DLEN = 37
SLEN = 16
DS_SIG = b"dmi-sig-v1"
DS_GRANT = b"dmi-g2-grant-v1"
DS_SELFTEST = b"dmi-g2-selftest-v1"


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


ZERO_SESS = b"\x00" * 8


def mask_payload(op: int, session: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    pos = 0
    blk = 0
    while pos < len(data):
        ks = hashlib.sha256(session + bytes([op, blk & 0xFF])).digest()
        take = min(32, len(data) - pos)
        for j in range(take):
            out[pos + j] = data[pos + j] ^ ks[j]
        pos += take
        blk += 1
    return bytes(out)


def pack_frame(op: int, payload: bytes, session: bytes) -> bytes:
    masked = mask_payload(op, session, payload)
    body = MAGIC + bytes([op]) + len(masked).to_bytes(2, "big") + masked
    return body + crc16_ccitt(body).to_bytes(2, "big")


def read_exact(rf, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = rf.read(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(rf, session: bytes):
    hdr = read_exact(rf, 7)
    if hdr[:4] != MAGIC:
        raise ValueError("bad magic")
    op = hdr[4]
    plen = int.from_bytes(hdr[5:7], "big")
    rest = read_exact(rf, plen + 2)
    masked, crc_b = rest[:plen], rest[plen:]
    if int.from_bytes(crc_b, "big") != crc16_ccitt(hdr + masked):
        raise ValueError("bad crc")
    return op, mask_payload(op, session, masked)


class BinaryConn:
    def __init__(self, host: str, port: int):
        self.s = socket.create_connection((host, port))
        self.rf = self.s.makefile("rb")
        self.wf = self.s.makefile("wb")
        op, hello = read_frame(self.rf, ZERO_SESS)
        assert op == OP_HELLO and len(hello) >= 8
        self.session = hello[:8]
        self.fw_tag = hello[8:].decode(errors="replace")

    def rpc(self, op: int, payload: bytes = b""):
        self.wf.write(pack_frame(op, payload, self.session))
        self.wf.flush()
        rop, rpay = read_frame(self.rf, self.session)
        assert rop == (op | 0x80), f"unexpected reply op {rop:#x}"
        return rpay

    def close(self):
        try:
            self.wf.write(pack_frame(OP_QUIT, b"", self.session))
            self.wf.flush()
        except Exception:
            pass
        self.s.close()


def pnorm(a, p):
    a = [c % p for c in a]
    while a and a[-1] == 0:
        a.pop()
    return a


def pdeg(a):
    return len(a) - 1


def padd(a, b, p):
    n = max(len(a), len(b))
    return pnorm([(a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) for i in range(n)], p)


def psub(a, b, p):
    n = max(len(a), len(b))
    return pnorm([(a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0) for i in range(n)], p)


def pscale(a, s, p):
    return pnorm([c * s % p for c in a], p)


def pmul(a, b, p):
    if not a or not b:
        return []
    r = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                r[i + j] = (r[i + j] + ai * bj) % p
    return pnorm(r, p)


def pdivmod(a, b, p):
    a, b = pnorm(a, p), pnorm(b, p)
    if pdeg(a) < pdeg(b):
        return [], a
    inv_lead = pow(b[-1], -1, p)
    q = [0] * (pdeg(a) - pdeg(b) + 1)
    r = a[:]
    while pnorm(r, p) and pdeg(pnorm(r, p)) >= pdeg(b):
        r = pnorm(r, p)
        shift = pdeg(r) - pdeg(b)
        coef = r[-1] * inv_lead % p
        q[shift] = coef
        for i, bi in enumerate(b):
            r[i + shift] = (r[i + shift] - coef * bi) % p
    return pnorm(q, p), pnorm(r, p)


def pmod(a, b, p):
    return pdivmod(a, b, p)[1]


def pmonic(a, p):
    a = pnorm(a, p)
    return pscale(a, pow(a[-1], -1, p), p) if a else a


def pegcd(a, b, p):
    old_r, r = pnorm(a, p), pnorm(b, p)
    old_s, s = [1], []
    old_t, t = [], [1]
    while pnorm(r, p):
        q, _ = pdivmod(old_r, r, p)
        old_r, r = r, psub(old_r, pmul(q, r, p), p)
        old_s, s = s, psub(old_s, pmul(q, s, p), p)
        old_t, t = t, psub(old_t, pmul(q, t, p), p)
    if old_r:
        inv = pow(old_r[-1], -1, p)
        old_r, old_s, old_t = pscale(old_r, inv, p), pscale(old_s, inv, p), pscale(old_t, inv, p)
    return old_r, old_s, old_t


def pgcd(a, b, p):
    return pegcd(a, b, p)[0]


class JacobianG2:
    def __init__(self, f, p):
        self.f = pnorm(f, p)
        self.p = p
        self.g = 2

    def zero(self):
        return ([1], [])

    def neg(self, D):
        u, v = D
        return (pnorm(u, self.p), pmod(pscale(v, self.p - 1, self.p), u, self.p) if u != [1] else [])

    def add(self, D1, D2):
        p, f = self.p, self.f
        u1, v1 = pnorm(D1[0], p), pnorm(D1[1], p)
        u2, v2 = pnorm(D2[0], p), pnorm(D2[1], p)
        d1, e1, e2 = pegcd(u1, u2, p)
        d, c1, c2 = pegcd(d1, padd(v1, v2, p), p)
        s1, s2, s3 = pmul(c1, e1, p), pmul(c1, e2, p), c2
        u, rem = pdivmod(pmul(u1, u2, p), pmul(d, d, p), p)
        assert rem == []
        num = padd(
            padd(pmul(pmul(s1, u1, p), v2, p), pmul(pmul(s2, u2, p), v1, p), p),
            pmul(s3, padd(pmul(v1, v2, p), f, p), p),
            p,
        )
        v, rem = pdivmod(num, d, p)
        assert rem == []
        v = pmod(v, u, p)
        u = pmonic(u, p)
        while pdeg(u) > self.g:
            unew, rem = pdivmod(psub(f, pmul(v, v, p), p), u, p)
            assert rem == []
            unew = pmonic(unew, p)
            v = pmod(pscale(v, p - 1, p), unew, p)
            u = unew
        u = pmonic(u, p)
        v = pmod(v, u, p) if u != [1] else []
        return (u, v)

    def dbl(self, D):
        return self.add(D, D)

    def mul(self, k, D):
        R, Q = self.zero(), D
        k = int(k)
        if k < 0:
            k, Q = -k, self.neg(Q)
        while k:
            if k & 1:
                R = self.add(R, Q)
            Q = self.dbl(Q)
            k >>= 1
        return R


def enc_pt(J, D):
    u, v = pnorm(D[0], J.p), pnorm(D[1], J.p)
    du = len(u) - 1
    u0 = u[0] if len(u) > 0 else 0
    u1 = u[1] if len(u) > 1 else 0
    v0 = v[0] if len(v) > 0 else 0
    v1 = v[1] if len(v) > 1 else 0
    out = bytes([du & 0xFF])
    for x in (u0, u1, v0, v1):
        out += (x % J.p).to_bytes(PLEN, "big")
    return out


def dec_pt(J, buf):
    assert len(buf) == DLEN
    du = buf[0]
    u0, u1, v0, v1 = [int.from_bytes(buf[1 + i * PLEN:1 + (i + 1) * PLEN], "big") for i in range(4)]
    if du == 0:
        return ([1], [])
    if du == 1:
        return (pnorm([u0, 1], J.p), pnorm([v0], J.p))
    return (pnorm([u0, u1, 1], J.p), pnorm([v0, v1], J.p))


def sig_digest_int(R_raw: bytes, Q_raw: bytes, msg: bytes) -> int:
    h = hashlib.sha256(DS_SIG)
    for chunk in (R_raw, Q_raw, msg):
        h.update(len(chunk).to_bytes(2, "big"))
        h.update(chunk)
    return int.from_bytes(h.digest(), "big")


def sqrt_mod(n, p):
    n %= p
    if n == 0:
        return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(n, q, p), pow(n, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, b * b % p
        t = t * c % p
        r = r * b % p
    return r


def is_prime(n):
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def pollard_rho(n):
    if n % 2 == 0:
        return 2
    while True:
        c = random.randrange(1, n)
        x = y = random.randrange(2, n)
        d = 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d


def factorint(n):
    fac = {}
    for d in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67):
        while n % d == 0:
            fac[d] = fac.get(d, 0) + 1
            n //= d
    stack = [n] if n > 1 else []
    while stack:
        m = stack.pop()
        if m == 1:
            continue
        if is_prime(m):
            fac[m] = fac.get(m, 0) + 1
        else:
            d = pollard_rho(m)
            stack.extend((d, m // d))
    return dict(sorted(fac.items()))


def ppowmod(base, exp, mod, p):
    res, b = [1], pmod(base, mod, p)
    while exp:
        if exp & 1:
            res = pmod(pmul(res, b, p), mod, p)
        b = pmod(pmul(b, b, p), mod, p)
        exp >>= 1
    return res


def find_roots(poly, p):
    xp = ppowmod([0, 1], p, poly, p)
    f = pgcd(poly, psub(xp, [0, 1], p), p)
    roots = []

    def split(h):
        d = pdeg(h)
        if d <= 0:
            return
        if d == 1:
            roots.append((-h[0]) % p)
            return
        while True:
            a = random.randrange(p)
            q = ppowmod([a, 1], (p - 1) // 2, h, p)
            g1 = pgcd(h, psub(q, [1], p), p)
            if 0 < pdeg(g1) < d:
                g2, _ = pdivmod(h, g1, p)
                split(g1)
                split(g2)
                return

    split(f)
    return roots


def poly_shift(poly, t0, p):
    res, pow_s, base = [], [1], [t0 % p, 1]
    for coeff in poly:
        res = padd(res, pscale(pow_s, coeff, p), p)
        pow_s = pmul(pow_s, base, p)
    return res


def cubic_to_sw(a2, a1, a0, p):
    inv3, inv27 = pow(3, -1, p), pow(27, -1, p)
    A = (a1 - a2 * a2 * inv3) % p
    B = (2 * pow(a2, 3, p) * inv27 - a1 * a2 * inv3 + a0) % p
    return A, B


def recover_split(g, p):
    for t0 in find_roots(g, p):
        gs = poly_shift(g, t0, p)
        h0, h1, h2, h3, h4 = gs[1:]
        assert h4 == 1
        c_cands = []
        if h3 != 0:
            c = (h1 * pow(h3, -1, p)) % p
            if (c * c) % p == h0:
                c_cands.append(c)
        elif h1 == 0:
            sc = sqrt_mod(h0, p)
            if sc is not None:
                c_cands.extend([sc, (-sc) % p])
        for c in c_cands:
            alpha = sqrt_mod(c, p)
            if alpha is None:
                continue
            q0 = (h2 - 2 * c) % p
            mk = lambda sh: cubic_to_sw((h3 + sh) % p, (q0 + sh * h3) % p, (sh * q0) % p, p)
            return t0, c, mk((2 * alpha) % p), mk((-2 * alpha) % p)
    raise RuntimeError("No split involution found")


def ec_add(P, Q, A, p):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def ec_neg(P, p):
    return None if P is None else (P[0], (-P[1]) % p)


def ec_mul(k, P, A, p):
    if k < 0:
        k, P = -k, ec_neg(P, p)
    R, Q = None, P
    while k:
        if k & 1:
            R = ec_add(R, Q, A, p)
        Q = ec_add(Q, Q, A, p)
        k >>= 1
    return R


def ec_rand_point(A, B, p):
    while True:
        x = random.randrange(p)
        y = sqrt_mod((pow(x, 3, p) + A * x + B) % p, p)
        if y:
            return (x, y)


def ec_count_sm(A, B, p):
    bound = 2 * math.isqrt(p) + 2
    m = math.isqrt(bound // 4) + 2
    lo, hi = p + 1 - bound, p + 1 + bound
    for _ in range(12):
        P = ec_rand_point(A, B, p)
        P2 = ec_add(P, P, A, p)
        table, cur = {}, None
        for j in range(m + 1):
            kx = None if cur is None else cur[0]
            if kx not in table:
                table[kx] = j
            cur = ec_add(cur, P2, A, p)
        Q0 = ec_mul(p + 1, P, A, p)
        giant = ec_mul(4 * m, P, A, p)
        neg_g = ec_neg(giant, p)
        max_i = (bound // 2) // (2 * m) + 2
        cands = set()
        pos = neg = Q0
        for i in range(max_i + 1):
            for si, pt in (((0, pos),) if i == 0 else ((i, pos), (-i, neg))):
                j = table.get(None if pt is None else pt[0])
                if j is not None:
                    for sgn in (1, -1):
                        cand = p + 1 + 4 * m * si + sgn * 2 * j
                        if lo <= cand <= hi and ec_mul(cand, P, A, p) is None:
                            cands.add(cand)
            if i == 0:
                pos, neg = ec_add(Q0, giant, A, p), ec_add(Q0, neg_g, A, p)
            else:
                pos, neg = ec_add(pos, giant, A, p), ec_add(neg, neg_g, A, p)
        if len(cands) == 1:
            return next(iter(cands))
        if len(cands) > 1:
            for _ in range(10):
                R = ec_rand_point(A, B, p)
                cands = {c for c in cands if ec_mul(c, R, A, p) is None}
                if len(cands) == 1:
                    return next(iter(cands))
    raise RuntimeError("Shanks-Mestre failed")


def dkey(D):
    return (tuple(D[0]), tuple(D[1]))


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TARGET_HOST", "127.0.0.1")
    port = int(sys.argv[2] if len(sys.argv) > 2 else os.environ.get("TARGET_PORT", "1338"))
    conn = BinaryConn(host, port)
    try:
        print(f"[*] Connected to {conn.fw_tag}, session={conn.session.hex()}")
        cal = conn.rpc(OP_CALIB)
        assert len(cal) == 7 * PLEN + 2 * DLEN
        p = int.from_bytes(cal[:PLEN], "big")
        g = [int.from_bytes(cal[(1 + i) * PLEN:(2 + i) * PLEN], "big") for i in range(6)]
        G_raw = cal[7 * PLEN:7 * PLEN + DLEN]
        Q_raw = cal[7 * PLEN + DLEN:]

        J = JacobianG2(g, p)
        Z = J.zero()
        G = dec_pt(J, G_raw)
        Q = dec_pt(J, Q_raw)

        sc = conn.rpc(OP_SELFCHECK)
        G2_raw = sc[:DLEN]
        sc_chal = sc[DLEN:DLEN + 16]
        sc_R_raw = sc[DLEN + 16:2 * DLEN + 16]
        sc_s = int.from_bytes(sc[2 * DLEN + 16:], "big")
        assert J.dbl(G) == dec_pt(J, G2_raw)
        sc_msg = DS_SELFTEST + b":0000000000000000:" + sc_chal.hex().encode()
        sc_e = sig_digest_int(sc_R_raw, Q_raw, sc_msg)
        assert J.mul(sc_s, G) == J.add(dec_pt(J, sc_R_raw), J.mul(sc_e, Q))
        print("[+] Stage 1: SELFCHECK verified")
    finally:
        conn.close()

    t_root, c_inv, E1, E2 = recover_split(g, p)
    n1 = ec_count_sm(*E1, p)
    n2 = ec_count_sm(*E2, p)
    NJ = None
    for cn1 in (n1, 2 * p + 2 - n1):
        for cn2 in (n2, 2 * p + 2 - n2):
            if J.mul(cn1 * cn2, G) == Z:
                n1, n2, NJ = cn1, cn2, cn1 * cn2
                break
        if NJ is not None:
            break
    assert NJ is not None
    facNJ = factorint(n1)
    for q, e in factorint(n2).items():
        facNJ[q] = facNJ.get(q, 0) + e
    N = NJ
    for q in sorted(facNJ):
        while N % q == 0 and J.mul(N // q, G) == Z:
            N //= q
    fac = {}
    tmp = N
    for q in sorted(facNJ):
        e = 0
        while tmp % q == 0:
            tmp //= q
            e += 1
        if e:
            fac[q] = e
    assert tmp == 1 and J.mul(N, G) == Z
    print(f"[+] Stage 2: #J={NJ}, N={N}")

    def dlog_pp(l, e):
        Gl = J.mul(N // l, G)
        m = math.isqrt(l) + 1
        table, cur = {}, Z
        for j in range(m):
            table[dkey(cur)] = j
            cur = J.add(cur, Gl)
        giant = J.neg(J.mul(m, Gl))

        def bsgs(target):
            cur = target
            for i in range(m + 1):
                k = table.get(dkey(cur))
                if k is not None:
                    return i * m + k
                cur = J.add(cur, giant)
            raise RuntimeError("BSGS failed")

        x, Gx = 0, Z
        for i in range(e):
            Qi = J.mul(N // (l ** (i + 1)), J.add(Q, J.neg(Gx)))
            x += bsgs(Qi) * (l ** i)
            Gx = J.mul(x, G)
        return x % (l ** e)

    d, mod = 0, 1
    for l, e in fac.items():
        r = dlog_pp(l, e)
        le = l ** e
        d = (d + mod * ((r - d) * pow(mod % le, -1, le) % le)) % (mod * le)
        mod *= le
    assert J.mul(d, G) == Q
    print(f"[+] Stage 3: d={d}")

    conn2 = BinaryConn(host, port)
    try:
        chal = conn2.rpc(OP_CHAL)
        assert len(chal) == 16
        msg = DS_GRANT + b":" + conn2.session.hex().encode() + b":" + chal.hex().encode()
        while True:
            k = secrets.randbelow(N - 1) + 1
            R = J.mul(k, G)
            if R == Z:
                continue
            R_raw = enc_pt(J, R)
            e_val = sig_digest_int(R_raw, Q_raw, msg) % N
            s = (k + e_val * d) % N
            if s != 0:
                break
        resp = conn2.rpc(OP_OVERRIDE, R_raw + s.to_bytes(SLEN, "big"))
        ok, text = resp[0], resp[1:].decode(errors="replace")
        print(f"[*] Stage 4: ok={ok} msg={text}")
        if ok == 1:
            print(f"\n[!!!] TICKET: {text}")
        else:
            sys.exit(1)
    finally:
        conn2.close()


if __name__ == "__main__":
    main()
