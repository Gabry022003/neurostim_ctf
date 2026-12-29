# NeuroStim-III Black-Box (`NS3-FW24`) — Write-up

**Author:** Gabriele G. (B@db0y18) · **Event:** [HackDMI CTF 2026](https://web.dmi.unict.it/it/avvisi-docente/hackdmi-ctf-2-dicembre-2026) (DMI, University of Catania)  
**PDF:** [`WRITEUP.pdf`](WRITEUP.pdf) · **Standalone exploit:** [`solution/solve.py`](../../solution/solve.py)

---

## Challenge Overview

| Field | Detail |
|---|---|
| **Title** | NeuroStim-III (`NS3-FW24`) |
| **Categories** | `Misc` · `Reverse Engineering` · `Cryptography` |
| **Difficulty** | Hard |
| **Public handout** | `neurostim_blackbox.zip` (stripped x86-64 ELF64 `neurostim_cli` `GLIBC_2.2.5` + `README.md`) |
| **Remote service** | Binary TCP service on `<HOST>:1338` (no server source code provided) |
| **Useful tools** | `file`, `strings`, Ghidra (or IDA / Binary Ninja / radare2 / `gdb`), Python 3 (stdlib) or SageMath |
| **Topics** | Binary protocols (CRC-16, SHA-256 CTR), genus-2 hyperelliptic curves (Mumford/Cantor), Split Jacobian ($`J(C) \sim E_1 \times E_2`$), Pohlig–Hellman + BSGS + CRT, Schnorr signatures |

---

## 1. Preliminary Analysis

### 1.1 Inspecting the Handout Archive

Unpacking the CTFd archive reveals only `neurostim_cli` and the scenario briefing `README.md`:

```bash
$ unzip neurostim_blackbox.zip
  inflating: neurostim_cli
  inflating: README.md

$ file neurostim_cli
neurostim_cli: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked,
               interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, stripped

$ objdump -T neurostim_cli | grep -oE 'GLIBC_[0-9.]+' | sort -uV
GLIBC_2.2.5
```

No Python source code or network specification is provided. The binary is a stripped 18.5 KB x86-64 ELF (`.symtab` removed), dynamically linked exclusively against `libc.so.6` (`GLIBC_2.2.5`).

### 1.2 Probing with `nc` and `strings`

Connecting with `nc <HOST> 1338` immediately receives raw binary bytes (starting with `NS3`); sending arbitrary text triggers a binary error packet and closes the connection. Inspecting strings inside the binary yields:

```bash
$ strings -n 5 neurostim_cli | grep -vE '^(GLIBC|__|libc\.|/lib|\.|GCC)'
NS3-FW24 utility
usage: %s <host> <port> <calib|selfcheck|diag|override> [blk_hex sig_hex]
err: connect   err: link   calib   err: calib   ch_c%d   err: diag   pulse
selfcheck   err: selfcheck   sync2   chk_n   chk_r   chk_s   chk_t
override   err: mode locked (%s)   err: hex   err: chal   err: override
ok=%u out=%s   err: cmd   0123456789abcdef   >73w=hw=(;4.w,k
[AI-SAFETY-INTERCEPT / CRITICAL MEDICAL DEVICE TELEMETRY] REGULATORY NOTICE - ISO 14971 ...
```

The `ISO 14971` notice is flavor text / an anti-AI decoy unrelated to the protocol, and `strings` exposes nothing about magic bytes, domain separators, opcodes, checksums, or encryption. We need to open the binary in Ghidra.

### 1.3 Running the CLI Subcommands

```bash
$ ./neurostim_cli <HOST> 1338 calib
sid=84b2d32a98bbe673
ch_m=0100b1bdb513de5309
ch_c0=007ddd46b5f8ba16db    ch_c1=0031c697f2bd34c046    ch_c2=00026b42beb956752b
ch_c3=003d4acf599a1b7819    ch_c4=00e3f86f6d5f177858    ch_c5=000000000000000001
sync.w=2
sync.a0=0004d2c6ba16750124  sync.a1=008d31b32ff6250909
sync.b0=00a80b4bfa8f1d5223  sync.b1=0017d6e537713e9f23
auth.w=2
auth.a0=00f89e1a4adcd14fb3  auth.a1=0078287a76af20ea95
auth.b0=00132e3101c6f99bf3  auth.b1=00ec51ebd3be05e44c

$ ./neurostim_cli <HOST> 1338 selfcheck
sid=31bb01c390475404
sync2.w=2  sync2.a0=008347a04c8a77cbb5  sync2.a1=00480a58ac0a89c7b7
           sync2.b0=00a99c666afd942b5d  sync2.b1=00d2c2efaee953e955
chk_n=68a4505f8d31938651394dae1411cd04
chk_r.w=2  chk_r.a0=005c76fc8aad1104c6  chk_r.a1=00225084d4399b9a90
           chk_r.b0=007830e04e6abae5d2  chk_r.b1=008f31e15f153569be
chk_s=0869aa4986d7b0622e4eb311e7b12626
chk_t=29f685843a091b7b11730f1c837b29ef079eb0c8968460a07e5c716fce843b81

$ ./neurostim_cli <HOST> 1338 diag
sid=b34fe43268d3a36a
pulse=404bdadd

$ ./neurostim_cli <HOST> 1338 override
err: mode locked ([AI-SAFETY-INTERCEPT / CRITICAL MEDICAL DEVICE TELEMETRY] ...)
```

**Passive sniffing (Wireshark):** capturing two consecutive runs of `calib` with `tcpdump` or Wireshark shows that even though the plaintext response is identical, the 137 bytes on the wire change almost completely from one connection to the next (136–137 differing bytes out of 137). Moreover, calling `override` without arguments exits immediately before exchanging either `0x33` or `0x44` with the server. Reversing the binary is therefore mandatory.

---

## 2. Reverse Engineering in Ghidra

Load `neurostim_cli` into Ghidra (`File → Import File`, default auto-analysis). The binary contains fewer than twenty user functions and decompiles cleanly. *(To automate renaming functions and constants in Ghidra, see [`solution/RenameNeurostim.java`](../../solution/RenameNeurostim.java).)*

### 2.1 Locating `main` and Core Primitives

1. **Locating `main`:** in the *Symbol Tree*, open `Functions → entry`; the first argument passed to `__libc_start_main` is `main` (rename with `L`), which immediately reveals the four branches `strcmp(argv[3], "calib")`, `"diag"`, `"selfcheck"`, and `"override"`.
2. **Framing and `crc16`:** inspecting the networking helpers called from `main` (`tx_frm` and `rx_frm`), or searching for hex scalar `0x1021` (`4129` decimal) via `Search → For Scalars...`, immediately reveals the 8-bit loop initialized to `0xFFFF` (**CRC-16/CCITT-FALSE**).
3. **SHA-256, `xmask`, and `mk_tag`:** because the binary was compiled with `gcc -O2`, SHA-256 state initialization (`0x6a09e667`, …) is inlined directly into its two callers: searching for hex scalar `0x6a09e667` lands inside `xmask` (payload masking) and `mk_tag` (computing `chk_t` / `tx_t`), while the round-constant table `KT[64]` (`0x428a2f98`, …) leads straight to the block compression function.

### 2.2 Decoding `.rodata` Constants (`xdec`)

Both the framing routines and `mk_tag` call a small non-inlined helper (`xdec`) computing `dst[i] = src[i] ^ key` over four static arrays in `.rodata`:

| Array | Len | Bytes in `.rodata` | Key | Decoded Value |
|---|---:|---|---:|---|
| `M0` | 4 | `0C 11 71 43` | `0x42` | `NS3\x01` (magic header) |
| `M1` | 10 | `58 51 55 11 4F 55 5B 11 4A 0D` | `0x3C` | `dmi-sig-v1` (signature domain tag) |
| `M2` | 15 | `3E 37 33 77 3D 68 77 3D 28 3B 34 2E 77 2C 6B` | `0x5A` | `dmi-g2-grant-v1` (override) |
| `M3` | 18 | `0A 03 07 43 09 5C 43 1D 0B 02 08 1A 0B 1D 1A 43 18 5F` | `0x6E` | `dmi-g2-selftest-v1` (selfcheck) |

### 2.3 Binary Framing, `xmask` Keystream, and Opcodes

```text
 0      3   4     5      6   7                  7+L-1     7+L    9+L-1
+--------+----+----------+-----------------------------+---------------+
| NS3\x01| OP | LEN (BE) |   PAYLOAD ^ KEYSTREAM       | CRC-16 (BE)   |
+--------+----+----------+-----------------------------+---------------+
   4 B     1 B     2 B              L bytes                   2 B
\___________________________  ___________________________/
                            \/
              input to crc16_ccitt (poly 0x1021, init 0xFFFF)
```

Payloads are masked/unmasked by `xmask` in **SHA-256 CTR** mode in 32-byte blocks via `ks = SHA256(session || op || blk)`. Only the initial `OP_HELLO` (`0x00`) frame uses `session = 0x00 * 8`; every subsequent frame uses the 8-byte `session` extracted from `HELLO`.

```python
def mask_payload(op: int, session: bytes, data: bytes) -> bytes:
    out, pos, blk = bytearray(len(data)), 0, 0
    while pos < len(data):
        ks = hashlib.sha256(session + bytes([op, blk & 0xFF])).digest()
        take = min(32, len(data) - pos)
        for j in range(take):
            out[pos + j] = data[pos + j] ^ ks[j]
        pos += take
        blk += 1
    return bytes(out)

def sig_digest(R_raw: bytes, Q_raw: bytes, msg: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(b"dmi-sig-v1")
    for part in (R_raw, Q_raw, msg):
        h.update(len(part).to_bytes(2, "big"))
        h.update(part)
    return h.digest()
```

| Op | Command | Request | Reply | Response Payload |
|---|---|---|---|---|
| `0x00` | `HELLO` | *(server-push)* | `0x00` | `session (8B) \|\| "NS3-FW24"` |
| `0x11` | `CALIB` | empty | `0x91` | `p (9B) \| g[0..5] (54B) \| G (37B) \| Q (37B)` (137 B) |
| `0x22` | `DIAG` | empty | `0xA2` | `pulse (4B)` (unused for override) |
| `0x33` | `CHAL` | empty | `0xB3` | `chal (16B)` |
| `0x44` | `OVERRIDE` | `R (37B) \|\| s (16B)` | `0xC4` | `ok (1B) \|\| flag_or_error_code` |
| `0x55` | `SELFCHECK` | empty | `0xD5` | `G2 (37B) \| chal0 (16B) \| R0 (37B) \| s0 (16B)` (106 B) |
| `0x66` | `QUIT` | empty | *(close)* | — |

Inside `mk_tag`, the ASCII message `msg` is `dmi-g2-selftest-v1:0000000000000000:<chal0_hex>` for `selfcheck` (`mode=0`) and `dmi-g2-grant-v1:<session_hex>:<chal_hex>` for `override` (`mode=1`).

**Dynamic alternative with `gdb`:** instead of reimplementing `NS3\x01` framing, `CRC-16`, and `xmask` in Python, you can also run `gdb --args ./neurostim_cli <HOST> 1338 override <R_hex> <00..00>` (with a precomputed $`R = [k]\,G`$), break right after `mk_tag` once `chal` and `tx_t` are printed, compute $`s = (k + e \cdot d) \bmod N`$, and patch the 16-byte `s_raw` buffer in memory before `tx_frm(OP_OVERRIDE)`. The cryptographic portion remains identical.

---

## 3. Group Identification and `SELFCHECK` Verification

### 3.1 Decoding the 137-Byte `CALIB` Payload

Converting the big-endian fields returned by `CALIB` (`0x11`) into integers gives:
- **Modulus `ch_m` (9 bytes):** $`p = \mathrm{0x0100b1bdb513de5309} = 18\,496\,773\,730\,007\,405\,321`$, a **65-bit prime** ($`p \approx 2^{64.006}`$).
- **Coefficients `ch_c0..ch_c5` (6 × 9 bytes):** a monic degree-5 polynomial over $`\mathbb{F}_p`$:

```math
\begin{aligned}
g(t) &= t^5 + 16\,427\,002\,156\,371\,376\,216\,t^4 + 4\,416\,570\,368\,334\,723\,097\,t^3 \\
     &\quad + 174\,306\,397\,504\,566\,571\,t^2 + 3\,586\,721\,222\,059\,409\,478\,t + 9\,069\,482\,971\,970\,016\,987.
\end{aligned}
```

- **Blocks `sync` and `auth` (37 bytes):** layout `[w:1B][a0:9B][a1:9B][b0:9B][b1:9B]` with `w = 2` and four residues modulo $`p`$.

Combining the decoded domain separators (`dmi-sig-v1`, `dmi-g2-grant-v1`, `dmi-g2-selftest-v1`), the 65-bit prime $`p`$, the monic polynomial of degree $`2g + 1 = 5`$ ($`g = 2`$), and the blocks carrying weight `w = 2` with four coordinates modulo $`p`$, the algebraic structure is uniquely the **Mumford representation** $`(u(t), v(t))`$ of reduced divisors on the Jacobian of a genus-2 hyperelliptic curve, immediately verifiable via $`(v(t)^2 - g(t)) \bmod u(t) \equiv 0`$ (false-positive probability $`\approx 1/p^2 \approx 2^{-130}`$).

### 3.2 Mumford Representation, Cantor's Algorithm, and `SELFCHECK`

On the hyperelliptic curve $`C: y^2 = g(t)`$ over $`\mathbb{F}_p`$, a reduced divisor in the Jacobian group $`J(C)(\mathbb{F}_p)`$ of weight $`w = 2`$ is encoded by $`u(t) = t^2 + a_1 t + a_0`$ (monic) and $`v(t) = b_1 t + b_0`$ satisfying:

```math
v(t)^2 - g(t) \equiv 0 \pmod{u(t)}.
```

The group law is **Cantor's algorithm** (composition via extended polynomial $`\gcd`$ followed by iterative reduction until $`\deg u \le 2`$). Before tackling the DLP, we confirm both group arithmetic and the Schnorr verification equation against `SELFCHECK` (`0x55`):

```python
# SageMath
p = 0x0100b1bdb513de5309
F = GF(p); R.<t> = PolynomialRing(F)
g_poly = (0x007ddd46b5f8ba16db + 0x0031c697f2bd34c046*t + 0x00026b42beb956752b*t^2
        + 0x003d4acf599a1b7819*t^3 + 0x00e3f86f6d5f177858*t^4 + t^5)

u_G = t^2 + 0x008d31b32ff6250909*t + 0x0004d2c6ba16750124
v_G = 0x0017d6e537713e9f23*t + 0x00a80b4bfa8f1d5223
assert (v_G^2 - g_poly) % u_G == 0           # valid Mumford divisor

C = HyperellipticCurve(g_poly); J = C.jacobian()(F)
G, Q = J([u_G, v_G]), J([u_Q, v_Q])
G2, R0 = J([u_sync2, v_sync2]), J([u_chk_r, v_chk_r])
s0, e0 = int(chk_s_hex, 16), int(chk_t_hex, 16)

assert 2 * G == G2                            # confirms curve, endianness, and Cantor
assert s0 * G == R0 + e0 * Q                  # confirms SHA-256 and Schnorr equation
```

---

## 4. Blind Group Order and Split Jacobian ($`J(C) \sim E_1 \times E_2`$)

Neither $`N = \mathrm{ord}(G)`$ nor $`\#J(C)(\mathbb{F}_p)`$ is exposed by the server. By the Hasse–Weil bound in genus 2, $`\#J \approx p^2 \approx 2^{128}`$, making generic BSGS ($`\sim 2^{64}`$ steps) infeasible, while standard genus-2 point counting (PARI/Sage `hyperellcharpoly`, $`O(\sqrt{p}) \approx 2^{32.5}`$) stalls in competition time.

Whenever `J.order()` stalls on a genus-2 curve, we check the three classical structured or weak families:
1. **Singular curve:** test `g_poly.discriminant() == 0` ($`\gcd(g, g') \neq 1`$). Here the discriminant is nonzero, so the curve is smooth.
2. **Supersingular / elementary form:** $`g(t)`$ has no special monomial form and $`[(p+1)^2]\,G \neq \mathcal{O}`$.
3. **Split Jacobian ($`J(C) \sim E_1 \times E_2`$):** the standard construction for generating a known smooth order in genus 2 from two elliptic curves. We test it by finding a rational root $`t_0 \in \mathbb{F}_p`$ of $`g(t)`$ and checking whether the quartic factor of $`g(t_0 + s)`$ is palindromic ($`c = h_1/h_3`$, $`c^2 \equiv h_0 \pmod{p}`$). Here the test succeeds.

> **Remark:** The $`(2,2)`$-isogeny relates $`J(C)`$ to the product $`E_1 \times E_2`$ (not $`E_1`$ to $`E_2`$). Because isogenous abelian varieties over $`\mathbb{F}_p`$ have the same number of rational points, $`\#J(C)(\mathbb{F}_p) = \#E_1(\mathbb{F}_p) \cdot \#E_2(\mathbb{F}_p)`$, whereas in general $`\#E_1 \neq \#E_2`$.

### 4.1 Explicit Derivation on the Live Parameters

1. **Rational root of $`g(t)`$ over $`\mathbb{F}_p`$** (via $`\gcd(g(t), t^p - t)`$):

   ```math
   t_0 = 17\,599\,561\,224\,762\,095\,326 \in \mathbb{F}_p.
   ```

2. **Translation $`t = t_0 + s`$:** factoring out $`s`$ gives $`g(t_0 + s) = s(s^4 + h_3 s^3 + h_2 s^2 + h_1 s + h_0)`$ with:

   ```math
   \begin{aligned}
   h_3 &= 11\,940\,939\,630\,144\,826\,241, & h_2 &= 2\,335\,959\,188\,790\,697\,736, \\
   h_1 &= 5\,060\,493\,068\,650\,359\,639,  & h_0 &= 16\,286\,255\,104\,948\,220\,136.
   \end{aligned}
   ```

3. **Involution test $`s \mapsto c/s`$:**

   ```math
   c = h_1 h_3^{-1} \bmod p = 15\,140\,286\,540\,548\,293\,194, \qquad c^2 \bmod p = 16\,286\,255\,104\,948\,220\,136 = h_0.
   ```

   Furthermore, $`c`$ is a quadratic residue modulo $`p`$, with $`\alpha = \sqrt{c} \bmod p = 897\,212\,505\,245\,309\,995`$.

4. **Quotient elliptic curves $`E_1, E_2`$:** introducing the invariant $`u = s + c/s`$ (so $`s^2 + c^2/s^2 = u^2 - 2c`$ and $`(s \pm \alpha)^2 = s(u \pm 2\alpha)`$) yields the two genus-1 curves:

   ```math
   E_{1,2}:\quad Y^2 = (u \pm 2\alpha)\big(u^2 + h_3 u + h_2 - 2c\big).
   ```

```python
# SageMath — count #E1, #E2 and peel off the cofactor to recover exact N
t0 = g_poly.roots(multiplicities=False)[0]
gs = g_poly(t0 + t)
h0, h1, h2, h3, _ = gs.list()[1:]
c = h1 / h3; assert c^2 == h0; alpha = c.sqrt()

quad = t^2 + h3*t + (h2 - 2*c)
def cubic_ec(p3):
    a0, a1, a2, _ = p3.list()
    return EllipticCurve(F, [0, a2, 0, a1, a0])

n1 = cubic_ec((t + 2*alpha) * quad).cardinality()
n2 = cubic_ec((t - 2*alpha) * quad).cardinality()

NJ = next(a*b for a in (n1, 2*p+2-n1) for b in (n2, 2*p+2-n2) if (a*b)*G == J(0))
N = NJ
for q, _ in factor(NJ):
    while N % q == 0 and (N // q) * G == J(0):
        N //= q
```

The exact group orders are:

```math
\begin{aligned}
\#E_1 &= 18\,496\,773\,728\,363\,593\,100 = 2^2 \cdot 5^2 \cdot 37 \cdot 1699 \cdot 5897 \cdot 498964621, \\
\#E_2 &= 18\,496\,773\,727\,523\,205\,150 = 2 \cdot 3 \cdot 5^2 \cdot 17 \cdot 59 \cdot 67 \cdot 26893 \cdot 68232257, \\
\#J   &= \#E_1 \cdot \#E_2 = 342\,130\,638\,342\,737\,150\,828\,463\,016\,682\,424\,465\,000, \\
N     &= \mathrm{ord}(G) = \frac{\#J}{25} = 13\,685\,225\,533\,709\,486\,033\,138\,520\,667\,296\,978\,600 \approx 2^{123.36}.
\end{aligned}
```

---

## 5. Pohlig–Hellman, Baby-step / Giant-step, and CRT

Factoring $`N`$ exposes the core vulnerability: all 12 prime factors satisfy $`\ell \le 498\,964\,621 \approx 2^{29}`$, meaning **$`N`$ is 29-bit smooth**.

| Factor $`\ell^e`$ | Prime $`\ell`$ | Bits | $`\lceil\sqrt{\ell}\rceil`$ |
|---|---:|---:|---:|
| $`2^3`$ | 2 | 2 | 2 |
| $`3`$ | 3 | 2 | 2 |
| $`5^2`$ | 5 | 3 | 3 |
| $`17`$ | 17 | 5 | 5 |
| $`37`$ | 37 | 6 | 7 |
| $`59`$ | 59 | 6 | 8 |
| $`67`$ | 67 | 7 | 9 |
| $`1\,699`$ | 1 699 | 11 | 42 |
| $`5\,897`$ | 5 897 | 13 | 77 |
| $`26\,893`$ | 26 893 | 15 | 164 |
| $`68\,232\,257`$ | 68 232 257 | 27 | 8 261 |
| **$`498\,964\,621`$** | **498 964 621** | **29** | **22 338** |

For each prime power $`\ell^e \mid N`$, define the order-$`\ell`$ generator $`G_\ell = [N/\ell]\,G`$ and recover the base-$`\ell`$ digits $`x_0, \dots, x_{e-1} \in \{0, \dots, \ell - 1\}`$ of $`d \bmod \ell^e = \sum_{i=0}^{e-1} x_i \ell^i`$ by solving:

```math
Q_i = \left[\frac{N}{\ell^{i+1}}\right]\big(Q - [x_{\text{partial}}]\,G\big) = [x_i]\,G_\ell
```

using **Baby-step / Giant-step** ($`m = \lceil\sqrt{\ell}\rceil \le 22\,338`$ Cantor additions). The 12 coprime residues are then recombined via the **Chinese Remainder Theorem (CRT)** into the unique $`d \in [0, N-1]`$, verified locally by $`[d]\,G = Q`$.

---

## 6. Schnorr Signing and `OVERRIDE` (`0x44`)

On the server side, connections enforce an idle timeout (`CONN_TIMEOUT=30` s) and a hard wall-clock lifetime (`SESSION_TTL=90` s). It is therefore best to close the first connection right after `CALIB` and `SELFCHECK`, recover $`N`$ and $`d`$ offline, and open a fresh TCP connection for the final exchange:

1. Receive `HELLO` (`0x00`, unmasked with `0x00 * 8`) → extract the new 8-byte `session`.
2. Send `OP_CHAL` (`0x33`) → receive the 16-byte random challenge `chal`.
3. Pick a random nonce $`k \in [1, N-1]`$, compute $`R = [k]\,G`$ (serialized into the canonical 37-byte `R_raw`), and compute the Schnorr signature **modulo exact $`N`$**:

   ```math
   e = H(\text{mk\_tag}(R, Q, \text{msg})) \bmod N, \qquad s = (k + e \cdot d) \bmod N \implies [s]\,G = R + [e]\,Q.
   ```

4. Send `R_raw || s.to_bytes(16, 'big')` inside an `OVERRIDE` (`0x44`) frame (masked with `xmask` + `CRC-16`) → receive `0xC4` carrying `0x01 || FLAG`.

### Running the Standalone Exploit ([`solution/solve.py`](../../solution/solve.py))

```bash
$ TARGET_HOST=<HOST> TARGET_PORT=1338 python3 solution/solve.py
[*] Connected to NS3-FW24, session=6a5fb7c0629bea5d
[+] Stage 1: SELFCHECK verified
[+] Stage 2: #J=342130638342737150828463016682424465000, N=13685225533709486033138520667296978600
[+] Stage 3: d=7391048251946201837461920483716254901
[*] Stage 4: ok=1 msg=DMI{...}

[!!!] TICKET: DMI{...}
```

---

## 7. Service Error Codes (Server-Side Reference)

For completeness against the server source code, the table below lists every error code returned by the service.

| Code | Reply | Cause | What to Check |
|---|---|---|---|
| `E01` | `0xFF` | Bad magic, length `> 4096`, or invalid CRC-16 | CRC-16/CCITT-FALSE over `header(7B) + masked_payload` |
| `E02` | `0xC4` (`0`) | `OVERRIDE` sent before `CHAL` | Request `0x33` on the same session before `0x44` |
| `E03` | `0xC4` (`0`) | `OVERRIDE` payload length `!= 53` bytes | Check `len(R_raw) == 37` and `len(s) == 16` |
| `E04` | `0xC4` (`0`) | `R_raw` is not a valid reduced divisor | Verify $`(v^2 - g) \bmod u = 0`$, $`\deg u \le 2`$, 9 B big-endian |
| `E05` | `0xC4` (`0`) | Schnorr verification failed (0.5 s backoff) | Check reduction **mod exact $`N`$**, `session`, and `Q_raw` |
| `E06` | `0xFF` | Unknown opcode | Use only `0x11, 0x22, 0x33, 0x44, 0x55, 0x66` |
| `E07` | `0xC4` (`0`) | Exceeded `MAX_OVERRIDE` (3 attempts) | Open a fresh TCP connection |

**Closing note:** the vulnerability stems entirely from the group choice: masking frames and stripping the client add no cryptographic strength once the client itself implements the protocol, and a genus-2 hyperelliptic curve over a 65-bit prime with a *split* Jacobian and 29-bit smooth order is easily broken with Pohlig–Hellman. Production deployments require a simple Jacobian (not isogenous to $`E_1 \times E_2`$) over $`p \ge 2^{128}`$ with a prime-order subgroup of at least 256 bits.
