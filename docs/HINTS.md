# NeuroStim-III (`NS3-FW24`) — Progressive Hints

> Graduated hint ladder prepared for the competition, ordered from subtle nudges (*Soft*) to explicit unlocks for each stage.

---

## Stage 1 — Recon & Reverse Engineering (`neurostim_cli`)

*For teams stuck on `nc`, `strings`, or reconstructing the wire protocol.*

- **Soft:**
  Don't trust `strings` or raw network traffic: open `neurostim_cli` in Ghidra and look closely at what `override` actually does.

- **Medium:**
  The binary is stripped: start from `entry` → `__libc_start_main` to locate `main`. Then follow the small single-byte XOR helper decoding the `.rodata` constants along with the standard checksum/hash constants (`0x1021`, `0x6a09e667`) to recover framing, per-session SHA-256 masking, and signature domain separators.

---

## Stage 2 — Group Identification (`CALIB` + `SELFCHECK`)

*For teams who recovered the protocol but have not yet identified the algebraic structure of `ch_m`, `ch_c0..5`, `sync`, and `auth`.*

- **Soft:**
  Combine the decoded domain separators from `.rodata`, the degree of `ch_c0..5`, and the `(w, a0, a1, b0, b1)` layout: they uniquely identify the algebraic group. Use `selfcheck` as a live verification oracle.

- **Medium:**
  A monic degree-5 polynomial over $`\mathbb{F}_p`$ with elements encoded as `(w=2, a0, a1, b0, b1)` is Mumford representation on a genus-2 hyperelliptic curve Jacobian ($`y^2 = g(t)`$). Verify `[2]G == sync2` and the Schnorr verification equation against `selfcheck`.

---

## Stage 3 — Blind Group Order (`J.order()` stalls)

*Primary cryptographic hurdle: the team identified genus-2 Mumford/Cantor + Schnorr, but direct point counting is too slow.*

- **Soft:**
  Direct point counting on a genus-2 Jacobian over a 65-bit prime is too slow. Inspect $`g(t)`$ over $`\mathbb{F}_p`$: is it really generic, or does it hide a special algebraic structure?

- **Medium:**
  Factor $`g(t)`$ over $`\mathbb{F}_p`$, take a rational root $`t_0`$, and shift $`t = t_0 + s`$: inspect the quartic factor. If it admits an involution $`s \mapsto c/s`$, the Jacobian splits ($`J(C) \sim E_1 \times E_2`$) into two elliptic curves whose orders can be counted directly.

- **Strong:**
  After shifting $`g(t_0 + s) = s(s^4 + h_3 s^3 + h_2 s^2 + h_1 s + h_0)`$, compute $`c = h_1/h_3 \bmod p`$ ($`c^2 \equiv h_0`$) and $`\alpha = \sqrt{c}`$: the two quotient elliptic curves are

  ```math
  E_{1,2}: \quad Y^2 = (u \pm 2\alpha)(u^2 + h_3 u + h_2 - 2c), \qquad \#J = \#E_1 \cdot \#E_2
  ```

---

## Stage 4 — Discrete Log & `OVERRIDE` (`E05` / Timeout)

*For teams who recovered `#J` but hit trouble on the DLP or get `E05` / disconnects on `0x44`.*

- **Soft:**
  Once you have `#J`, peel off the cofactor to find the **exact** order $`N = \mathrm{ord}(G)`$ and inspect its prime factorization.

- **Medium:**
  Check three things: (1) open a fresh TCP connection for `CHAL` + `OVERRIDE` after solving the DLP offline (sessions expire after 90 s); (2) reduce the Schnorr signature modulo the **exact** $`N`$ (not `#J`); (3) make sure `mk_tag` uses the current connection's `session`.
