#!/usr/bin/env python3
import hashlib
import os
import pathlib
import platform
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
GROUP_ORDER = "13685225533709486033138520667296978600"
TEST_SECRET = "7391048251946201837461920483716254901"
TEST_FLAG = "DMI{ci_neurostim_verified}"


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def mask_payload(op: int, sess: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    pos, blk = 0, 0
    while pos < len(data):
        ks = hashlib.sha256(sess + bytes([op, blk & 0xFF])).digest()
        take = min(32, len(data) - pos)
        for j in range(take):
            out[pos + j] = data[pos + j] ^ ks[j]
        pos += take
        blk += 1
    return bytes(out)


def tx_frame(sock, op: int, sess: bytes, payload: bytes = b""):
    m = mask_payload(op, sess, payload)
    body = b"NS3\x01" + bytes([op]) + len(m).to_bytes(2, "big") + m
    sock.sendall(body + crc16_ccitt(body).to_bytes(2, "big"))


def rx_frame(rf, sess: bytes):
    hdr = rf.read(7)
    if len(hdr) < 7:
        return None
    assert hdr[:4] == b"NS3\x01"
    op, plen = hdr[4], int.from_bytes(hdr[5:7], "big")
    rest = rf.read(plen + 2)
    if len(rest) < plen + 2:
        return None
    return op, mask_payload(op, sess, rest[:plen])


def audit_handout_zip():
    zp = ROOT / "challenge" / "handout" / "neurostim_blackbox.zip"
    assert zp.is_file(), f"missing {zp}"
    with zipfile.ZipFile(zp) as z:
        names = set(z.namelist())
        assert names == {"neurostim_cli", "README.md"}, f"unexpected zip entries: {names}"
        elf_info = z.getinfo("neurostim_cli")
        assert (elf_info.external_attr >> 16) & 0o111, "neurostim_cli missing +x in zip"
        elf = z.read("neurostim_cli")

    loose = ROOT / "challenge" / "handout" / "neurostim_cli"
    if loose.is_file():
        assert loose.read_bytes() == elf, "handout/neurostim_cli differs from zip entry"

    assert elf[:4] == b"\x7fELF", "invalid ELF magic"
    _, e_machine, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHIQQQIHHHHHH", elf, 16
    )
    assert e_machine == 62, f"expected x86_64 (62), got {e_machine}"
    shstr_off, shstr_sz = struct.unpack_from("<QQ", elf, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = elf[shstr_off:shstr_off + shstr_sz]
    secs = []
    for i in range(e_shnum):
        sh_name = struct.unpack_from("<I", elf, e_shoff + i * e_shentsize)[0]
        secs.append(shstr[sh_name:shstr.find(b"\x00", sh_name)].decode("ascii", "ignore"))
    assert ".symtab" not in secs, "ELF is not stripped"
    assert struct.pack("<H", 0x1021) in elf, "CRC-16 constant missing"
    assert struct.pack("<I", 0x6A09E667) in elf, "SHA-256 IV missing"
    for leak in (b"NS3\x01", b"dmi-sig", b"dmi-g2", b"selftest", b"Cantor", b"Mumford", b"Schnorr", b"Jacobian", b"GROUP_ORDER"):
        assert leak not in elf, f"plaintext leak in ELF: {leak!r}"
    print("[PASS] Audit 1: handout zip & stripped ELF64 clean (zero leaks)")


def wait_port(host: str, port: int, timeout: float = 15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=1.5) as s:
                s.settimeout(1.5)
                if s.recv(4) == b"NS3\x01":
                    time.sleep(0.15)
                    return
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"server {host}:{port} not reachable")


def grab_calib_wire(host: str, port: int) -> bytes:
    with socket.create_connection((host, port), timeout=3) as s:
        assert len(s.recv(64)) > 0
        body = b"NS3\x01\x11\x00\x00"
        s.sendall(body + crc16_ccitt(body).to_bytes(2, "big"))
        raw = b""
        while len(raw) < 7 + 137 + 2:
            chunk = s.recv(512)
            if not chunk:
                break
            raw += chunk
        return raw[7:7 + 137]


def test_cli_binary(cli_path: str, label: str, host: str, port: int):
    for cmd in ("calib", "selfcheck", "diag"):
        r = subprocess.run([cli_path, host, str(port), cmd], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"{label} {cmd} failed rc={r.returncode}\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}", file=sys.stderr)
            sys.exit(r.returncode)
        assert "sid=" in r.stdout, r.stdout
    r_ov = subprocess.run([cli_path, host, str(port), "override"], capture_output=True, text=True)
    assert r_ov.returncode != 0 and "mode locked" in r_ov.stderr, r_ov.stderr


def run_live_checks(host: str, port: int, expected_flag: str, expected_secret: str, test_limits: bool = True):
    if platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64"):
        with tempfile.TemporaryDirectory() as td:
            with zipfile.ZipFile(ROOT / "challenge" / "handout" / "neurostim_blackbox.zip") as z:
                z.extractall(td)
            cli = pathlib.Path(td) / "neurostim_cli"
            cli.chmod(0o755)
            test_cli_binary(str(cli), "handout ELF", host, port)
        print("[PASS] Audit 2: unzipped ELF neurostim_cli runs cleanly on Linux")
        extra_cli = os.environ.get("EXTRA_CLI")
        if extra_cli:
            test_cli_binary(extra_cli, "freshly compiled CLI", host, port)
            print("[PASS] Audit 2b: freshly compiled C client matches live server protocol")

    c1 = grab_calib_wire(host, port)
    c2 = grab_calib_wire(host, port)
    assert len(c1) == 137 and len(c2) == 137
    diff = sum(a != b for a, b in zip(c1, c2))
    assert diff > 120, f"expected per-session masking, only {diff}/137 differed"
    print(f"[PASS] Audit 3: per-session SHA-256 masking verified ({diff}/137 wire bytes differ)")

    if test_limits:
        socks = []
        for _ in range(4):
            s = socket.create_connection((host, port), timeout=3)
            assert len(s.recv(64)) > 0
            socks.append(s)
        s5 = socket.create_connection((host, port), timeout=3)
        assert s5.recv(64) == b"", "per-IP limit did not reject 5th connection"
        s5.close()
        for s in socks:
            s.close()
        time.sleep(0.3)
        s_ok = socket.create_connection((host, port), timeout=3)
        assert len(s_ok.recv(64)) > 0, "slots not released after disconnect"
        time.sleep(3.6)
        assert s_ok.recv(64) == b"", "idle timeout did not close socket"
        s_ok.close()
        print("[PASS] Audit 4: per-IP limit, slot release & idle timeout verified")

        with socket.create_connection((host, port), timeout=5) as sc:
            rf = sc.makefile("rb")
            hop, hpay = rx_frame(rf, b"\x00" * 8)
            assert hop == 0x00 and len(hpay) >= 8
            sess = hpay[:8]
            t0 = time.time()
            for _ in range(3):
                tx_frame(sc, 0x33, sess)
                assert rx_frame(rf, sess)[0] == 0xB3
                tx_frame(sc, 0x44, sess, b"\x00" * 53)
                assert rx_frame(rf, sess) == (0xC4, b"\x00E05")
            dt = time.time() - t0
            assert dt >= 1.4, f"expected >=1.4s E05 backoff, got {dt:.2f}s"
            tx_frame(sc, 0x33, sess)
            assert rx_frame(rf, sess)[0] == 0xB3
            tx_frame(sc, 0x44, sess, b"\x00" * 53)
            assert rx_frame(rf, sess) == (0xC4, b"\x00E07")
        print(f"[PASS] Audit 4b: MAX_OVERRIDE=3 (E07) & E05 backoff ({dt:.2f}s) verified")

        with socket.create_connection((host, port), timeout=5) as st:
            rf = st.makefile("rb")
            hop, hpay = rx_frame(rf, b"\x00" * 8)
            assert hop == 0x00 and len(hpay) >= 8
            hdr = b"NS3\x01\x22\x00\x00"
            t_start = time.monotonic()
            closed_by_ttl = False
            for b in hdr:
                time.sleep(1.5)
                try:
                    st.sendall(bytes([b]))
                    st.settimeout(0.2)
                    try:
                        if st.recv(1) == b"":
                            closed_by_ttl = True
                            break
                    except socket.timeout:
                        pass
                except OSError:
                    closed_by_ttl = True
                    break
            if not closed_by_ttl:
                st.settimeout(2.0)
                try:
                    if st.recv(1) == b"":
                        closed_by_ttl = True
                except OSError:
                    closed_by_ttl = True
            dt_ttl = time.monotonic() - t_start
            assert closed_by_ttl and dt_ttl < 8.5, f"byte-trickle not closed by SESSION_TTL (closed={closed_by_ttl}, dt={dt_ttl:.2f}s)"
        print(f"[PASS] Audit 4c: SESSION_TTL hard deadline closed byte-by-byte trickle ({dt_ttl:.2f}s)")

    solver = ROOT / "solution" / "solve.py"
    if solver.is_file():
        env = dict(os.environ)
        env["TARGET_HOST"] = host
        env["TARGET_PORT"] = str(port)
        res = subprocess.run([sys.executable, str(solver)], env=env, capture_output=True, text=True)
        if res.returncode != 0:
            print(res.stdout)
            print(res.stderr, file=sys.stderr)
            sys.exit(res.returncode)
        print(res.stdout.strip())
        assert f"d={expected_secret}" in res.stdout, "pinned ATTEST_SECRET mismatch"
        assert expected_flag in res.stdout, "FLAG mismatch"
        print("[PASS] Audit 5: blind standalone solve.py recovered pinned secret & flag")
    else:
        print("[SKIP] Audit 5: solution/solve.py not present")


def main():
    audit_handout_zip()
    if os.environ.get("SKIP_SERVER") == "1":
        host = os.environ.get("TARGET_HOST", "127.0.0.1")
        port = int(os.environ.get("TARGET_PORT", "1338"))
        flag = os.environ.get("FLAG", TEST_FLAG)
        secret = os.environ.get("ATTEST_SECRET", TEST_SECRET)
        test_limits = os.environ.get("TEST_LIMITS", "1") == "1"
        wait_port(host, port)
        run_live_checks(host, port, flag, secret, test_limits=test_limits)
        return

    port = int(os.environ.get("TEST_PORT", "28838"))
    env = dict(os.environ)
    env.update({
        "HOST": "127.0.0.1",
        "PORT": str(port),
        "GROUP_ORDER": GROUP_ORDER,
        "ATTEST_SECRET": TEST_SECRET,
        "FLAG": TEST_FLAG,
        "MAX_CONNS": "128",
        "MAX_PER_IP": "4",
        "CONN_TIMEOUT": "3",
        "SESSION_TTL": "5",
        "MAX_OVERRIDE": "3",
    })
    srv = subprocess.Popen(
        [sys.executable, "-B", "server.py"],
        cwd=str(ROOT / "challenge" / "server"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_port("127.0.0.1", port)
        run_live_checks("127.0.0.1", port, TEST_FLAG, TEST_SECRET, test_limits=True)
    finally:
        srv.terminate()
        try:
            _, err = srv.communicate(timeout=5)
        except Exception:
            srv.kill()
            err = b""
        if err:
            print("Server stderr:", err.decode(errors="replace"), file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
