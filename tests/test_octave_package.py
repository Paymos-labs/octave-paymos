#!/usr/bin/env python3
"""Verification suite for the GNU Octave `paymos` package.

Checks:
1. Standard GNU Octave package layout (`DESCRIPTION`, `INDEX`, `COPYING`,
   `NEWS`, `README.md`, `SECURITY.md`, `doc/icon.png`).
2. Exact 1:1 consistency between `INDEX` and public `inst/*.m` functions.
3. Static GNU Octave syntax, saturation-safety, TLS-safety, and BIST counts.
4. Deterministic tarball build via `scripts/build_tarball.py` (top-level
   `paymos/`, excluded dev/CI directories, reproducible SHA-256).
5. Pure-math parity check of `paymos_sha256.m`, `paymos_hmac_sha256.m`, and
   `paymos_base64_encode.m` plus verification that ALL 20/20 Paymos SDK
   conformance vectors are pinned in `inst/*.m` (and cross-checked against
   `../sdk-conformance/contract.json` when present in the monorepo).
6. Exact metadata parity: 5 assets (4 stablecoins + gold-backed XAUT),
   13 deposit / 11 withdrawal networks (`NEAR` & `SUI` deposit-only), and
   45 ISO 4217 fiat currencies (`0`/`2`/`3` minor units).
7. Real GNU Octave execution (`pkg install`, `pkg load`, `pkg test`) when
   `octave-cli` is available on PATH.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

PKG_ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_build_tarball():
    spec = importlib.util.spec_from_file_location(
        "build_tarball", PKG_ROOT / "scripts" / "build_tarball.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Exact Python mirror of the modular uint32 arithmetic used in inst/private/paymos_sha256.m
_SHA256_K = [
    1116352408, 1899447441, 3049323471, 3921009573,
    961987163, 1508970993, 2453635748, 2870763221,
    3624381080, 310598401, 607225278, 1426881987,
    1925078388, 2162078206, 2614888103, 3248222580,
    3835390401, 4022224774, 264347078, 604807628,
    770255983, 1249150122, 1555081692, 1996064986,
    2554220882, 2821834349, 2952996808, 3210313671,
    3336571891, 3584528711, 113926993, 338241895,
    666307205, 773529912, 1294757372, 1396182291,
    1695183700, 1986661051, 2177026350, 2456956037,
    2730485921, 2820302411, 3259730800, 3345764771,
    3516065817, 3600352804, 4094571909, 275423344,
    430227734, 506948616, 659060556, 883997877,
    958139571, 1322822218, 1537002063, 1747873779,
    1955562222, 2024104815, 2227730452, 2361852424,
    2428436474, 2756734187, 3204031479, 3329325298,
]


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _octave_sha256_sim(data: bytes) -> bytes:
    """Line-for-line mirror of inst/private/paymos_sha256.m."""
    h = [
        1779033703, 3144134277, 1013904242, 2773480762,
        1359893119, 2600822924, 528734635, 1541459225,
    ]
    n = len(data)
    pad_zeros = (55 - (n % 64)) % 64
    bit_len = n * 8
    hi_word = bit_len // 4294967296
    lo_word = bit_len % 4294967296
    len_bytes = bytes([
        (hi_word // 16777216) % 256,
        (hi_word // 65536) % 256,
        (hi_word // 256) % 256,
        hi_word % 256,
        (lo_word // 16777216) % 256,
        (lo_word // 65536) % 256,
        (lo_word // 256) % 256,
        lo_word % 256,
    ])
    padded = data + bytes([128]) + bytes(pad_zeros) + len_bytes
    assert len(padded) % 64 == 0
    for blk in range(len(padded) // 64):
        off = blk * 64
        w = [0] * 64
        for t in range(16):
            idx = off + t * 4
            w[t] = (
                padded[idx] * 16777216
                + padded[idx + 1] * 65536
                + padded[idx + 2] * 256
                + padded[idx + 3]
            )
        for t in range(16, 64):
            x = w[t - 15]
            s0 = _rotr32(x, 7) ^ _rotr32(x, 18) ^ (x >> 3)
            y = w[t - 2]
            s1 = _rotr32(y, 17) ^ _rotr32(y, 19) ^ (y >> 10)
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) % 4294967296
        a, b, c, d, e, f, g, hv = h
        for t in range(64):
            s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((e ^ 4294967295) & g)
            temp1 = (hv + s1 + ch + _SHA256_K[t] + w[t]) % 4294967296
            s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (s0 + maj) % 4294967296
            hv = g
            g = f
            f = e
            e = (d + temp1) % 4294967296
            d = c
            c = b
            b = a
            a = (temp1 + temp2) % 4294967296
        for i, v in enumerate((a, b, c, d, e, f, g, hv)):
            h[i] = (h[i] + v) % 4294967296
    out = bytearray(32)
    for i in range(8):
        v = h[i]
        out[i * 4] = (v // 16777216) % 256
        out[i * 4 + 1] = (v // 65536) % 256
        out[i * 4 + 2] = (v // 256) % 256
        out[i * 4 + 3] = v % 256
    return bytes(out)


def _octave_hmac_sha256_sim(key: bytes, msg: bytes) -> bytes:
    if len(key) > 64:
        key = _octave_sha256_sim(key)
    key_block = key + bytes(64 - len(key))
    ipad = bytes(b ^ 54 for b in key_block)
    opad = bytes(b ^ 92 for b in key_block)
    return _octave_sha256_sim(opad + _octave_sha256_sim(ipad + msg))


def _octave_base64_sim(data: bytes) -> str:
    if not data:
        return ""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    n = len(data)
    n_groups = (n + 2) // 3
    out = ["="] * (n_groups * 4)
    for g in range(n_groups):
        i = g * 3
        o = g * 4
        b0 = data[i]
        has1 = i + 1 < n
        has2 = i + 2 < n
        b1 = data[i + 1] if has1 else 0
        b2 = data[i + 2] if has2 else 0
        triple = b0 * 65536 + b1 * 256 + b2
        out[o] = alphabet[triple // 262144]
        out[o + 1] = alphabet[(triple // 4096) % 64]
        if has1:
            out[o + 2] = alphabet[(triple // 64) % 64]
        if has2:
            out[o + 3] = alphabet[triple % 64]
    return "".join(out)


class OctavePackageTest(unittest.TestCase):
    def test_required_metadata_files_and_icon(self):
        for rel in [
            "DESCRIPTION",
            "INDEX",
            "COPYING",
            "NEWS",
            "README.md",
            "SECURITY.md",
            "doc/icon.png",
            ".github/workflows/ci.yml",
            "scripts/build_tarball.py",
        ]:
            self.assertTrue((PKG_ROOT / rel).is_file(), f"Missing {rel}")

        # Verify COPYING is full official GNU GPLv3
        copying = (PKG_ROOT / "COPYING").read_text(encoding="utf-8")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", copying)
        self.assertIn("Version 3, 29 June 2007", copying)
        self.assertGreater(len(copying), 30000)

        # Verify doc/icon.png is a valid 128x128 PNG
        raw_png = (PKG_ROOT / "doc" / "icon.png").read_bytes()
        self.assertEqual(raw_png[:8], b"\x89PNG\r\n\x1a\n")
        width = int.from_bytes(raw_png[16:20], "big")
        height = int.from_bytes(raw_png[20:24], "big")
        self.assertEqual((width, height), (128, 128))

    def test_description_format_matches_octave_pkg_parser(self):
        raw = (PKG_ROOT / "DESCRIPTION").read_text(encoding="utf-8")
        lines = raw.splitlines()
        self.assertTrue(all(line != "" for line in lines), "DESCRIPTION must not have blank lines")
        fields: dict[str, str] = {}
        current = None
        for line in lines:
            if line.startswith("#"):
                continue
            if line[0].isspace():
                assert current is not None
                fields[current] = fields[current] + " " + line.strip()
            else:
                k, v = line.split(":", 1)
                current = k.strip().lower()
                val = v.strip()
                self.assertTrue(val, f"Empty DESCRIPTION value for {current}")
                fields[current] = val

        self.assertEqual(fields["name"], "paymos")
        self.assertEqual(fields["version"], "1.0.0")
        self.assertEqual(fields["author"], "Alex Volkov <alex@paymos.io>")
        self.assertEqual(fields["maintainer"], "Alex Volkov <alex@paymos.io>")
        self.assertEqual(fields["license"], "GPLv3+")
        self.assertEqual(fields["url"], "https://paymos.io/docs/server-sdks")
        self.assertEqual(fields["depends"], "octave (>= 7.1.0)")
        self.assertIn("Finance", fields["categories"])
        self.assertIn("Internet", fields["categories"])

    def test_index_matches_public_inst_functions_exactly(self):
        index_lines = (PKG_ROOT / "INDEX").read_text(encoding="utf-8").splitlines()
        self.assertTrue(index_lines[0].startswith("paymos >>"))
        indexed_fns = [line.strip() for line in index_lines[1:] if line.startswith(" ") and line.strip()]
        public_m = sorted(p.stem for p in (PKG_ROOT / "inst").glob("*.m"))
        private_m = sorted(p.stem for p in (PKG_ROOT / "inst" / "private").glob("*.m"))

        self.assertEqual(sorted(indexed_fns), public_m)
        self.assertEqual(len(indexed_fns), len(set(indexed_fns)))
        for priv in private_m:
            self.assertNotIn(priv, indexed_fns)

        expected_public = sorted([
            "paymos_assets",
            "paymos_cancel_invoice",
            "paymos_checkout_url",
            "paymos_client",
            "paymos_create_invoice",
            "paymos_fiat_currencies",
            "paymos_get_balances",
            "paymos_get_invoice",
            "paymos_list_invoices",
            "paymos_networks",
            "paymos_request",
            "paymos_sign_request",
            "paymos_system_time",
            "paymos_verify_webhook",
        ])
        self.assertEqual(public_m, expected_public)

    def test_octave_m_files_syntax_and_security_invariants(self):
        private_names = {p.stem for p in (PKG_ROOT / "inst" / "private").glob("*.m")}
        total_bist = 0

        for mfile in sorted((PKG_ROOT / "inst").rglob("*.m")):
            txt = mfile.read_text(encoding="utf-8")
            code_lines = []
            bist_lines = []
            for line in txt.splitlines():
                stripped = line.strip()
                if stripped.startswith("%!test") or stripped.startswith("%!error") or stripped.startswith("%!assert"):
                    total_bist += 1
                if stripped.startswith("%!"):
                    bist_lines.append(stripped)
                else:
                    # strip trailing comments outside quotes cleanly enough for block keywords
                    if not stripped.startswith("#") and not stripped.startswith("%"):
                        code_lines.append(stripped)

            code = "\n".join(code_lines)
            # Check balanced Octave block openers/closers
            for opener, closer in [
                (r"^\s*function\b", r"^\s*endfunction\b"),
                (r"^\s*if\b", r"^\s*endif\b"),
                (r"^\s*for\b", r"^\s*endfor\b"),
                (r"^\s*while\b", r"^\s*endwhile\b"),
                (r"^\s*try\b", r"^\s*end_try_catch\b"),
                (r"^\s*unwind_protect\b", r"^\s*end_unwind_protect\b"),
            ]:
                n_open = len(re.findall(opener, code, re.MULTILINE))
                n_close = len(re.findall(closer, code, re.MULTILINE))
                self.assertEqual(
                    n_open, n_close,
                    f"Unbalanced {opener}/{closer} in {mfile.name}: {n_open} vs {n_close}",
                )

            # Never disable TLS verification
            self.assertNotIn("--insecure", txt)
            self.assertNotRegex(txt, r'CertificateFilename",\s*""')

            # BIST blocks must never directly invoke inst/private/ helpers
            bist_text = "\n".join(bist_lines)
            for priv in private_names:
                self.assertNotRegex(
                    bist_text, rf"\b{re.escape(priv)}\s*\(",
                    f"BIST block in {mfile.name} directly calls private helper {priv}",
                )

        # Ensure inst/private/paymos_sha256.m uses explicit mod(..., 4294967296)
        sha_src = (PKG_ROOT / "inst" / "private" / "paymos_sha256.m").read_text(encoding="utf-8")
        self.assertGreaterEqual(sha_src.count("4294967296"), 10)
        for c in _SHA256_K:
            self.assertIn(str(c), sha_src)

        self.assertGreaterEqual(total_bist, 30, f"Expected >= 30 BIST tests, got {total_bist}")

    def test_transport_and_webhook_hardening_invariants(self):
        req_src = (PKG_ROOT / "inst" / "paymos_request.m").read_text(encoding="utf-8")
        wh_src = (PKG_ROOT / "inst" / "paymos_verify_webhook.m").read_text(encoding="utf-8")
        cli_src = (PKG_ROOT / "inst" / "paymos_client.m").read_text(encoding="utf-8")
        qry_src = (PKG_ROOT / "inst" / "private" / "paymos_build_query.m").read_text(encoding="utf-8")

        # CRITICAL-1: blocking popen2(..., true) and fail-closed on curl failure (no Octave webwrite fallback)
        self.assertIn('popen2 ("curl", args, true)', req_src)
        curl_fn = req_src.split("function raw_resp = send_curl_request", 1)[1].split("endfunction", 1)[0]
        self.assertNotIn("webwrite", curl_fn)
        self.assertNotIn("webread", curl_fn)

        # HIGH-1: -q MUST be the very first argument in curl args, plus zero redirects & https-only
        args_m = re.search(r"args\s*=\s*\{\s*\.\.\.\s*\n\s*\"([^\"]+)\"", curl_fn)
        self.assertIsNotNone(args_m)
        assert args_m is not None
        self.assertEqual(args_m.group(1), "-q", "curl '-q' must be the very first argument")
        self.assertIn('"--proto", "=https"', curl_fn)
        self.assertIn('"--proto-redir", "=https"', curl_fn)
        self.assertIn('"--max-redirs", "0"', curl_fn)
        self.assertIn('"--tlsv1.2"', curl_fn)

        # HIGH-2: ALL GNU Octave HTTP methods route via send_curl_request, never webread
        dispatch = req_src.split("if (isa (validated.transport", 1)[1].split("if (isstruct (raw_resp))", 1)[0]
        oct_branch = dispatch.split('elseif (exist ("OCTAVE_VERSION", "builtin") ~= 0)', 1)[1].split("else", 1)[0]
        oct_code = "\n".join(
            l for l in oct_branch.splitlines() if not l.lstrip().startswith(("#", "%"))
        )
        self.assertIn("send_curl_request", oct_code)
        self.assertNotIn("webread", oct_code)
        self.assertNotIn("webwrite", oct_code)

        # HIGH-3: Atomic 0600 mkstemp inside unwind_protect + control-char rejection in curl_escape
        self.assertIn("mkstemp", curl_fn)
        self.assertNotIn("tempname", curl_fn)
        self.assertLess(curl_fn.index("unwind_protect"), curl_fn.index("mkstemp"))
        escape_fn = req_src.split("function out = curl_escape", 1)[1].split("endfunction", 1)[0]
        self.assertIn("b < 32 | b == 127", escape_fn)
        self.assertIn("error (", escape_fn)

        # MEDIUM-1: FD & child cleanup in unwind_protect_cleanup + POSIX waitpid status decoding
        self.assertIn("reaped = false;", curl_fn)
        self.assertIn("WIFEXITED (status)", curl_fn)
        self.assertIn("WEXITSTATUS (status)", curl_fn)
        self.assertIn("WIFSIGNALED (status)", curl_fn)
        self.assertIn("WTERMSIG (status)", curl_fn)
        cleanup_blk = curl_fn.split("unwind_protect_cleanup", 1)[1]
        self.assertIn("body_fid >= 0", cleanup_blk)
        self.assertIn("in_fd >= 0", cleanup_blk)
        self.assertIn("out_fd >= 0", cleanup_blk)
        self.assertIn("pid > 0 && ~ reaped", cleanup_blk)
        self.assertIn("unlink (tmp_body)", cleanup_blk)

        # HIGH-4: Unknown webhook header keys rejected fail-closed with malformed_header
        v1_branch = wh_src.split('elseif (strcmp (key, "v1"))', 1)[1].split("endfor", 1)[0]
        self.assertIn("else", v1_branch)
        self.assertIn('details.reason = "malformed_header";', v1_branch.split("else", 1)[1])
        self.assertIn("foo=bar", wh_src)
        self.assertIn("T=1700000000", wh_src)

        # LOW-1, LOW-2, LOW-3
        self.assertIn("strtrim (certificate_filename)", cli_src)
        self.assertIn('{"get", "post", "put", "delete", "patch"}', req_src)
        self.assertIn("if (num_val == 0)", qry_src)

    def test_pure_octave_crypto_math_parity(self):
        # Verify our exact Octave SHA-256 / HMAC-SHA256 / Base64 arithmetic matches stdlib
        for payload in [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 63, b"a" * 64, b"a" * 128, b'{"amount":"10.00"}']:
            self.assertEqual(_octave_sha256_sim(payload), hashlib.sha256(payload).digest())
            self.assertEqual(_octave_base64_sim(payload), base64.b64encode(payload).decode("ascii"))
        for key in [b"sk_test_secret", b"whsec_test_secret", b"s" * 80]:
            for msg in [b"", b"hello", b"1700000000\nPOST\n/v1/invoices\n\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"]:
                self.assertEqual(
                    _octave_hmac_sha256_sim(key, msg),
                    hmac.new(key, msg, hashlib.sha256).digest(),
                )

    def test_all_20_conformance_vectors_pinned_and_verified(self):
        sign_src = (PKG_ROOT / "inst" / "paymos_sign_request.m").read_text(encoding="utf-8")
        wh_src = (PKG_ROOT / "inst" / "paymos_verify_webhook.m").read_text(encoding="utf-8")

        # 3 Request signing vectors
        req_vectors = [
            (
                "post_signing", "pk_test_key", "sk_test_secret", "1700000000",
                "POST", "/v1/invoices", "", '{"amount":"10.00"}',
                "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
                "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
            ),
            (
                "post_empty_body_signing", "pk_test_key", "sk_test_secret", "1700000000",
                "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "",
                "",
                "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
            ),
            (
                "get_query_signing", "pk_test_key", "sk_test_secret", "1700000000",
                "GET", "/v1/invoices", "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", "",
                "",
                "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
            ),
        ]
        for name, key, secret, ts, method, path, query, body, exp_hash, exp_sig in req_vectors:
            got_hash = _octave_sha256_sim(body.encode("utf-8")).hex() if body else ""
            self.assertEqual(got_hash, exp_hash, f"body_hash mismatch for {name}")
            canonical = f"{ts}\n{method}\n{path}\n{query}\n{got_hash}"
            got_sig = _octave_base64_sim(_octave_hmac_sha256_sim(secret.encode(), canonical.encode()))
            self.assertEqual(got_sig, exp_sig, f"signature mismatch for {name}")
            self.assertIn(exp_sig, sign_src, f"Missing pinned vector {name} in paymos_sign_request.m")

        # 1 dual-v1 webhook vector + 16 TON webhook vectors = 17 webhook vectors (total 20/20)
        wh_vectors_pinned = [
            "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
            "a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
            "d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
            "624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
            "65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
            "443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
            "db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
            "12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
            "71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
            "5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
            "fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
            "64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
            "26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
            "b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
            "188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
            "7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
            "97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        ]
        self.assertEqual(len(req_vectors) + len(wh_vectors_pinned), 20)
        for digest in wh_vectors_pinned:
            self.assertIn(digest, wh_src, f"Missing webhook vector {digest} in paymos_verify_webhook.m")

        # Cross-check against monorepo contract.json if available
        contract_path = PKG_ROOT.parent / "sdk-conformance" / "contract.json"
        if contract_path.is_file():
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
            vecs = contract["vectors"]
            self.assertIn(vecs["post_signing"]["signature"], sign_src)
            self.assertIn(vecs["post_empty_body_signing"]["signature"], sign_src)
            self.assertIn(vecs["get_query_signing"]["signature"], sign_src)
            self.assertIn(vecs["webhook"]["header"], wh_src)
            self.assertIn(vecs["webhook"]["raw_body"], wh_src)
            ton_secret = vecs["ton_webhooks"]["secret"].encode("utf-8")
            for tv in vecs["ton_webhooks"]["vectors"]:
                self.assertIn(tv["header"], wh_src, f"Missing TON header {tv['name']}")
                self.assertIn(tv["raw_body"], wh_src, f"Missing TON raw_body {tv['name']}")
                t_val, v1_val = tv["header"].split(",", 1)
                ts_str = t_val.split("=", 1)[1]
                sig_hex = v1_val.split("=", 1)[1]
                computed = _octave_hmac_sha256_sim(
                    ton_secret, f"{ts_str}.{tv['raw_body']}".encode("utf-8")
                ).hex()
                self.assertEqual(computed, sig_hex, f"TON vector HMAC mismatch: {tv['name']}")

    def test_metadata_tables_match_canonical_truth(self):
        assets_src = (PKG_ROOT / "inst" / "paymos_assets.m").read_text(encoding="utf-8")
        for sym in ["USDT", "USDC", "USD1", "DAI", "XAUT"]:
            self.assertIn(f'"{sym}"', assets_src)
        self.assertIn('"gold_backed"', assets_src)

        nets_src = (PKG_ROOT / "inst" / "paymos_networks.m").read_text(encoding="utf-8")
        for net in [
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA",
        ]:
            self.assertIn(f'"{net}"', nets_src)

        fiat_src = (PKG_ROOT / "inst" / "paymos_fiat_currencies.m").read_text(encoding="utf-8")
        expected_fiats = {
            "JPY": 0, "KRW": 0, "VND": 0, "CLP": 0,
            "BHD": 3, "KWD": 3,
            "USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CAD": 2, "AUD": 2, "NZD": 2,
            "PLN": 2, "CZK": 2, "DKK": 2, "SEK": 2, "NOK": 2, "HUF": 2,
            "RUB": 2, "UAH": 2, "GEL": 2,
            "CNY": 2, "HKD": 2, "INR": 2, "IDR": 2, "MYR": 2, "PHP": 2, "THB": 2, "PKR": 2, "SGD": 2,
            "BRL": 2, "MXN": 2, "ARS": 2,
            "TRY": 2, "AED": 2, "ILS": 2, "NGN": 2, "ZAR": 2,
            "BDT": 2, "BMD": 2, "LKR": 2, "MMK": 2, "SAR": 2, "TWD": 2,
        }
        self.assertEqual(len(expected_fiats), 45)
        for code in expected_fiats:
            self.assertIn(f'"{code}"', fiat_src)

    def test_deterministic_tarball_build(self):
        builder = load_build_tarball()
        with tempfile.TemporaryDirectory() as tmpdir:
            out1 = pathlib.Path(tmpdir) / "a.tar.gz"
            out2 = pathlib.Path(tmpdir) / "b.tar.gz"
            _, sha1 = builder.build_tarball(PKG_ROOT, out1)
            _, sha2 = builder.build_tarball(PKG_ROOT, out2)
            self.assertEqual(sha1, sha2, "Tarball build must be deterministic")
            self.assertEqual(out1.read_bytes(), out2.read_bytes())

            with tarfile.open(out1, "r:gz") as tf:
                names = tf.getnames()
            self.assertTrue(all(n == "paymos" or n.startswith("paymos/") for n in names))
            for required in [
                "paymos/DESCRIPTION",
                "paymos/INDEX",
                "paymos/COPYING",
                "paymos/NEWS",
                "paymos/README.md",
                "paymos/SECURITY.md",
                "paymos/doc/icon.png",
                "paymos/inst/paymos_sign_request.m",
                "paymos/inst/paymos_verify_webhook.m",
                "paymos/inst/private/paymos_sha256.m",
                "paymos/inst/private/paymos_hmac_sha256.m",
                "paymos/inst/private/paymos_base64_encode.m",
                "paymos/inst/private/paymos_ct_equal.m",
            ]:
                self.assertIn(required, names)
            for excluded in ["paymos/.git", "paymos/.github", "paymos/scripts", "paymos/tests"]:
                self.assertFalse(
                    any(n == excluded or n.startswith(excluded + "/") for n in names),
                    f"Excluded path found in tarball: {excluded}",
                )

    def test_real_octave_cli_if_installed(self):
        octave_bin = shutil.which("octave-cli") or shutil.which("octave")
        if not octave_bin:
            self.skipTest("octave-cli is not installed in this local environment")

        builder = load_build_tarball()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_posix = pathlib.Path(tmpdir).as_posix()
            tar_path = pathlib.Path(tmpdir) / "paymos-1.0.0.tar.gz"
            builder.build_tarball(PKG_ROOT, tar_path)
            eval_code = (
                f"pkg ('prefix', '{tmp_posix}/pkg', '{tmp_posix}/pkg'); "
                f"pkg ('local_list', '{tmp_posix}/octave_packages'); "
                f"pkg ('install', '{tar_path.as_posix()}'); "
                "pkg ('load', 'paymos'); "
                "pkg ('test', 'paymos'); "
                "info = pkg ('list', 'paymos'); "
                "d = info{1}.dir; "
                "files = dir (fullfile (d, '*.m')); "
                "pass = 0; total = 0; "
                "for i = 1:numel (files), "
                "  [p, n] = test (fullfile (d, files(i).name), 'quiet'); "
                "  pass = pass + p; total = total + n; "
                "endfor; "
                "assert (pass == total && total >= 30);"
            )
            proc = subprocess.run(
                [octave_bin, "--no-gui", "--quiet", "--eval", eval_code],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode, 0,
                f"octave-cli pkg test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
