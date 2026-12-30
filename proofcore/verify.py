#!/usr/bin/env python3
"""Stand-alone verifier for proof bundles. Shares no code with the app; written from SPEC.md.

    pip install "cryptography>=47"
    python3 verify.py bundle.zip --fingerprint HEX --headers headers.txt [--extract NEWDIR]

The `openssl` program is needed only for RFC 3161 tokens. Block headers must come from a
source YOU trust (file format: `tip HEIGHT` and `HEIGHT 160-hex-characters` lines).
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
import zipfile
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils


CLOCK_MARGIN = 7200  # block and device clocks differ by up to this much
MAX_FUTURE = 7200  # a block header timestamp further ahead is rejected
MAX_EXTRACT = 8 << 30


class Invalid(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Invalid(why)


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


# ---------------------------------------------------------------- deterministic CBOR
def decode(data):
    pos, items = 0, 0

    def take(n):
        nonlocal pos
        need(n <= len(data) - pos, "truncated CBOR")
        pos += n
        return data[pos - n:pos]

    def value(depth):
        nonlocal items
        items += 1
        need(depth <= 16 and items <= 5_000_000, "CBOR too large")
        first = take(1)[0]
        major, info = first >> 5, first & 31
        if info < 24:
            n = info
        else:
            need(info <= 27, "indefinite CBOR")
            n = int.from_bytes(take(1 << (info - 24)), "big")
            need(n >= (24, 0x100, 0x10000, 0x100000000)[info - 24], "non-canonical CBOR")
        if major == 0:
            return n
        if major == 2:
            return take(n)
        if major == 3:
            return take(n).decode("utf-8")
        need(major == 4 and n <= len(data) - pos, "unsupported CBOR")
        return [value(depth + 1) for _ in range(n)]

    out = value(0)
    need(pos == len(data), "trailing CBOR bytes")
    return out


def encode(v):
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
        raise Invalid("integer too large")

    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    return head(4, len(v)) + b"".join(encode(x) for x in v)


def typed(v, shape):
    """Check a list against a tuple of Python types."""
    need(isinstance(v, list) and len(v) == len(shape), "wrong document shape")
    need(all(type(x) is t for x, t in zip(v, shape)), "wrong field type")
    return v


def h32(x):
    need(isinstance(x, bytes) and len(x) == 32, "expected 32 bytes")
    return x


# ---------------------------------------------------------------- signatures and documents
def verify_sig(keys, signed):
    body, s_ec, s_pq = typed(signed, (bytes, bytes, bytes))
    p256, pq = keys
    need(len(p256) == 33 and len(pq) == 1952 and len(s_ec) == 64 and len(s_pq) == 3309, "key or signature length")
    msg = b"proof/v1/sig\x00" + body
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), p256)
        der = utils.encode_dss_signature(int.from_bytes(s_ec[:32], "big"), int.from_bytes(s_ec[32:], "big"))
        pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
        mldsa.MLDSA65PublicKey.from_public_bytes(pq).verify(s_pq, msg)
    except Exception as e:
        raise Invalid("signature does not verify") from e


def fingerprint(keys):
    return sha(b"proof/v1/identity", encode(list(keys)))


def body_of(signed, kind, shape):
    typed(signed, (bytes, bytes, bytes))
    v = typed(decode(signed[0]), (str, int) + shape)
    need(v[0] == kind and v[1] == 1, f"not a version-1 {kind}")
    return v[2:]


def open_cert(signed):
    suite, mp, mq, dp, dq, _ = body_of(signed, "proof/v1/device", (int, bytes, bytes, bytes, bytes, int))
    need(suite == 1 and len(dp) == 33 and len(dq) == 1952, "unsupported certificate")
    verify_sig((mp, mq), signed)
    return sha(signed[0]), (mp, mq), (dp, dq)


def safe_path(p):
    need(isinstance(p, str) and unicodedata.normalize("NFC", p) == p, "path not normalised")
    need(0 < len(p.encode()) <= 1024, "path length")
    bidi = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    need(not any(unicodedata.category(c) in ("Cc", "Cn") or c in "\\:" + bidi for c in p), "unsafe path character")

    def reserved(c):
        base = c.split(".")[0].upper()
        return base in ("CON", "PRN", "AUX", "NUL") or (
            len(base) == 4 and base[:3] in ("COM", "LPT") and base[3] in "123456789")

    need(all(c not in ("", ".", "..") and len(c.encode()) <= 255 and not c.endswith((".", " "))
             and not reserved(c) for c in p.split("/")), "unsafe path")
    return p


def audit_ok(leaf, index, size, path, root):
    if index >= size:
        return False
    f, s, r = index, size - 1, leaf
    for p in path:
        if s == 0:
            return False
        if f & 1 or f == s:
            r = sha(b"\x01", h32(p), r)
            while not f & 1 and f:
                f, s = f >> 1, s >> 1
        else:
            r = sha(b"\x01", r, h32(p))
        f, s = f >> 1, s >> 1
    return s == 0 and r == root


# ---------------------------------------------------------------- OpenTimestamps
MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"
PENDING = bytes.fromhex("83dfe30d2ef90c8e")
BITCOIN = bytes.fromhex("0588960d73d71901")


def ripemd160(data):
    """RIPEMD-160; many OpenSSL builds no longer provide it."""
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        pass

    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def f(j, x, y, z):
        return [x ^ y ^ z, (x & y) | (~x & z), (x | ~y) ^ z, (x & z) | (y & ~z), x ^ (y | ~z)][j // 16]

    rl = [int(c, 16) for c in "0123456789abcdef" "74d1a6f3c0952eb8" "3ae49f812706db5c" "19ba08c4d37fe562" "40597c2ae138b6fd"]
    rr = [int(c, 16) for c in "5e7092b4d6f81a3c" "6b370d5aef8c4912" "f5137e69b8c2a04d" "86413bf05c2d97ae" "cfa4158762de039b"]
    sl = [int(c, 16) for c in "befc5879bdef6798" "768db97f7cf9b7dc" "bd67e9dfe8d65c75" "bcefef989e56865c" "9f5b68dc5cdeb856"]
    sr = [int(c, 16) for c in "899bdff5778beec6" "9df7c89b77c76fdb" "97fb866ecd5edd75" "f58bee6e69c9c5f8" "85c9c5e68d65fdbb"]
    kl = [0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    kr = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0]
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + 4 * i:off + 4 * i + 4], "little") for i in range(16)]
        a, b, c, d, e = h
        A, B, C, D, E = h
        for j in range(80):
            t = (rol((a + f(j, b, c, d) + x[rl[j]] + kl[j // 16]) & 0xFFFFFFFF, sl[j]) + e) & 0xFFFFFFFF
            a, b, c, d, e = e, t, b, rol(c, 10), d
            t = (rol((A + f(79 - j, B, C, D) + x[rr[j]] + kr[j // 16]) & 0xFFFFFFFF, sr[j]) + E) & 0xFFFFFFFF
            A, B, C, D, E = E, t, B, rol(C, 10), D
        h = [(h[1] + c + D) & 0xFFFFFFFF, (h[2] + d + E) & 0xFFFFFFFF, (h[3] + e + A) & 0xFFFFFFFF,
             (h[4] + a + B) & 0xFFFFFFFF, (h[0] + b + C) & 0xFFFFFFFF]
    return b"".join(v.to_bytes(4, "little") for v in h)


def ots_attestations(data, target):
    need(data.startswith(MAGIC), "not an OpenTimestamps file")
    pos, nodes, found = len(MAGIC), 0, []

    def take(n):
        nonlocal pos
        need(n <= len(data) - pos, "truncated timestamp")
        pos += n
        return data[pos - n:pos]

    def varuint():
        v = 0
        for shift in range(0, 56, 7):
            b = take(1)[0]
            v |= (b & 0x7F) << shift
            if not b & 0x80:
                return v
        raise Invalid("timestamp integer")

    def walk(msg, depth):
        nonlocal nodes
        nodes += 1
        need(depth <= 256 and nodes <= 10_000, "timestamp too large")
        while True:
            tag = take(1)[0]
            more = tag == 0xFF
            if more:
                tag = take(1)[0]
            if tag == 0:
                nodes += 1
                need(nodes <= 10_000, "timestamp too large")
                kind = take(8)
                n = varuint()
                need(n <= 8192, "attestation too long")
                payload = take(n)
                found.append((msg, kind, payload))
            else:
                if tag in (0xF0, 0xF1):
                    n = varuint()
                    need(n <= 4096, "argument too long")
                    arg = take(n)
                    out = msg + arg if tag == 0xF0 else arg + msg
                elif tag == 0x08:
                    out = hashlib.sha256(msg).digest()
                elif tag == 0x02:
                    out = hashlib.sha1(msg).digest()
                elif tag == 0x03:
                    out = ripemd160(msg)
                else:
                    raise Invalid("unsupported timestamp operation")
                need(len(out) <= 4096, "message too long")
                walk(out, depth + 1)
            if not more:
                return

    digest = take(32)
    need(digest == target, "timestamp is for another document")
    walk(digest, 0)
    need(pos == len(data), "trailing timestamp bytes")
    return found


def read_varuint(b):
    v = 0
    for i, x in enumerate(b[:8]):
        v |= (x & 0x7F) << (7 * i)
        if not x & 0x80:
            need(i == len(b) - 1, "attestation trailing bytes")
            return v
    raise Invalid("attestation integer")


def check_uri(payload):
    n, shift, pos = 0, 0, 0
    while True:
        need(pos < len(payload) and shift < 56, "attestation URI")
        b = payload[pos]
        n |= (b & 0x7F) << shift
        pos, shift = pos + 1, shift + 7
        if not b & 0x80:
            break
    need(n <= 1000 and pos + n == len(payload), "attestation URI")
    payload[pos:].decode("utf-8")


def block_work(header):
    bits = int.from_bytes(header[72:76], "little")
    exp, mant = bits >> 24, bits & 0xFFFFFF
    if not (3 <= exp <= 32 and 0 < mant < 0x800000):
        return False, 0.0
    target = mant << (8 * (exp - 3))
    value = int.from_bytes(hashlib.sha256(hashlib.sha256(header).digest()).digest(), "little")
    return value <= target, (0xFFFF / mant) * 256.0 ** (0x1D - exp)


def header_hash(header):
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()


def confirmations(header_map, height):
    if height not in header_map:
        return 0
    prev, count, h = header_map[height], 1, height
    while (h + 1) in header_map and header_map[h + 1][4:36] == header_hash(prev):
        prev, count, h = header_map[h + 1], count + 1, h + 1
    return count


def eval_ots(data, target, a):
    best, pending, missing, wrong = None, False, None, None
    found = ots_attestations(data, target)
    for _, kind, payload in found:
        if kind == PENDING:
            check_uri(payload)
        elif kind == BITCOIN:
            read_varuint(payload)
    for msg, kind, payload in found:
        if kind == PENDING:
            pending = True
        if kind != BITCOIN:
            continue
        height = read_varuint(payload)
        if height not in a.header_map:
            missing = f"no trusted header for block {height}"
            continue
        header = a.header_map[height]
        if msg != header[36:68]:
            wrong = f"proof does not match Bitcoin block {height}"
            continue
        ok, difficulty = block_work(header)
        t = int.from_bytes(header[68:72], "little")
        if not ok or difficulty < a.min_difficulty:
            missing = f"block {height} lacks the required proof of work"
        elif t > int(time.time()) + MAX_FUTURE:
            missing = f"block {height} timestamp is too far in the future"
        elif confirmations(a.header_map, height) < 6:
            pending = True
        else:
            best = t if best is None else min(best, t)
    if best is not None:
        return "ok", best
    if wrong:
        return "bad", wrong
    if missing:
        return "unavailable", missing
    return ("pending", None) if pending else ("unavailable", "no usable attestation")


def der_items(data):
    items, pos = [], 0
    while pos < len(data):
        need(len(data) - pos >= 2, "bad DER")
        tag, length = data[pos], data[pos + 1]
        pos += 2
        if length & 0x80:
            n = length & 0x7F
            need(0 < n <= 3 and len(data) - pos >= n, "bad DER")
            length = int.from_bytes(data[pos:pos + n], "big")
            pos += n
        need(length <= len(data) - pos, "bad DER")
        items.append((tag, data[pos:pos + length]))
        pos += length
    return items


def signed_time(tst_info, target):
    """genTime and imprint from the DER TSTInfo, which the token signature covers."""
    outer = der_items(tst_info)
    need(len(outer) == 1 and outer[0][0] == 0x30, "bad TSTInfo")
    fields = der_items(outer[0][1])
    need(len(fields) >= 5 and fields[2][0] == 0x30 and fields[4][0] == 0x18, "bad TSTInfo")
    imprint = der_items(fields[2][1])
    need(len(imprint) == 2 and imprint[1] == (0x04, target), "timestamp is for another document")
    algorithm = der_items(imprint[0][1])
    need(algorithm and algorithm[0] == (0x06, bytes.fromhex("608648016503040201")), "imprint algorithm")
    m = re.fullmatch(rb"(\d{14})(\.\d+)?Z", fields[4][1])
    need(m, "genTime")
    when = datetime.strptime(m.group(1).decode(), "%Y%m%d%H%M%S")
    return int(when.replace(tzinfo=timezone.utc).timestamp())


def eval_tsa(data, target, a):
    exe = shutil.which("openssl")
    if not a.tsa_root or not exe:
        return "unavailable", "RFC 3161 token present; needs --tsa-root and openssl"
    with tempfile.TemporaryDirectory() as d:
        resp, token, info = (os.path.join(d, n) for n in ("r.tsr", "t.der", "info.der"))
        with open(resp, "wb") as f:
            f.write(data)

        def run(*args):
            return subprocess.run([exe, *args], capture_output=True).returncode

        need(run("ts", "-reply", "-in", resp, "-token_out", "-out", token) == 0, "unreadable timestamp token")
        # Checks the token signature and extracts exactly the bytes it covers.
        need(run("cms", "-verify", "-binary", "-inform", "DER", "-in", token, "-noverify",
                 "-purpose", "any", "-out", info) == 0, "timestamp signature does not verify")
        with open(info, "rb") as f:
            t = signed_time(f.read(), target)
        for root in a.tsa_root:
            if run("ts", "-verify", "-digest", target.hex(), "-in", token, "-token_in",
                   "-CAfile", root, "-attime", str(t)) == 0:
                return "ok", t
        return "unavailable", "RFC 3161 authority is not one you trust"


def check_layout(path):
    """One zip directory at the very end, nothing between the parts, unique plain ASCII names."""
    odd = "unusual or ambiguous zip structure"
    with open(path, "rb") as f:
        def read_at(at, n):
            f.seek(at)
            data = f.read(n)
            need(len(data) == n, odd)
            return data

        def num(data):
            return int.from_bytes(data, "little")

        end_at = f.seek(0, os.SEEK_END) - 22
        need(end_at >= 0, odd)
        end = read_at(end_at, 22)
        need(end[:4] == b"PK\x05\x06" and num(end[20:22]) == 0 and num(end[4:8]) == 0, odd)
        count, size, start, stop = num(end[10:12]), num(end[12:16]), num(end[16:20]), end_at
        if end_at >= 76:
            locator = read_at(end_at - 20, 20)
            if locator[:4] == b"PK\x06\x07":
                stop = num(locator[8:16])
                need(stop + 76 == end_at, odd)
                big = read_at(stop, 56)
                need(big[:4] == b"PK\x06\x06" and num(big[4:12]) == 44, odd)
                count, size, start = num(big[32:40]), num(big[40:48]), num(big[48:56])
        need(start + size == stop and size <= 128 << 20, odd)
        directory = read_at(start, size)
    at, names = 0, set()
    while at < len(directory):
        head = directory[at:at + 46]
        need(len(head) == 46 and head[:4] == b"PK\x01\x02", odd)
        n, extra, comment = (int.from_bytes(head[i:i + 2], "little") for i in (28, 30, 32))
        name = directory[at + 46:at + 46 + n]
        need(len(name) == n and all(33 <= c < 127 for c in name) and name not in names,
             "duplicate or unusual zip entry name")
        names.add(name)
        at += 46 + n + extra + comment
    need(at == len(directory) and len(names) == count, odd)


# ---------------------------------------------------------------- the bundle
def check(a, out):
    check_layout(a.bundle)
    with zipfile.ZipFile(a.bundle) as z:
        names = [i.filename for i in z.infolist()]
        need(len(names) == len(set(names)), "duplicate zip entries")
        order, names = names, set(names)
        need(z.getinfo("bundle.cbor").file_size <= 128 << 20, "index too large")
        b = typed(decode(z.read("bundle.cbor")), (str, int, bytes, list, list, list, list, list, list, list))
        need(b[0] == "proof/v1/bundle" and b[1] == 1, "unknown bundle format")
        _, _, target, s_certs, s_records, files, s_revs, s_wits, renewals, proofs = b
        out["target"] = h32(target).hex()

        certs, owner = {}, None
        for s in s_certs:
            cid, master, device = open_cert(s)
            owner = owner or master
            need(master == owner, "certificates from different identities")
            certs[cid] = device
        need(owner, "no device certificate")
        out["identity"] = fingerprint(owner).hex()

        records = {}
        for s in s_records:
            suite, project, parents, root, count, message, _, cid = body_of(
                s, "proof/v1/version", (int, bytes, list, bytes, int, str, int, bytes))
            need(suite == 1 and len(project) == 16 and len(parents) <= 64 and count >= 1
                 and len(message.encode()) <= 4096, "record limits")
            need(cid in certs, "record signed by an unknown device")
            verify_sig(certs[cid], s)
            records[sha(encode(s))] = (project, [h32(p) for p in parents], h32(root), count, message, cid)
        need(target in records, "target record missing")
        project, parents, root, count, message, cert_id = records[target]
        need(all(r[0] == project for r in records.values()), "records from different projects")
        todo, seen = list(parents), set()
        while todo:
            p = todo.pop()
            if p not in seen:
                seen.add(p)
                need(p in records, "version chain is broken")
                todo += records[p][1]
        out["message"], out["total_files"] = message, count

        need(files, "no files disclosed")
        need(len(certs) <= 1000 and len(records) <= 10_000 and len(files) <= 100_000 and len(proofs) <= 200_000
             and len(s_revs) <= 1000 and len(s_wits) <= 1000 and len(renewals) <= 1000,
             "bundle limits")
        if a.extract:
            need(sum(f[0][1] for f in files if isinstance(f, list) and f and isinstance(f[0], list)
                     and len(f[0]) > 1 and isinstance(f[0][1], int)) <= MAX_EXTRACT, "exceeds the extraction limit")
            os.mkdir(a.extract)
            a.created = True
        indices, paths, listed = set(), set(), set()
        for item in files:
            entry, index, audit = typed(item, (list, int, list))
            path, size, salt, d2, d3 = typed(entry, (str, int, bytes, bytes, bytes))
            safe_path(path), h32(salt)
            need(index not in indices and path not in paths, "duplicate file")
            indices.add(index)
            paths.add(path)
            need(audit_ok(sha(b"\x00", encode(entry)), index, count, audit, root),
                 f"{path}: not part of the signed tree")
            name = f"files/{index}"
            need(name in names, f"{path}: missing from the bundle")
            sink = None
            if a.extract:
                dest = os.path.join(a.extract, *path.split("/"))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                sink = open(dest, "xb")
            two, three, length = hashlib.sha256(), hashlib.sha3_256(), 0
            try:
                with z.open(name) as src:
                    while length <= size:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        two.update(chunk)
                        three.update(chunk)
                        length += len(chunk)
                        if sink:
                            sink.write(chunk)
            finally:
                if sink:
                    sink.close()
            need(length == size and two.digest() == d2 and three.digest() == d3, f"{path}: content was changed")
            listed.add(name)
            out["files"].append({"path": path, "size": size})
        allowed = re.compile(r"bundle\.cbor|SPEC\.md|verify\.py|headers\.txt|ots/[0-9a-fA-F]{64}\.bin(\.ots)?")
        for n in order:
            need(n in listed or allowed.fullmatch(n), f"uncovered extra entry: {n!r}")
        if len(files) < count:
            out["notes"].append(f"partial disclosure: {len(files)} of {count} files")

        known, revoked, external = set(records), [], []

        def revocation(s):
            suite, mp, mq, cid, created = body_of(s, "proof/v1/revoke", (int, bytes, bytes, bytes, int))
            need(suite == 1 and (mp, mq) == owner, "revocation from another identity")
            verify_sig((mp, mq), s)
            doc = sha(encode(s))
            revoked.append((cid, created, doc))
            return doc

        for s in s_revs:
            revocation(s)
        for filename in a.revocation:
            with open(filename, "rb") as f:
                kind, s, extra = typed(decode(f.read()), (str, list, list))
            need(kind == "proof/v1/revfile", "not a revocation file")
            doc = revocation(s)
            external += [[doc, p] for p in extra]
        known |= {r[2] for r in revoked}

        covers, witnesses = [], []
        for w in s_wits:
            s_cert, statement = typed(w, (list, list))
            _, master, device = open_cert(s_cert)
            verify_sig(device, statement)
            suite, head, cert_hash, _ = body_of(statement, "proof/v1/witness", (int, bytes, bytes, int))
            need(suite == 1 and cert_hash == sha(encode(s_cert)), "witness certificate mismatch")
            need(head in records, "witness for an unknown version")
            doc = sha(encode(w))
            covers.append((doc, head))
            witnesses.append((doc, fingerprint(master).hex()))
        for r in renewals:
            need(isinstance(r, bytes), "renewal")
            v = typed(decode(r), (str, int, bytes, list, int))
            need(v[0] == "proof/v1/renew" and v[1] == 1 and v[2] in records, "bad renewal")
            need(len(v[3]) <= 1000, "renewal proof list too long")
            for x in v[3]:
                h32(x)
            covers.append((sha(r), v[2]))
        known |= {c[0] for c in covers}

        times, pending, broken = {}, set(), []
        for item in proofs + external:
            doc, proof = typed(item, (bytes, list))
            anchor, version, data = typed(proof, (str, int, bytes))
            need(doc in known, "proof for an unknown document")
            need(len(anchor.encode()) <= 32 and len(data) <= 256 * 1024, "proof limits")
            try:
                if (anchor, version) == ("ots", 1):
                    state, val = eval_ots(data, doc, a)
                elif (anchor, version) == ("rfc3161", 1):
                    state, val = eval_tsa(data, doc, a)
                else:
                    state, val = "unavailable", f"unknown anchor {anchor}"
            except Exception as e:  # a proof that cannot be read proves nothing
                state, val = "bad", str(e)
            if state == "ok":
                times[doc] = min(val, times.get(doc, val))
            elif state == "pending":
                pending.add(doc)
            elif state == "bad":
                broken.append(val)
            else:
                out["notes"].append(val)

        for doc, head in covers:
            if doc in times:
                times[head] = min(times[doc], times.get(head, times[doc]))
            if doc in pending:
                pending.add(head)
        # A version's proof also covers the versions before it. Earliest first, so that each
        # version is reached only once.
        for t, rid in sorted((times[r], r) for r in records if r in times):
            todo = list(records[rid][1])
            while todo:
                p = todo.pop()
                if p not in times or t < times[p]:
                    times[p] = t
                    if p in records:
                        todo += records[p][1]
        todo = [r for r in records if r in pending]
        while todo:
            for p in records.get(todo.pop(), (None, []))[1]:
                if p not in pending:
                    pending.add(p)
                    todo.append(p)

        out["witnesses"] = [{"identity": i, "proven_time": times.get(d)} for d, i in witnesses]
        proven, doubt = times.get(target), False
        # A broken proof is ignored when another holds; alone it is a sign of tampering.
        for m in broken:
            if proven is not None or target in pending:
                out["notes"].append(f"ignored a broken time proof: {m}")
            else:
                out["problems"].append(m)
        for cid, created, doc in revoked:
            if cid != cert_id:
                continue
            cutoff = min(created, times.get(doc, created))
            if proven is None:
                doubt = True
                out["notes"].append("signing device is revoked and no earlier time is proven")
            else:
                need(proven < cutoff, "signed by a revoked device, not proven older than the revocation")
                if proven + CLOCK_MARGIN >= cutoff:
                    out["notes"].append("the time proof is too close to the revocation to tell which came first")
                    doubt = True
        out["proven_time"] = proven

        if out["problems"]:
            return "INVALID"
        if not a.fingerprint:
            out["notes"].append("no expected fingerprint given: ownership cannot be checked")
            return "UNVERIFIABLE"
        need(re.sub(r"[ :\-]", "", a.fingerprint).lower() == out["identity"],
             "identity fingerprint does not match")
        if doubt:
            return "UNVERIFIABLE"
        if proven is not None:
            return "VALID"
        return "PENDING" if target in pending else "UNVERIFIABLE"


def main():
    p = argparse.ArgumentParser(description="Verify a proof bundle.")
    p.add_argument("bundle")
    p.add_argument("--fingerprint")
    p.add_argument("--headers")
    p.add_argument("--tsa-root", action="append", default=[])
    p.add_argument("--revocation", action="append", default=[])
    p.add_argument("--extract")
    p.add_argument("--min-difficulty", type=float, default=1e12)
    a = p.parse_args()
    a.header_map, a.tip, a.created = {}, 0, False
    out = {"verdict": "INVALID", "proven_time": None, "identity": None, "target": None, "message": "",
           "files": [], "total_files": 0, "witnesses": [], "problems": [], "notes": []}
    try:
        if a.headers:
            declared = None
            with open(a.headers) as f:
                for line in f:
                    parts = line.split()
                    if not parts or parts[0].startswith("#"):
                        continue
                    if parts[0] == "tip":
                        t = int(parts[1])
                        need(declared is None or declared == t, "conflicting tip lines")
                        declared = t
                    else:
                        height = int(parts[0])
                        need(height not in a.header_map, f"duplicate block height {height}")
                        raw = bytes.fromhex(parts[1])
                        need(len(raw) == 80, "a header is 80 bytes")
                        a.header_map[height] = raw
            max_height = max(a.header_map) if a.header_map else 0
            need(declared is None or declared == max_height, "tip line does not match the headers present")
            a.tip = max_height
        out["verdict"] = check(a, out)
    except Exception as e:  # any failure at all means "not valid"
        out["problems"].append(f"{type(e).__name__}: {e}")
        out["proven_time"] = None
        if a.created:
            shutil.rmtree(a.extract, ignore_errors=True)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    sys.exit({"VALID": 0, "INVALID": 1, "PENDING": 3, "UNVERIFIABLE": 4}[out["verdict"]])


if __name__ == "__main__":
    main()
