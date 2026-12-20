#!/usr/bin/env python3
"""Bidirectional differential and hostile-packet test suite for rattle-dns.

Drives the proved O3 oracle binary (`//tools/diff_oracle:dns_oracle`) and checks:
  1. Text <-> wire name encoding and RFC 1035 limits.
  2. Hundreds of valid DNS queries and multi-section compressed responses
     (A, AAAA, CNAME, NS, PTR, MX, TXT, SRV, SOA, OPT/EDNS0) against an
     independent RFC 1035 / 3596 / 2782 / 6891 reference serializer and decoder.
  3. Byte-for-byte serializer equivalence (rattle-dns encoder vs reference).
  4. Hostile CVE-like packets (self-pointer 0xC0 0x0C, 2-cycle and 3-cycle loops,
     forward pointers, truncated RDATA, label > 63, expanded name > 255, invalid
     0x40/0x80 prefixes, malformed TXT/OPT, trailing data).
  5. Differential fuzzing across mutated and random packets.
"""

import argparse
import random
import struct
import subprocess
import sys

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
TYPE_OPT = 41

CLASS_IN = 1
EDNS_FLAG_DO = 0x8000


def to_hex(b: bytes) -> str:
    return "-" if not b else b.hex()


def from_hex(s: str) -> bytes:
    return b"" if s == "-" else bytes.fromhex(s)


def encode_wire_name_ref(text: str) -> bytes:
    if text in ("", "."):
        return b"\x00"
    if text.endswith("."):
        text = text[:-1]
    if not text:
        raise ValueError("empty label")
    parts = text.split(".")
    out = bytearray()
    for label in parts:
        raw = label.encode("ascii")
        if len(raw) == 0:
            raise ValueError("empty label")
        if len(raw) > 63:
            raise ValueError("label too long")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise ValueError("name too long")
    return bytes(out)


def decode_name_ref(pkt: bytes, start: int, wire_end: int = None):
    """Reference RFC 1035 name decoder with strict pointer-loop and length checks."""
    if wire_end is None:
        wire_end = len(pkt)
    if start < 0 or start >= wire_end or wire_end > len(pkt):
        return None
    cur = start
    ptr_limit = start
    out = bytearray()
    next_pos = start
    jumped = False
    jumps = 0
    while True:
        bound = len(pkt) if jumped else wire_end
        if cur >= bound:
            return None
        b = pkt[cur]
        if b == 0:
            if len(out) >= 255:
                return None
            out.append(0)
            final_next = next_pos if jumped else cur + 1
            return bytes(out), final_next, jumps
        if b <= 63:
            step = 1 + b
            if cur + step > bound:
                return None
            if len(out) + step > 254:
                return None
            out.extend(pkt[cur : cur + step])
            cur += step
        elif b >= 192:
            if cur + 2 > bound:
                return None
            if jumps >= 128:
                return None
            ptr = ((b - 192) << 8) | pkt[cur + 1]
            if ptr >= ptr_limit or ptr >= len(pkt):
                return None
            if not jumped:
                next_pos = cur + 2
                jumped = True
            ptr_limit = ptr
            cur = ptr
            jumps += 1
        else:
            return None


def parse_full_ref(pkt: bytes):
    """Reference full DNS packet validator and canonicalizer matching oracle output."""
    if len(pkt) < 12:
        return None
    ident, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", pkt[:12])
    pos = 12
    tokens = [f"H:{ident},{flags},{qd},{an},{ns},{ar}"]

    for _ in range(qd):
        dec = decode_name_ref(pkt, pos)
        if dec is None:
            return None
        qname, pos, _ = dec
        if pos + 4 > len(pkt):
            return None
        qtype, qclass = struct.unpack(">HH", pkt[pos : pos + 4])
        pos += 4
        tokens.append(f"Q:{to_hex(qname)}/{qtype}/{qclass}")

    has_opt = False
    sections = [("AN", an, False), ("NS", ns, False), ("AR", ar, True)]
    for tag, count, is_ar in sections:
        for _ in range(count):
            name_off = pos
            dec = decode_name_ref(pkt, pos)
            if dec is None:
                return None
            rname, pos, _ = dec
            if pos + 10 > len(pkt):
                return None
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", pkt[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(pkt):
                return None
            rdata_off = pos
            rdata_end = pos + rdlen
            pos = rdata_end

            prefix = f"{tag}:{to_hex(rname)}/{rtype}/{rclass}/{ttl}/"
            if rtype == TYPE_A:
                if rdlen != 4:
                    return None
                tokens.append(prefix + "A:" + to_hex(pkt[rdata_off:rdata_end]))
            elif rtype == TYPE_AAAA:
                if rdlen != 16:
                    return None
                tokens.append(prefix + "AAAA:" + to_hex(pkt[rdata_off:rdata_end]))
            elif rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
                d = decode_name_ref(pkt, rdata_off, rdata_end)
                if d is None or d[1] != rdata_end:
                    return None
                tokens.append(prefix + "DOM:" + to_hex(d[0]))
            elif rtype == TYPE_MX:
                if rdlen < 3:
                    return None
                pref = struct.unpack(">H", pkt[rdata_off : rdata_off + 2])[0]
                d = decode_name_ref(pkt, rdata_off + 2, rdata_end)
                if d is None or d[1] != rdata_end:
                    return None
                tokens.append(prefix + f"MX:{pref},{to_hex(d[0])}")
            elif rtype == TYPE_TXT:
                if rdlen == 0:
                    return None
                cur = rdata_off
                chunks = 0
                raw_txt = bytearray()
                while cur < rdata_end:
                    slen = pkt[cur]
                    cur += 1
                    if cur + slen > rdata_end:
                        return None
                    raw_txt.extend(pkt[cur : cur + slen])
                    cur += slen
                    chunks += 1
                tokens.append(prefix + f"TXT:{chunks},{to_hex(bytes(raw_txt))}")
            elif rtype == TYPE_SRV:
                if rdlen < 7:
                    return None
                prio, weight, port = struct.unpack(">HHH", pkt[rdata_off : rdata_off + 6])
                d = decode_name_ref(pkt, rdata_off + 6, rdata_end)
                if d is None or d[1] != rdata_end:
                    return None
                tokens.append(prefix + f"SRV:{prio},{weight},{port},{to_hex(d[0])}")
            elif rtype == TYPE_SOA:
                if rdlen < 22:
                    return None
                d1 = decode_name_ref(pkt, rdata_off, rdata_end)
                if d1 is None:
                    return None
                d2 = decode_name_ref(pkt, d1[1], rdata_end)
                if d2 is None or rdata_end - d2[1] != 20:
                    return None
                vals = struct.unpack(">IIIII", pkt[d2[1] : rdata_end])
                tokens.append(
                    prefix
                    + f"SOA:{to_hex(d1[0])},{to_hex(d2[0])},"
                    + ",".join(str(v) for v in vals)
                )
            elif rtype == TYPE_OPT:
                if not is_ar or has_opt:
                    return None
                if pkt[name_off] != 0:
                    return None
                has_opt = True
                ext_rc = (ttl >> 24) & 0xFF
                ver = (ttl >> 16) & 0xFF
                oflags = ttl & 0xFFFF
                cur = rdata_off
                opts = []
                while cur < rdata_end:
                    if cur + 4 > rdata_end:
                        return None
                    ocode, olen = struct.unpack(">HH", pkt[cur : cur + 4])
                    cur += 4
                    if cur + olen > rdata_end:
                        return None
                    opts.append(f";{ocode}={to_hex(pkt[cur : cur + olen])}")
                    cur += olen
                tokens.append(
                    prefix
                    + f"OPT:{rclass},{ext_rc},{ver},{oflags},{len(opts)}"
                    + "".join(opts)
                )
            else:
                tokens.append(prefix + "RAW:" + to_hex(pkt[rdata_off:rdata_end]))

    if pos != len(pkt):
        return None
    return "OK " + " ".join(tokens)


class PacketBuilder:
    """Reference DNS packet builder supporting RFC 1035 multi-level label compression."""

    def __init__(self, compress: bool = True):
        self.buf = bytearray(12)
        self.compress = compress
        self.name_offsets = {}

    def write_name(self, wire_name: bytes):
        if wire_name == b"\x00":
            self.buf.append(0)
            return
        labels = []
        pos = 0
        while wire_name[pos] != 0:
            l = wire_name[pos]
            labels.append(wire_name[pos : pos + 1 + l])
            pos += 1 + l
        for i in range(len(labels)):
            suffix = tuple(labels[i:])
            if self.compress and suffix in self.name_offsets:
                off = self.name_offsets[suffix]
                if off < 0x3FFF and off < len(self.buf):
                    self.buf.extend(struct.pack(">H", 0xC000 | off))
                    return
            if len(self.buf) < 0x3FFF and suffix not in self.name_offsets:
                self.name_offsets[suffix] = len(self.buf)
            self.buf.extend(labels[i])
        self.buf.append(0)

    def add_question(self, wire_name: bytes, qtype: int, qclass: int):
        self.write_name(wire_name)
        self.buf.extend(struct.pack(">HH", qtype, qclass))

    def add_rr(self, wire_name: bytes, rtype: int, rclass: int, ttl: int, rdata_fn):
        self.write_name(wire_name)
        self.buf.extend(struct.pack(">HHIH", rtype, rclass, ttl, 0))
        rdlen_pos = len(self.buf) - 2
        rdata_start = len(self.buf)
        rdata_fn(self)
        rdlen = len(self.buf) - rdata_start
        struct.pack_into(">H", self.buf, rdlen_pos, rdlen)

    def finalize(self, ident: int, flags: int, qd: int, an: int, ns: int, ar: int) -> bytes:
        struct.pack_into(">HHHHHH", self.buf, 0, ident, flags, qd, an, ns, ar)
        return bytes(self.buf)


def encode_txt_rdata_ref(data: bytes) -> bytes:
    if not data:
        return b"\x00"
    out = bytearray()
    i = 0
    while i < len(data):
        chunk = data[i : i + 255]
        out.append(len(chunk))
        out.extend(chunk)
        i += len(chunk)
    return bytes(out)


class Oracle:
    def __init__(self, binary: str):
        self.proc = subprocess.Popen(
            [binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def query(self, line: str) -> str:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        if not resp:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"Oracle exited unexpectedly (stderr={err!r}) on cmd={line[:80]!r}")
        return resp.rstrip("\r\n")

    def close(self):
        try:
            self.query("QUIT")
        except Exception:
            pass
        self.proc.wait(timeout=5)


def run_name_tests(oracle: Oracle) -> int:
    checks = 0
    valid_names = [
        "",
        ".",
        "com",
        "example.com",
        "www.example.com.",
        "a.b.c.d.e.f.g.example.org",
        "a" * 63 + ".example.com",
        ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61]),
    ]
    for txt in valid_names:
        expected = encode_wire_name_ref(txt)
        resp = oracle.query(f"ENCODE_TEXT_NAME {to_hex(txt.encode('ascii'))}")
        if resp != f"OK {to_hex(expected)}":
            raise AssertionError(f"ENCODE_TEXT_NAME mismatch for {txt!r}: got {resp!r}")
        dec = oracle.query(f"DECODE_NAME 0 {to_hex(expected)}")
        parts = dec.split(" ")
        if parts[0] != "OK" or int(parts[1]) != len(expected) or int(parts[2]) != 0 or from_hex(parts[3]) != expected:
            raise AssertionError(f"DECODE_NAME mismatch for {txt!r}: got {dec!r}")
        checks += 2

    invalid_names = [
        ".example.com",
        "a..b.com",
        "a" * 64 + ".com",
        ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62]),
    ]
    for txt in invalid_names:
        resp = oracle.query(f"ENCODE_TEXT_NAME {to_hex(txt.encode('ascii'))}")
        if not resp.startswith("ERR "):
            raise AssertionError(f"Expected ERR for invalid name {txt!r}, got {resp!r}")
        checks += 1
    return checks


def generate_valid_packet(rng: random.Random, idx: int) -> bytes:
    compress = (idx % 5) != 0
    b = PacketBuilder(compress=compress)
    ident = rng.randrange(0, 65536)
    is_resp = (idx % 4) != 0
    flags = (0x8180 if is_resp else 0x0120) | rng.choice([0, 0x0400, 0x0020, 0x0010, 0x0003])

    tlds = ["com", "org", "net", "io", "example"]
    tld = rng.choice(tlds)
    base = f"zone{idx % 17}.{tld}"
    sub1 = f"cdn.{base}"
    sub2 = f"api.{sub1}"
    sub3 = f"v{idx % 9}.{sub2}"
    mail = f"mx{idx % 4}.{base}"
    ns1 = f"ns1.{base}"
    rname = f"hostmaster.{base}"

    names = [encode_wire_name_ref(n) for n in (base, sub1, sub2, sub3, mail, ns1, rname)]
    qname = rng.choice(names[:4])
    qtype = rng.choice([TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_MX, TYPE_TXT, TYPE_SRV, TYPE_SOA, TYPE_NS, TYPE_PTR])

    qd = 1 if (idx % 11) != 0 else 2
    b.add_question(qname, qtype, CLASS_IN)
    if qd == 2:
        b.add_question(rng.choice(names), TYPE_AAAA, CLASS_IN)

    an = 0
    ns = 0
    ar = 0
    if is_resp:
        an = rng.randint(1, 5)
        for j in range(an):
            owner = rng.choice(names[:4])
            rt = rng.choice([TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NS, TYPE_PTR, TYPE_MX, TYPE_TXT, TYPE_SRV])
            ttl = rng.randrange(0, 86400)
            if rt == TYPE_A:
                ip = bytes(rng.randrange(0, 256) for _ in range(4))
                b.add_rr(owner, TYPE_A, CLASS_IN, ttl, lambda pb, d=ip: pb.buf.extend(d))
            elif rt == TYPE_AAAA:
                ip6 = bytes(rng.randrange(0, 256) for _ in range(16))
                b.add_rr(owner, TYPE_AAAA, CLASS_IN, ttl, lambda pb, d=ip6: pb.buf.extend(d))
            elif rt in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
                tgt = rng.choice(names)
                b.add_rr(owner, rt, CLASS_IN, ttl, lambda pb, t=tgt: pb.write_name(t))
            elif rt == TYPE_MX:
                pref = rng.randrange(0, 65536)
                exch = rng.choice(names)
                b.add_rr(
                    owner,
                    TYPE_MX,
                    CLASS_IN,
                    ttl,
                    lambda pb, p=pref, e=exch: (pb.buf.extend(struct.pack(">H", p)), pb.write_name(e)),
                )
            elif rt == TYPE_TXT:
                tlen = rng.choice([0, 1, 17, 64, 255, 256, 512])
                raw = bytes(rng.randrange(32, 126) for _ in range(tlen))
                enc = encode_txt_rdata_ref(raw)
                b.add_rr(owner, TYPE_TXT, CLASS_IN, ttl, lambda pb, d=enc: pb.buf.extend(d))
            elif rt == TYPE_SRV:
                prio = rng.randrange(0, 100)
                weight = rng.randrange(0, 100)
                port = rng.randrange(1, 65535)
                tgt = rng.choice(names)
                b.add_rr(
                    owner,
                    TYPE_SRV,
                    CLASS_IN,
                    ttl,
                    lambda pb, p=prio, w=weight, po=port, t=tgt: (
                        pb.buf.extend(struct.pack(">HHH", p, w, po)),
                        pb.write_name(t),
                    ),
                )

        if (idx % 3) == 0:
            ns = 1
            serial = rng.randrange(1, 2**31)
            refresh, retry, expire, minimum = 7200, 900, 1209600, 300
            b.add_rr(
                names[0],
                TYPE_SOA,
                CLASS_IN,
                3600,
                lambda pb: (
                    pb.write_name(names[5]),
                    pb.write_name(names[6]),
                    pb.buf.extend(struct.pack(">IIIII", serial, refresh, retry, expire, minimum)),
                ),
            )

    if (idx % 2) == 0:
        ar = 1
        udp_sz = rng.choice([512, 1232, 4096])
        ext_rc = rng.choice([0, 1, 2])
        ver = 0
        oflags = rng.choice([0, EDNS_FLAG_DO])
        ttl = (ext_rc << 24) | (ver << 16) | oflags
        opt_count = rng.randint(0, 3)
        opt_bytes = bytearray()
        for _ in range(opt_count):
            ocode = rng.choice([3, 8, 10, 12])
            olen = rng.choice([0, 4, 8, 16])
            odata = bytes(rng.randrange(0, 256) for _ in range(olen))
            opt_bytes.extend(struct.pack(">HH", ocode, olen))
            opt_bytes.extend(odata)
        b.add_rr(b"\x00", TYPE_OPT, udp_sz, ttl, lambda pb, d=bytes(opt_bytes): pb.buf.extend(d))

    return b.finalize(ident, flags, qd, an, ns, ar)


def run_valid_corpus(oracle: Oracle, cases: int, rng: random.Random) -> int:
    checks = 0
    for i in range(cases):
        pkt = generate_valid_packet(rng, i)
        expected = parse_full_ref(pkt)
        assert expected is not None, f"reference failed on valid packet {i}"
        got = oracle.query(f"PARSE_FULL {to_hex(pkt)}")
        if got != expected:
            raise AssertionError(
                f"PARSE_FULL mismatch on case {i}:\n  pkt={pkt.hex()}\n  expected={expected}\n  got={got}"
            )
        checks += 1
    return checks


def run_serializer_checks(oracle: Oracle, rng: random.Random) -> int:
    checks = 0
    qname = encode_wire_name_ref("www.example.com")
    rname = encode_wire_name_ref("api.example.com")
    ns1 = encode_wire_name_ref("ns1.example.com")
    hostmaster = encode_wire_name_ref("admin.example.com")

    def check_build(cmd: str, expected_pkt: bytes, label: str):
        nonlocal checks
        got = oracle.query(cmd)
        if got != f"OK {to_hex(expected_pkt)}":
            raise AssertionError(f"BUILD_STD {label} mismatch:\n  expected={expected_pkt.hex()}\n  got={got}")
        # Re-parse serialized bytes through both oracle and reference
        ref_parsed = parse_full_ref(expected_pkt)
        got_parsed = oracle.query(f"PARSE_FULL {to_hex(expected_pkt)}")
        if got_parsed != ref_parsed:
            raise AssertionError(f"Round-trip PARSE_FULL mismatch for {label}:\n  expected={ref_parsed}\n  got={got_parsed}")
        checks += 2

    # 1. Query only (NONE)
    for ident in (0x0000, 0x1234, 0xFFFF):
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, TYPE_A, CLASS_IN)
        exp = pb.finalize(ident, 0x0100, 1, 0, 0, 0)
        check_build(f"BUILD_STD {ident} 256 {to_hex(qname)} {TYPE_A} {CLASS_IN} NONE", exp, "NONE")

    # 2. A
    for _ in range(10):
        ip = bytes(rng.randrange(0, 256) for _ in range(4))
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, TYPE_A, CLASS_IN)
        pb.add_rr(qname, TYPE_A, CLASS_IN, 300, lambda p, d=ip: p.buf.extend(d))
        exp = pb.finalize(0x1111, 0x8180, 1, 1, 0, 0)
        check_build(
            f"BUILD_STD {0x1111} {0x8180} {to_hex(qname)} {TYPE_A} {CLASS_IN} A {to_hex(qname)} {CLASS_IN} 300 {to_hex(ip)}",
            exp,
            "A",
        )

    # 3. AAAA
    for _ in range(10):
        ip6 = bytes(rng.randrange(0, 256) for _ in range(16))
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, TYPE_AAAA, CLASS_IN)
        pb.add_rr(qname, TYPE_AAAA, CLASS_IN, 600, lambda p, d=ip6: p.buf.extend(d))
        exp = pb.finalize(0x2222, 0x8180, 1, 1, 0, 0)
        check_build(
            f"BUILD_STD {0x2222} {0x8180} {to_hex(qname)} {TYPE_AAAA} {CLASS_IN} AAAA {to_hex(qname)} {CLASS_IN} 600 {to_hex(ip6)}",
            exp,
            "AAAA",
        )

    # 4. CNAME, NS, PTR
    for kind, rtype in (("CNAME", TYPE_CNAME), ("NS", TYPE_NS), ("PTR", TYPE_PTR)):
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, rtype, CLASS_IN)
        pb.add_rr(qname, rtype, CLASS_IN, 900, lambda p: p.write_name(rname))
        exp = pb.finalize(0x3333, 0x8180, 1, 1, 0, 0)
        check_build(
            f"BUILD_STD {0x3333} {0x8180} {to_hex(qname)} {rtype} {CLASS_IN} {kind} {to_hex(qname)} {CLASS_IN} 900 {to_hex(rname)}",
            exp,
            kind,
        )

    # 5. MX
    for pref in (0, 10, 65535):
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, TYPE_MX, CLASS_IN)
        pb.add_rr(qname, TYPE_MX, CLASS_IN, 3600, lambda p, pr=pref: (p.buf.extend(struct.pack(">H", pr)), p.write_name(rname)))
        exp = pb.finalize(0x4444, 0x8180, 1, 1, 0, 0)
        check_build(
            f"BUILD_STD {0x4444} {0x8180} {to_hex(qname)} {TYPE_MX} {CLASS_IN} MX {to_hex(qname)} {CLASS_IN} 3600 {pref} {to_hex(rname)}",
            exp,
            "MX",
        )

    # 6. TXT (empty, short, exact 255, multi-chunk 256, 600)
    for tlen in (0, 1, 24, 255, 256, 600):
        raw = bytes((i * 31 + 65) % 90 + 33 for i in range(tlen))
        enc = encode_txt_rdata_ref(raw)
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, TYPE_TXT, CLASS_IN)
        pb.add_rr(qname, TYPE_TXT, CLASS_IN, 120, lambda p, d=enc: p.buf.extend(d))
        exp = pb.finalize(0x5555, 0x8180, 1, 1, 0, 0)
        check_build(
            f"BUILD_STD {0x5555} {0x8180} {to_hex(qname)} {TYPE_TXT} {CLASS_IN} TXT {to_hex(qname)} {CLASS_IN} 120 {to_hex(raw)}",
            exp,
            f"TXT-{tlen}",
        )

    # 7. SRV
    pb = PacketBuilder(compress=False)
    pb.add_question(qname, TYPE_SRV, CLASS_IN)
    pb.add_rr(
        qname,
        TYPE_SRV,
        CLASS_IN,
        60,
        lambda p: (p.buf.extend(struct.pack(">HHH", 10, 20, 443)), p.write_name(rname)),
    )
    exp = pb.finalize(0x6666, 0x8180, 1, 1, 0, 0)
    check_build(
        f"BUILD_STD {0x6666} {0x8180} {to_hex(qname)} {TYPE_SRV} {CLASS_IN} SRV {to_hex(qname)} {CLASS_IN} 60 10 20 443 {to_hex(rname)}",
        exp,
        "SRV",
    )

    # 8. SOA
    pb = PacketBuilder(compress=False)
    pb.add_question(qname, TYPE_SOA, CLASS_IN)
    pb.add_rr(
        qname,
        TYPE_SOA,
        CLASS_IN,
        3600,
        lambda p: (
            p.write_name(ns1),
            p.write_name(hostmaster),
            p.buf.extend(struct.pack(">IIIII", 2026122001, 7200, 900, 1209600, 300)),
        ),
    )
    exp = pb.finalize(0x7777, 0x8580, 1, 1, 0, 0)
    check_build(
        f"BUILD_STD {0x7777} {0x8580} {to_hex(qname)} {TYPE_SOA} {CLASS_IN} SOA {to_hex(qname)} {CLASS_IN} 3600 "
        f"{to_hex(ns1)} {to_hex(hostmaster)} 2026122001 7200 900 1209600 300",
        exp,
        "SOA",
    )

    # 9. OPT / EDNS0 with option
    for ocode, odata in ((10, b"\x01\x02\x03\x04\x05\x06\x07\x08"), (3, b"ns-eu1"), (12, b"")):
        ttl = (1 << 24) | (0 << 16) | EDNS_FLAG_DO
        opt_wire = struct.pack(">HH", ocode, len(odata)) + odata
        pb = PacketBuilder(compress=False)
        pb.add_question(qname, TYPE_A, CLASS_IN)
        pb.add_rr(b"\x00", TYPE_OPT, 1232, ttl, lambda p, d=opt_wire: p.buf.extend(d))
        exp = pb.finalize(0x8888, 0x0120, 1, 0, 0, 1)
        check_build(
            f"BUILD_STD {0x8888} {0x0120} {to_hex(qname)} {TYPE_A} {CLASS_IN} OPT 1232 1 0 {EDNS_FLAG_DO} {ocode} {to_hex(odata)}",
            exp,
            f"OPT-{ocode}",
        )

    return checks


def build_hostile_suite():
    """Collection of CVE-like hostile DNS packets that must all be rejected cleanly."""
    hostile = []

    def hdr(qd=0, an=0, ns=0, ar=0):
        return struct.pack(">HHHHHH", 0xDEAD, 0x8180, qd, an, ns, ar)

    # 1. Truncated headers (0..11 bytes)
    for n in range(12):
        hostile.append((f"truncated_header_{n}", b"\x00" * n))

    # 2. Classic self-pointer loop at offset 12 (0xC0 0x0C)
    hostile.append(("self_pointer_qname", hdr(qd=1) + b"\xC0\x0C\x00\x01\x00\x01"))

    # 3. Label followed by self-pointer back to start of same name
    hostile.append(("label_then_self_pointer", hdr(qd=1) + b"\x01a\xC0\x0C\x00\x01\x00\x01"))

    # 4. 2-cycle loop (12 -> 14, 14 -> 12)
    hostile.append(("two_cycle_loop", hdr(qd=1) + b"\xC0\x0E\xC0\x0C\x00\x01\x00\x01"))

    # 5. 3-cycle loop (12 -> 14 -> 16 -> 12)
    hostile.append(("three_cycle_loop", hdr(qd=1) + b"\xC0\x0E\xC0\x10\xC0\x0C\x00\x01\x00\x01"))

    # 6. Forward pointer (12 -> 18 where valid name sits)
    hostile.append(("forward_pointer", hdr(qd=1) + b"\xC0\x12\x00\x01\x00\x01\x01a\x00"))

    # 7. Out-of-bounds pointer (0xFF 0xFF)
    hostile.append(("oob_pointer", hdr(qd=1) + b"\xFF\xFF\x00\x01\x00\x01"))

    # 8. Truncated pointer (single 0xC0 at EOF)
    hostile.append(("truncated_pointer", hdr(qd=1) + b"\xC0"))

    # 9. Invalid label type prefixes 0x40 and 0x80
    for tag in (0x40, 0x41, 0x7F, 0x80, 0x81, 0xBF):
        hostile.append((f"invalid_label_prefix_0x{tag:02x}", hdr(qd=1) + bytes([tag, ord("a"), 0]) + b"\x00\x01\x00\x01"))

    # 10. Uncompressed name > 255 bytes (256 bytes: 63+63+63+62)
    over_name = b"\x3f" + b"a" * 63 + b"\x3f" + b"b" * 63 + b"\x3f" + b"c" * 63 + b"\x3e" + b"d" * 62 + b"\x00"
    assert len(over_name) == 256
    hostile.append(("name_256_bytes", hdr(qd=1) + over_name + b"\x00\x01\x00\x01"))

    # 11. Compressed name expanding to 256 bytes (200-byte name in Q1, 56-byte prefix + ptr in Q2)
    n_base = b"\x3f" + b"a" * 63 + b"\x3f" + b"b" * 63 + b"\x3f" + b"c" * 63 + b"\x07" + b"d" * 7 + b"\x00"
    assert len(n_base) == 201
    hostile.append((
        "compressed_name_256_bytes",
        hdr(qd=2) + n_base + b"\x00\x01\x00\x01" + b"\x36" + b"e" * 54 + b"\xC0\x0C\x00\x01\x00\x01",
    ))

    # 12. Self-pointer inside CNAME RDATA
    hostile.append((
        "self_pointer_in_cname_rdata",
        hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_CNAME, CLASS_IN, 60, 2) + b"\xC0\x17",
    ))

    # 13. CNAME RDATA reading past rdlength into next bytes
    hostile.append((
        "cname_rdata_truncated_in_rdlen",
        hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_CNAME, CLASS_IN, 60, 3) + b"\x03abc\x00",
    ))

    # 14. Truncated and oversized A / AAAA RDATA
    for bad_len in (0, 1, 3, 5):
        hostile.append((
            f"bad_a_rdlen_{bad_len}",
            hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_A, CLASS_IN, 60, bad_len) + b"\x01" * bad_len,
        ))
    for bad_len in (0, 4, 15, 17):
        hostile.append((
            f"bad_aaaa_rdlen_{bad_len}",
            hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_AAAA, CLASS_IN, 60, bad_len) + b"\x01" * bad_len,
        ))

    # 15. Truncated RDATA (rdlength claims 10 bytes, packet has 4)
    hostile.append((
        "truncated_rdata_eof",
        hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_TXT, CLASS_IN, 60, 10) + b"\x03abc",
    ))

    # 16. Malformed TXT (rdlen=0, or chunk length exceeds rdlen)
    hostile.append(("txt_empty_rdata", hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_TXT, CLASS_IN, 60, 0)))
    hostile.append(("txt_chunk_overflow", hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_TXT, CLASS_IN, 60, 3) + b"\x05ab"))

    # 17. Malformed MX / SRV / SOA RDATA
    hostile.append(("mx_too_short", hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_MX, CLASS_IN, 60, 2) + b"\x00\x0A"))
    hostile.append(("mx_trailing_byte", hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_MX, CLASS_IN, 60, 4) + b"\x00\x0A\x00\xFF"))
    hostile.append(("srv_too_short", hdr(an=1) + b"\x00" + struct.pack(">HHIH", TYPE_SRV, CLASS_IN, 60, 6) + b"\x00" * 6))
    hostile.append(("soa_short_fixed", hdr(ns=1) + b"\x00" + struct.pack(">HHIH", TYPE_SOA, CLASS_IN, 60, 21) + b"\x00\x00" + b"\x00" * 19))
    hostile.append(("soa_extra_fixed", hdr(ns=1) + b"\x00" + struct.pack(">HHIH", TYPE_SOA, CLASS_IN, 60, 23) + b"\x00\x00" + b"\x00" * 21))

    # 18. Malformed EDNS0 OPT records
    opt_rr = b"\x00" + struct.pack(">HHIH", TYPE_OPT, 1232, 0x00008000, 0)
    hostile.append(("opt_in_answer", hdr(an=1) + opt_rr))
    hostile.append(("opt_in_authority", hdr(ns=1) + opt_rr))
    hostile.append(("duplicate_opt", hdr(ar=2) + opt_rr + opt_rr))
    hostile.append(("opt_non_root_name", hdr(ar=1) + b"\x01a\x00" + struct.pack(">HHIH", TYPE_OPT, 1232, 0, 0)))
    hostile.append(("opt_truncated_option_hdr", hdr(ar=1) + b"\x00" + struct.pack(">HHIH", TYPE_OPT, 1232, 0, 2) + b"\x00\x0A"))
    hostile.append(("opt_truncated_option_data", hdr(ar=1) + b"\x00" + struct.pack(">HHIH", TYPE_OPT, 1232, 0, 6) + b"\x00\x0A\x00\x04\x01\x02"))

    # 19. Trailing garbage after valid packet
    hostile.append(("trailing_garbage", hdr() + b"\x00"))

    return hostile


def run_hostile_tests(oracle: Oracle) -> int:
    checks = 0
    for label, pkt in build_hostile_suite():
        ref = parse_full_ref(pkt)
        assert ref is None, f"reference unexpectedly accepted hostile packet {label}"
        got_val = oracle.query(f"VALIDATE {to_hex(pkt)}")
        if not got_val.startswith("ERR "):
            raise AssertionError(f"VALIDATE accepted hostile packet {label}: got {got_val!r}")
        got_full = oracle.query(f"PARSE_FULL {to_hex(pkt)}")
        if not got_full.startswith("ERR "):
            raise AssertionError(f"PARSE_FULL accepted hostile packet {label}: got {got_full!r}")
        checks += 2
    return checks


def run_fuzz_tests(oracle: Oracle, count: int, rng: random.Random) -> int:
    checks = 0
    seeds = [generate_valid_packet(rng, i) for i in range(40)]
    for i in range(count):
        mode = i % 5
        if mode == 0:
            pkt = bytes(rng.randrange(0, 256) for _ in range(rng.randint(0, 128)))
        else:
            base = bytearray(rng.choice(seeds))
            if mode == 1 and len(base) > 1:
                # Truncate at random offset
                pkt = bytes(base[: rng.randrange(0, len(base))])
            elif mode == 2 and len(base) > 14:
                # Inject compression pointer mutation
                pos = rng.randrange(12, len(base) - 1)
                base[pos] = rng.choice([0x40, 0x80, 0xC0, 0xFF])
                base[pos + 1] = rng.randrange(0, len(base) + 8) & 0xFF
                pkt = bytes(base)
            elif mode == 3 and len(base) > 0:
                # Random byte flips
                for _ in range(rng.randint(1, 3)):
                    idx = rng.randrange(0, len(base))
                    base[idx] ^= rng.randrange(1, 256)
                pkt = bytes(base)
            else:
                # Append trailing byte or mutate header counts
                if rng.random() < 0.5:
                    pkt = bytes(base) + bytes([rng.randrange(0, 256)])
                else:
                    base[rng.randrange(4, 12)] = rng.randrange(0, 16)
                    pkt = bytes(base)

        expected = parse_full_ref(pkt)
        got = oracle.query(f"PARSE_FULL {to_hex(pkt)}")
        if expected is None:
            if not got.startswith("ERR "):
                raise AssertionError(f"Fuzz {i}: oracle accepted invalid packet {pkt.hex()}: {got!r}")
        else:
            if got != expected:
                raise AssertionError(f"Fuzz {i}: mismatch on {pkt.hex()}:\n  expected={expected}\n  got={got}")
        checks += 1
    return checks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True, help="Path to dns_oracle binary")
    ap.add_argument("--cases", type=int, default=400, help="Number of valid generated DNS packets")
    ap.add_argument("--fuzz", type=int, default=500, help="Number of differential fuzz cases")
    ap.add_argument("--seed", type=int, default=20261220, help="PRNG seed")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    oracle = Oracle(args.binary)
    try:
        n_names = run_name_tests(oracle)
        n_valid = run_valid_corpus(oracle, args.cases, rng)
        n_build = run_serializer_checks(oracle, rng)
        n_hostile = run_hostile_tests(oracle)
        n_fuzz = run_fuzz_tests(oracle, args.fuzz, rng)
        total = n_names + n_valid + n_build + n_hostile + n_fuzz
        print(
            f"rattle-dns differential test PASSED: {total} checks "
            f"(names={n_names}, valid_packets={n_valid}, serializer_roundtrip={n_build}, "
            f"hostile_cve={n_hostile}, fuzz={n_fuzz}, 0 mismatches, 0 panics)"
        )
    finally:
        oracle.close()


if __name__ == "__main__":
    main()
