<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-dns: formally verified zero-allocation DNS wire-format library for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-dns/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-dns/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-dns/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-dns?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-5%2F5%20targets-1b7a4b" alt="Proved 5/5">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified zero-allocation DNS wire-format parser, validator, and serializer for Rattle.</b><br>
  RFC 1035, RFC 3596 (AAAA), RFC 2782 (SRV), and RFC 6891 (EDNS0) compiled under <code>#![total]</code>,<br>
  checked in AnTT down to x86-64 machine-code verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#see-it-in-action">Demo</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#differential-testing">Differential testing</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

DNS wire-format parsers sit directly on untrusted UDP and TCP network boundaries and have a long history of critical vulnerabilities: infinite loops on crafted compression pointers (`0xC0 0x0C` self-pointers and multi-hop pointer cycles), stack or heap overflows when compressed names expand past 255 octets, out-of-bounds reads when `RDLENGTH` disagrees with the actual RDATA or packet length, and silent acceptance of invalid label prefixes (`0x40`/`0x80`) or misplaced EDNS0 `OPT` records.

**rattle-dns** implements a modular, zero-allocation DNS wire-format stack in [Rattle](https://github.com/anthropics/rattle) where every library crate and O3 binary compiles under `#![total]` with AnTT proofs and zero `proved = False` escape hatches. Every pointer jump, slice index, RFC 1035 length limit, and round-trip theorem is checked mathematically down to x86-64 verdicts.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running AnTT proofs, differential CVE tests, and O3 benchmarks" width="820">
</p>

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//name:dns_name` | RFC 1035 §2.3.4 / §4.1.4 | Loop-free compression pointer decoding (`decode_name`, `decode_name_in_bounds`, `skip_name`), strict `<= 63` / `<= 255` limits, `0x40`/`0x80` rejection, wire and ASCII encoders/decoders, case-insensitive comparison |
| `//wire:dns_wire` | RFC 1035, 3596, 2782, 6891 | 12-byte header codec, Question/Answer/Authority/Additional parsing and full-packet validation, typed zero-allocation RDATA codecs for `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, `TXT`, `SRV`, `SOA`, and `OPT` (EDNS0) |
| `//:rattle_dns` | Umbrella | Re-exports `name` and `wire` with an end-to-end query and multi-level compressed response integration test |
| `//benches:dns_bench` | O3 benchmark | Proved `o3 = True` single-threaded benchmark reporting `ns/op` and `Mpkt/s` for DNS queries, compressed responses, and name decoding |
| `//tools/diff_oracle:dns_oracle` | O3 diff oracle | Proved `o3 = True` stdin/stdout oracle for bidirectional differential testing, CVE-like hostile packet checks, and fuzzing |

## Formal guarantees

Every target in this repository satisfies the static verification policy enforced in [CI](.github/workflows/ci.yml):

| Property | Scope | Formal guarantee in AnTT |
|---|---|---|
| Hygiene | All crates & binaries | Zero `unsafe` blocks, zero AnTT `axiom` declarations, zero `?` proof holes, zero `proved = False` targets |
| Impossibility of DNS pointer loops | `name/specs/Lib.antt`, `name::decode_name_in_bounds`, `name::skip_name_in_bounds` | Every compression pointer jump enforces strict descent `ptr < ptr_limit` with termination measure `(255 - out_len) + ptr_limit` and jump budget `<= 128`. `no_pointer_loop`, `no_self_pointer`, `no_two_cycle`, and `pointer_chain_bounded` prove any self-pointer (`0xC0 0x0C`) or cycle impossible |
| Strict RFC 1035 name bounds | `name::decode_name`, `name::validate_uncompressed_name`, `name::encode_wire_name` | Inductive `ValidName` specification proves every label has length `1..=63`, total expanded wire length is `1..=255`, invalid label prefixes `0x40`/`0x80` are rejected, and all output writes stay within caller buffer bounds |
| Strict RDATA containment | `wire::parse_record_header`, `wire::parse_rdata_*`, `wire::validate_packet` | Every RR header proves `rdata_offset + rdlength == next_pos <= pkt.len()` (`RdataInPacket`). All domain-name RDATA decoders (`CNAME`, `NS`, `PTR`, `MX`, `SRV`, `SOA`) restrict non-jumped reads to `rdata_offset..rdata_offset + rdlength` via `decode_name_in_bounds` |
| Header round-trip theorem | `wire::encode_header` + `wire::decode_header` | `encode_header` establishes `HeaderBytesAt` and `decode_header` proves `round_trip_header`: decoding any encoded 12-byte header returns `Ok(h)` with exact equality on all six 16-bit fields (`be_u16_round_trip`, `header_round_trip_sound`) |
| Uncompressed name & question round-trip | `name::encode_wire_name` + `name::decode_name`, `wire::encode_question` + `wire::parse_question` | `decode_name_in_bounds` proves `round_trip_uncompressed` (`wire_len == name_len`, `next_pos == start + name_len`, `jumps == 0`, bytewise `BytesEqSlice`); `encode_question` establishes `IsQuestionAt` and `parse_question` proves `round_trip_question` |
| EDNS0 & full-packet invariants | `wire::parse_opt_record`, `wire::validate_packet` | Enforces RFC 6891 root-only OPT owner name (`0x00`), OPT restricted to Additional section with at most one OPT record, bounded OPT option TLVs, and exact packet end (`packet_end == pkt.len()`) with no trailing garbage |

## Benchmarks

Measured with `bazel run //benches:dns_bench` (`o3 = True`, single thread, zero heap allocation, Intel Core i7-10750H x86-64 inside Linux container):

| Operation | Workload | Latency | Throughput | Packet size |
|---|---|---|---|---|
| `encode_query` | `A` + EDNS0 `OPT` | **13.8 ns/op** | **72.05 Mpkt/s** | 44 B |
| `decode_name` | 2-hop compressed name | **15.3 ns/op** | **65.22 Mpkt/s** | 17 B |
| `parse_query` | Validate + decode `A` + EDNS0 query | **35.4 ns/op** | **28.22 Mpkt/s** | 44 B |
| `encode_response` | Header + Question + `A` + `AAAA` + EDNS0 | **36.8 ns/op** | **27.14 Mpkt/s** | 118 B |
| `validate_packet` | Full validation (`MX` + `TXT` + `SRV` + `SOA` + `OPT`) | **73.1 ns/op** | **13.66 Mpkt/s** | 274 B |
| `parse_response` | Validate + extract compressed (`CNAME` + 2x `A` + `AAAA` + `OPT`) | **178.2 ns/op** | **5.61 Mpkt/s** | 122 B |

## Differential testing

In addition to unit and integration tests in every crate, CI builds the proved O3 oracle (`//tools/diff_oracle:dns_oracle`) and runs [tools/diff_test.py](tools/diff_test.py) against an independent RFC 1035 / 3596 / 2782 / 6891 reference serializer and decoder:

```sh
bazel build //tools/diff_oracle:dns_oracle
python3 tools/diff_test.py --binary "$(bazel info bazel-bin)/tools/diff_oracle/dns_oracle" --cases 500 --fuzz 1000
```

Each CI run executes **1,704 differential, hostile CVE-like, and fuzz checks**:
- **500 valid DNS queries and multi-section responses** with multi-level RFC 1035 label compression, `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX`, multi-chunk `TXT` (> 255 bytes), `SRV`, `SOA`, and `OPT`/EDNS0 options.
- **80 bidirectional serializer round-trips** verifying byte-for-byte wire equality between `rattle-dns` encoders and the reference serializer.
- **104 hostile CVE-like packet checks** covering self-pointers (`0xC0 0x0C`), 2-cycle and 3-cycle pointer loops, forward and out-of-bounds pointers, invalid `0x40`/`0x80` label prefixes, labels > 63 bytes, uncompressed and compressed names expanding to > 255 bytes, truncated and oversized RDATA across all record types, malformed TXT/OPT records, and trailing garbage.
- **1,000 differential fuzz cases** (bit flips, truncations, compression pointer mutations, random payloads) with **0 mismatches** and **0 panics**.

## Usage

Depend on individual crates or the umbrella library from your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "dns_demo",
    deps = [
        "@rattle//library/std",
        "@rattle_dns//:rattle_dns",
    ],
)
```

Build, validate, and parse a DNS query with EDNS0 and zero heap allocation:

```rust
use rattle_dns::{name, wire};

let mut qname = [0u8; 255];
let qname_len = name::encode_name_from_text(b"www.example.com", &mut qname, 0).unwrap();

let mut pkt = [0u8; 512];
let hdr = wire::Header {
    id: 0x1337,
    flags: wire::Header::build_flags(false, 0, false, false, true, false, true, false, wire::RCODE_NOERROR),
    qdcount: 1,
    ancount: 0,
    nscount: 0,
    arcount: 1,
};

let p1 = wire::encode_header(&hdr, &mut pkt).unwrap();
let p2 = wire::encode_question(&qname[0..qname_len], wire::TYPE_AAAA, wire::CLASS_IN, &mut pkt, p1).unwrap();
let p3 = wire::encode_rr_opt(1232, 0, 0, wire::EDNS_FLAG_DO, b"", &mut pkt, p2).unwrap();

let summary = wire::validate_packet(&pkt[0..p3]).unwrap();
assert!(summary.has_edns0 && summary.edns_udp_size == 1232);

let mut out_wire = [0u8; 255];
let (qref, wlen) = wire::parse_question(&pkt[0..p3], summary.questions_start, &mut out_wire).unwrap();
assert!(qref.qtype == wire::TYPE_AAAA && &out_wire[0..wlen] == &qname[0..qname_len]);
```

## Building and proving

With the prebuilt Docker toolchain (Linux x86-64):

```sh
docker run --rm -v "$PWD":/workspace -w /workspace ghcr.io/rattle-tools/rattle:0.1.0 \
  bazel test --override_module=rattle=/opt/rattle/rattle //...
```

With a local Rattle checkout configured in `user.bazelrc`:

```sh
echo "common --override_module=rattle=/path/to/rattle/rattle" > user.bazelrc
bazel test //...
```

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent third-party security audit. While all slice accesses, compression pointer chains, RFC 1035 limits, and round-trip properties are formally proved in AnTT down to x86-64 verdicts, production deployments should perform independent review. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
