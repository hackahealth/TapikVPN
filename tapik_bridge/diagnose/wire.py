"""Wire formats used by the diagnostics: DNS, TLS ClientHello, TLS record splitting and QUIC Initial.

Ported with changes from FilterNet (https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad):
filternet/dns_raw.py, filternet/dpi.py, pkg/filternet/dpi_probe.go, pkg/filternet/proto_quic.go.
Every function is pure: randomness comes from the `rand` argument so tests can pin the bytes.
"""

import hashlib
import hmac
import ipaddress
import os
import socket
import struct

# --------------------------------------------------------------------------- DNS

QTYPE_A, QTYPE_AAAA, QTYPE_HTTPS = 1, 28, 65


def encode_dns_name(domain):
    labels = [p.encode("idna") for p in domain.strip(".").split(".") if p]
    if any(len(label) > 63 for label in labels):
        raise ValueError(f"DNS label too long in {domain!r}")
    return b"".join(bytes([len(p)]) + p for p in labels) + b"\x00"


def skip_dns_name(wire, offset):
    """Offset just after the (possibly compressed) name that starts at `offset`."""
    while offset < len(wire):
        length = wire[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("truncated DNS name")


def build_dns_query(domain, qtype=QTYPE_A, txid=None, rand=os.urandom):
    if txid is None:
        txid = struct.unpack("!H", rand(2))[0]
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)       # recursion desired, one question
    return header + encode_dns_name(domain) + struct.pack("!HH", qtype, 1)


def parse_dns_reply(wire, txid=None):
    """{"ok", "rcode", "ips", "https_rr", "ttl"}; ok is False for a short or mismatched reply."""
    res = {"ok": False, "rcode": None, "ips": [], "https_rr": 0, "ttl": None}
    if len(wire) < 12:
        return res
    rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", wire[:12])
    if txid is not None and rid != txid:
        return res
    res["rcode"] = flags & 0x0F
    try:
        off = 12
        for _ in range(qdcount):
            off = skip_dns_name(wire, off) + 4
        for _ in range(ancount):
            off = skip_dns_name(wire, off)
            if off + 10 > len(wire):
                break
            atype, _, ttl, rdlen = struct.unpack("!HHIH", wire[off:off + 10])
            off += 10
            rdata = wire[off:off + rdlen]
            off += rdlen
            if res["ttl"] is None:
                res["ttl"] = ttl
            if atype == QTYPE_A and len(rdata) == 4:
                res["ips"].append(socket.inet_ntop(socket.AF_INET, rdata))
            elif atype == QTYPE_AAAA and len(rdata) == 16:
                res["ips"].append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif atype == QTYPE_HTTPS:
                res["https_rr"] += 1
    except ValueError:
        return res
    res["ok"] = True
    return res


def classify_dns(ips, sinkhole_prefixes=(), safesearch_ips=()):
    """SINKHOLE / FORCED_SAFESEARCH / PRIVATE_HIJACK / EMPTY / OK for the addresses of one answer."""
    if not ips:
        return "EMPTY"
    if sinkhole_prefixes and any(ip.startswith(tuple(sinkhole_prefixes)) for ip in ips):
        return "SINKHOLE"
    if any(ip in set(safesearch_ips) for ip in ips):
        return "FORCED_SAFESEARCH"
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_reserved or addr.is_link_local:
            return "PRIVATE_HIJACK"
    return "OK"


# --------------------------------------------------------------------------- TLS

CIPHERS = bytes.fromhex("130113021303c02fc02bc030c02ccca9cca8")
SIG_ALGS = bytes.fromhex("040308040401050308050501")
GROUPS = bytes.fromhex("001d00170018")


def _ext(ext_type, payload):
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_client_hello(sni, tls12=False, pad_to=0, grease_ech=False, alpn=(b"h2", b"http/1.1"),
                       extra_exts=b"", empty_session=False, rand=os.urandom):
    """A TLS handshake message (type 1) without the record header."""
    random_bytes = rand(32)
    session_id = b"" if empty_session else rand(32)
    host = sni.encode("idna")
    server_name = b"\x00" + struct.pack("!H", len(host)) + host
    exts = _ext(0x0000, struct.pack("!H", len(server_name)) + server_name)
    alpn_list = b"".join(bytes([len(p)]) + p for p in alpn)
    exts += _ext(0x0010, struct.pack("!H", len(alpn_list)) + alpn_list)
    exts += _ext(0x000D, struct.pack("!H", len(SIG_ALGS)) + SIG_ALGS)
    exts += _ext(0x000A, struct.pack("!H", len(GROUPS)) + GROUPS)
    if not tls12:
        versions = b"\x03\x04\x03\x03"
        exts += _ext(0x002B, bytes([len(versions)]) + versions)
        share = struct.pack("!HH", 0x001D, 32) + rand(32)
        exts += _ext(0x0033, struct.pack("!H", len(share)) + share)
    exts += extra_exts
    if grease_ech:
        exts += _ext(0xFE0D, rand(168))
    if pad_to:
        current = 2 + 32 + 1 + len(session_id) + 2 + len(CIPHERS) + 2 + 2 + len(exts) + 4
        if current + 4 <= pad_to:                                 # the padding extension has a 4-byte header
            exts += _ext(0x0015, b"\x00" * (pad_to - current - 4))
    body = (b"\x03\x03" + random_bytes + bytes([len(session_id)]) + session_id
            + struct.pack("!H", len(CIPHERS)) + CIPHERS + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def tls_record(payload, content_type=0x16):
    return bytes([content_type]) + b"\x03\x01" + struct.pack("!H", len(payload)) + payload


SEND_MODES = ("normal", "tls12", "pad1800", "ech_grease", "split_5b", "split_midsni", "split_2b",
              "rec_split_2", "rec_split_5")


def hello_for_mode(sni, mode, rand=os.urandom):
    if mode == "tls12":
        return build_client_hello(sni, tls12=True, rand=rand)
    if mode == "pad1800":
        return build_client_hello(sni, pad_to=1800, rand=rand)
    if mode == "ech_grease":
        return build_client_hello(sni, grease_ech=True, rand=rand)
    return build_client_hello(sni, rand=rand)


def _sni_cut(data, sni):
    idx = data.find(sni.encode("idna"))
    return idx + max(1, len(sni) // 2) if idx > 0 else len(data) // 2


def segments_for_mode(hello, sni, mode):
    """[(bytes, delay_after_seconds)] to write for `mode`. TCP splits keep one TLS record;
    rec_split_* cut the handshake into several TLS records (the server reassembles both)."""
    if mode not in SEND_MODES:
        raise ValueError(f"unknown TLS send mode {mode!r}")
    record = tls_record(hello)
    if mode == "split_5b":
        return [(record[:5], 0.015), (record[5:], 0.0)]
    if mode == "split_midsni":
        cut = _sni_cut(record, sni)
        return [(record[:cut], 0.015), (record[cut:], 0.0)]
    if mode == "split_2b":
        head = [(record[off:off + 2], 0.002) for off in range(0, min(80, len(record)), 2)]
        return head + ([(record[80:], 0.0)] if len(record) > 80 else [])
    if mode == "rec_split_2":
        cut = _sni_cut(hello, sni)
        return [(tls_record(hello[:cut]) + tls_record(hello[cut:]), 0.0)]
    if mode == "rec_split_5":
        size = max(1, len(hello) // 5)
        return [(b"".join(tls_record(hello[i:i + size]) for i in range(0, len(hello), size)), 0.0)]
    return [(record, 0.0)]


def classify_tls_reply(data):
    if not data:
        return "EOF_CLOSE"
    if data[0] == 0x16 and len(data) > 5 and data[5] == 0x02:
        return "TLS_SERVER_HELLO"
    if data[0] == 0x15 and len(data) >= 7:
        return f"TLS_ALERT_{data[5]}_{data[6]}"
    if data.startswith(b"HTTP/"):
        return "RAW_HTTP_" + data.split(b"\r\n", 1)[0].decode("latin1", "replace")
    return f"DATA_{data[0]:#x}"


# --------------------------------------------------------------------------- QUIC v1 Initial (RFC 9001)

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def hkdf_expand_label(secret, label, length):
    full = b"tls13 " + (label.encode() if isinstance(label, str) else label)
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def quic_client_initial_keys(dcid):
    initial = hmac.new(QUIC_V1_SALT, dcid, hashlib.sha256).digest()
    client = hkdf_expand_label(initial, "client in", 32)
    return {"initial_secret": initial, "client_secret": client,
            "key": hkdf_expand_label(client, "quic key", 16),
            "iv": hkdf_expand_label(client, "quic iv", 12),
            "hp": hkdf_expand_label(client, "quic hp", 16)}


def quic_header_mask(hp_key, sample):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
    return encryptor.update(sample) + encryptor.finalize()


def build_quic_initial(sni, alpn=b"h3", rand=os.urandom):
    """A padded (>= 1200 bytes) QUIC v1 client Initial carrying a TLS ClientHello."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    dcid, scid = rand(8), rand(8)
    params = (b"\x04\x04\x80\x10\x00\x00" b"\x05\x02\x44\x00" b"\x06\x02\x44\x00" b"\x08\x01\x04"
              + b"\x0f" + bytes([len(scid)]) + scid)
    hello = build_client_hello(sni, alpn=(alpn,), extra_exts=_ext(0x0039, params), empty_session=True, rand=rand)
    crypto = b"\x06\x00" + struct.pack("!H", 0x4000 | len(hello)) + hello
    pn_len = 4
    fixed = 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + pn_len
    payload = crypto + b"\x00" * max(0, 1200 - (fixed + len(crypto) + 16))
    length = len(payload) + pn_len + 16
    header = (b"\xc3" + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
              + b"\x00" + struct.pack("!H", 0x4000 | length) + b"\x00" * pn_len)
    keys = quic_client_initial_keys(dcid)
    sealed = AESGCM(keys["key"]).encrypt(keys["iv"], payload, header)   # packet number 0: nonce = iv
    mask = quic_header_mask(keys["hp"], sealed[4 - pn_len:4 - pn_len + 16])
    protected = bytearray(header)
    protected[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        protected[-pn_len + i] ^= mask[1 + i]
    return bytes(protected) + sealed
