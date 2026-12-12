import base64
import hashlib
import struct


B85_BASE_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+,-./:;<=>?@^{}"
assert len(B85_BASE_ALPHABET) == 85 and len(set(B85_BASE_ALPHABET)) == 85


def shuffled_b85_alphabet(rng) -> str:
    chars = list(B85_BASE_ALPHABET)
    rng.shuffle(chars)
    return "".join(chars)


def b85encode_custom(data: bytes, alphabet: str) -> str:
    if len(alphabet) != 85:
        raise ValueError("Custom Base85 alphabet must have length 85")
    out: list[str] = []
    n = len(data)
    i = 0
    while i < n:
        rem = n - i
        take = 4 if rem >= 4 else rem
        b0 = data[i]
        b1 = data[i + 1] if take > 1 else 0
        b2 = data[i + 2] if take > 2 else 0
        b3 = data[i + 3] if take > 3 else 0
        val = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
        d4 = val % 85
        val //= 85
        d3 = val % 85
        val //= 85
        d2 = val % 85
        val //= 85
        d1 = val % 85
        d0 = val // 85
        digits = (d0, d1, d2, d3, d4)
        emit_cnt = 5 if take == 4 else (take + 1)
        for k in range(emit_cnt):
            out.append(alphabet[digits[k]])
        i += take
    return "".join(out)


def b85decode_custom(text: str, alphabet: str) -> bytes:
    if len(alphabet) != 85:
        raise ValueError("Custom Base85 alphabet must have length 85")
    inv = {ch: idx for idx, ch in enumerate(alphabet)}
    out = bytearray()
    n = len(text)
    i = 0
    while i < n:
        rem = n - i
        take = 5 if rem >= 5 else rem
        if take < 2:
            break
        val = 0
        for j in range(5):
            d = inv[text[i + j]] if j < take else 84
            val = val * 85 + d
        b3 = val & 0xFF
        b2 = (val >> 8) & 0xFF
        b1 = (val >> 16) & 0xFF
        b0 = (val >> 24) & 0xFF
        if take == 5:
            out.extend((b0, b1, b2, b3))
        elif take == 4:
            out.extend((b0, b1, b2))
        elif take == 3:
            out.extend((b0, b1))
        else:
            out.append(b0)
        i += take
    return bytes(out)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    cleaned = "".join(c for c in text if c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    return base64.b64decode(cleaned)


def xorrepeat(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key must be non-empty")
    kl = len(key)
    return bytes(data[i] ^ key[i % kl] for i in range(len(data)))


def xorsalted(data: bytes, key: bytes, salt: bytes) -> bytes:
    return xorrepeat(data, salt + key)


def xorkeylength(plaintextlen: int) -> int:
    return max(1, plaintextlen // 2)


def sha256raw(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def quarterround(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl32(s[b] ^ s[c], 7)


def chacha20xor(
    data: bytes,
    nonce: bytes,
    key: bytes,
    sigma: tuple[int, int, int, int],
    counter: int = 0,
) -> bytes:
    if len(key) != 32:
        raise ValueError(f"ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 12:
        raise ValueError(f"ChaCha20 nonce must be 12 bytes, got {len(nonce)}")
    kw = list(struct.unpack("<8I", key))
    nw = list(struct.unpack("<3I", nonce))
    sig = [w & 0xFFFFFFFF for w in sigma]
    out = bytearray()
    ctr = counter & 0xFFFFFFFF
    for off in range(0, len(data), 64):
        st = sig + kw + [ctr] + nw
        wk = st[:]
        for unused in range(10):
            quarterround(wk, 0, 4, 8, 12)
            quarterround(wk, 1, 5, 9, 13)
            quarterround(wk, 2, 6, 10, 14)
            quarterround(wk, 3, 7, 11, 15)
            quarterround(wk, 0, 5, 10, 15)
            quarterround(wk, 1, 6, 11, 12)
            quarterround(wk, 2, 7, 8, 13)
            quarterround(wk, 3, 4, 9, 14)
        ks = struct.pack("<16I", *((st[j] + wk[j]) & 0xFFFFFFFF for j in range(16)))
        blk = data[off : off + 64]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)
