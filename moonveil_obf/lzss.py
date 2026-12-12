import collections
import struct

winbits = 11
lenbits = 5
winsize = 1 << winbits
lenmask = (1 << lenbits) - 1
minmatch = 3
maxmatch = minmatch + lenmask


def lzsscompress(data: bytes) -> bytes:
    n = len(data)
    pos = 0
    out = bytearray()
    ht: dict[bytes, list[int]] = collections.defaultdict(list)
    while pos < n:
        flagidx = len(out)
        out.append(0)
        flags = 0
        for bit in range(8):
            if pos >= n:
                break
            bestlen = 0
            bestdist = 0
            if pos + minmatch <= n:
                key = data[pos : pos + 3]
                cands = ht.get(key)
                if cands:
                    ws = max(0, pos - (winsize - 1))
                    lim = min(maxmatch, n - pos)
                    for j in cands:
                        if j < ws:
                            continue
                        maxm = min(lim, pos - j)
                        if maxm < minmatch:
                            continue
                        ml = 3
                        while ml < maxm and data[j + ml] == data[pos + ml]:
                            ml += 1
                        if ml > bestlen:
                            bestlen = ml
                            bestdist = pos - j - 1
                            if bestlen == maxmatch:
                                break
                ht[key].append(pos)
            if bestlen >= minmatch:
                ref = (bestdist << lenbits) | (bestlen - minmatch)
                out.extend(struct.pack(">H", ref))
                pos += bestlen
            else:
                flags |= 1 << bit
                out.append(data[pos])
                pos += 1
        out[flagidx] = flags
    return bytes(out)


def lzssdecompress(data: bytes) -> bytes:
    pos = 0
    n = len(data)
    out = []
    window = b""
    while pos < n:
        flags = data[pos]
        pos += 1
        for unused in range(8):
            chunk = None
            if flags & 1:
                if pos < n:
                    chunk = data[pos : pos + 1]
                    pos += 1
            else:
                if pos + 1 < n:
                    ref = struct.unpack_from(">H", data, pos)[0]
                    pos += 2
                    dist = ref >> lenbits
                    length = (ref & lenmask) + minmatch
                    hd0 = len(window) - dist - 1
                    if hd0 < 0 or hd0 >= len(window):
                        raise ValueError(f"Invalid LZSS backreference dist={dist} window={len(window)}")
                    chunk = window[hd0 : hd0 + length]
            flags >>= 1
            if chunk is not None:
                out.append(chunk)
                window = (window + chunk)[-winsize:]
    return b"".join(out)
