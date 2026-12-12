import os
import random
import secrets
from typing import Sequence, TypeVar

t = TypeVar("t")


class pcg32:
    mult = 6364136223846793005
    mask64 = (1 << 64) - 1
    mask32 = (1 << 32) - 1

    def __init__(self, seed: int, seq: int = 1):
        self.state = 0
        self.inc = ((seq << 1) | 1) & self.mask64
        self.nextu32()
        self.state = (self.state + (seed & self.mask64)) & self.mask64
        self.nextu32()

    def nextu32(self) -> int:
        old = self.state
        self.state = (old * self.mult + self.inc) & self.mask64
        xorshifted = (((old >> 18) ^ old) >> 27) & self.mask32
        rot = (old >> 59) & 31
        return ((xorshifted >> rot) | (xorshifted << ((-rot) & 31))) & self.mask32


class obfrng:

    def __init__(self, seed: int | None = None, backend: str | None = None):
        if backend is None:
            backend = "csprng" if seed is None else "pcg32"
        self.backend = backend
        if backend == "csprng":
            self.seed: int | None = None
            self.pcg: pcg32 | None = None
            self.py: random.Random | None = None
        else:
            if seed is None:
                seed = int.from_bytes(os.urandom(8), "little")
            self.seed = seed
            if backend == "pcg32":
                self.pcg = pcg32(seed)
                self.py = None
            else:
                self.pcg = None
                self.py = random.Random(seed)

    def u32(self) -> int:
        if self.backend == "csprng":
            return secrets.randbits(32)
        if self.pcg is not None:
            return self.pcg.nextu32()
        assert self.py is not None
        return self.py.getrandbits(32)

    def i32(self) -> int:
        v = self.u32()
        return v if v < 0x80000000 else v - 0x100000000

    def randint(self, lo: int, hi: int) -> int:
        assert lo <= hi
        span = hi - lo + 1
        if span == 1:
            return lo
        if self.backend == "csprng":
            return lo + secrets.randbelow(span)
        if self.pcg is not None:
            if span <= 0x100000000:
                limit = (0x100000000 // span) * span
                while True:
                    r = self.u32()
                    if r < limit:
                        return lo + (r % span)
            else:
                r = (self.u32() << 32) | self.u32()
                return lo + (r % span)
        assert self.py is not None
        return self.py.randint(lo, hi)

    def randnonzero(self, lo: int, hi: int) -> int:
        while True:
            v = self.randint(lo, hi)
            if v != 0:
                return v

    def random(self) -> float:
        return self.u32() / 4294967296.0

    def randbytes(self, n: int) -> bytes:
        if self.backend == "csprng":
            return os.urandom(n)
        out = bytearray(n)
        i = 0
        while i < n:
            w = self.u32()
            for shift in (0, 8, 16, 24):
                if i < n:
                    out[i] = (w >> shift) & 0xFF
                    i += 1
        return bytes(out)

    def choice(self, seq: Sequence[t]) -> t:
        return seq[self.randint(0, len(seq) - 1)]

    def shuffle(self, lst: list[t]) -> list[t]:
        for i in range(len(lst) - 1, 0, -1):
            j = self.randint(0, i)
            lst[i], lst[j] = lst[j], lst[i]
        return lst

    def sample(self, seq: Sequence[t], k: int) -> list[t]:
        pool = list(seq)
        assert 0 <= k <= len(pool)
        self.shuffle(pool)
        return pool[:k]

    def uniqueints(self, count: int, lo: int, hi: int, exclude=()) -> list[int]:
        used = set(exclude)
        out = []
        while len(out) < count:
            v = self.randint(lo, hi)
            if v not in used:
                used.add(v)
                out.append(v)
        return out
