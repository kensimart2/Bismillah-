from .prng import obfrng

alpha52 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
alpha53 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"

lua51keywordsandself = frozenset({
    "and", "break", "do", "else", "elseif", "end",
    "false", "for", "function", "if", "in", "local",
    "nil", "not", "or", "repeat", "return", "self",
    "then", "true", "until", "while", "continue", "export", "type",
})


def sanitizeident(name: str) -> str:
    if name in lua51keywordsandself:
        return name + "_"
    return name


def rawidentat(index: int) -> str:
    if index < 52:
        return alpha52[index]
    rem = index - 52
    if rem < 52 * 52:
        p0 = rem % 52
        p1 = rem // 52
        return alpha52[p0] + alpha52[p1]
    rem -= 52 * 52
    chars = []
    for unused in range(3):
        chars.append(alpha52[rem % 52])
        rem //= 52
    while rem > 0:
        chars.append(alpha52[rem % 52])
        rem //= 52
    return "".join(chars)


def generateidentpool(count: int, rng: obfrng) -> list[str]:
    pool: list[str] = []
    seen = set()
    idx = 0
    while len(pool) < count:
        cand = sanitizeident(rawidentat(idx))
        idx += 1
        if cand not in seen and cand not in ("continue", "export", "type"):
            seen.add(cand)
            pool.append(cand)
    rng.shuffle(pool)
    return pool
