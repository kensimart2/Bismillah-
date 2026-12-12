from dataclasses import dataclass, field
import struct
import subprocess
import tempfile
import os
from typing import Any


luauopcodes: dict[int, tuple[str, str, str, bool]] = {
    0:  ("NOP",              "NONE", "NONE",     False),
    1:  ("BREAK",            "NONE", "NONE",     False),
    2:  ("LOADNIL",          "ABC",  "NONE",     False),
    3:  ("LOADB",            "ABC",  "NONE",     False),
    4:  ("LOADN",            "AD",   "NONE",     False),
    5:  ("LOADK",            "AD",   "D",        False),
    6:  ("MOVE",             "ABC",  "NONE",     False),
    7:  ("GETGLOBAL",        "ABC",  "AUX",      True),
    8:  ("SETGLOBAL",        "ABC",  "AUX",      True),
    9:  ("GETUPVAL",         "ABC",  "NONE",     False),
    10: ("SETUPVAL",         "ABC",  "NONE",     False),
    11: ("CLOSEUPVALS",      "ABC",  "NONE",     False),
    12: ("GETIMPORT",        "AD",   "IMPORT",   True),
    13: ("GETTABLE",         "ABC",  "NONE",     False),
    14: ("SETTABLE",         "ABC",  "NONE",     False),
    15: ("GETTABLEKS",       "ABC",  "AUX",      True),
    16: ("SETTABLEKS",       "ABC",  "AUX",      True),
    17: ("GETTABLEN",        "ABC",  "NONE",     False),
    18: ("SETTABLEN",        "ABC",  "NONE",     False),
    19: ("NEWCLOSURE",       "AD",   "NONE",     False),
    20: ("NAMECALL",         "ABC",  "AUX",      True),
    21: ("CALL",             "ABC",  "NONE",     False),
    22: ("RETURN",           "ABC",  "NONE",     False),
    23: ("JUMP",             "AD",   "NONE",     False),
    24: ("JUMPBACK",         "AD",   "NONE",     False),
    25: ("JUMPIF",           "AD",   "NONE",     False),
    26: ("JUMPIFNOT",        "AD",   "NONE",     False),
    27: ("JUMPIFEQ",         "AD",   "NONE",     True),
    28: ("JUMPIFLE",         "AD",   "NONE",     True),
    29: ("JUMPIFLT",         "AD",   "NONE",     True),
    30: ("JUMPIFNOTEQ",      "AD",   "NONE",     True),
    31: ("JUMPIFNOTLE",      "AD",   "NONE",     True),
    32: ("JUMPIFNOTLT",      "AD",   "NONE",     True),
    33: ("ADD",              "ABC",  "NONE",     False),
    34: ("SUB",              "ABC",  "NONE",     False),
    35: ("MUL",              "ABC",  "NONE",     False),
    36: ("DIV",              "ABC",  "NONE",     False),
    37: ("MOD",              "ABC",  "NONE",     False),
    38: ("POW",              "ABC",  "NONE",     False),
    39: ("ADDK",             "ABC",  "C",        False),
    40: ("SUBK",             "ABC",  "C",        False),
    41: ("MULK",             "ABC",  "C",        False),
    42: ("DIVK",             "ABC",  "C",        False),
    43: ("MODK",             "ABC",  "C",        False),
    44: ("POWK",             "ABC",  "C",        False),
    45: ("AND",              "ABC",  "NONE",     False),
    46: ("OR",               "ABC",  "NONE",     False),
    47: ("ANDK",             "ABC",  "C",        False),
    48: ("ORK",              "ABC",  "C",        False),
    49: ("CONCAT",           "ABC",  "NONE",     False),
    50: ("NOT",              "ABC",  "NONE",     False),
    51: ("MINUS",            "ABC",  "NONE",     False),
    52: ("LENGTH",           "ABC",  "NONE",     False),
    53: ("NEWTABLE",         "ABC",  "NONE",     True),
    54: ("DUPTABLE",         "AD",   "D",        False),
    55: ("SETLIST",          "ABC",  "NONE",     True),
    56: ("FORNPREP",         "AD",   "NONE",     False),
    57: ("FORNLOOP",         "AD",   "NONE",     False),
    58: ("FORGLOOP",         "AD",   "AUX_U16",  True),
    59: ("FORGPREP_INEXT",   "AD",   "NONE",     False),
    60: ("FASTCALL3",        "ABC",  "NONE",     True),
    61: ("FORGPREP_NEXT",    "AD",   "NONE",     False),
    62: ("NATIVECALL",       "NONE", "NONE",     False),
    63: ("GETVARARGS",       "ABC",  "NONE",     False),
    64: ("DUPCLOSURE",       "AD",   "D",        False),
    65: ("PREPVARARGS",      "ABC",  "NONE",     False),
    66: ("LOADKX",           "ABC",  "AUX",      True),
    67: ("JUMPX",            "AE",   "NONE",     False),
    68: ("FASTCALL",         "ABC",  "NONE",     False),
    69: ("COVERAGE",         "AE",   "NONE",     False),
    70: ("CAPTURE",          "ABC",  "NONE",     False),
    71: ("SUBRK",            "ABC",  "B",        False),
    72: ("DIVRK",            "ABC",  "B",        False),
    73: ("FASTCALL1",        "ABC",  "NONE",     False),
    74: ("FASTCALL2",        "ABC",  "NONE",     True),
    75: ("FASTCALL2K",       "ABC",  "NONE",     True),
    76: ("FORGPREP",         "AD",   "NONE",     False),
    77: ("JUMPXEQKNIL",      "AD",   "AUX_BOOL", True),
    78: ("JUMPXEQKB",        "AD",   "AUX_BOOL", True),
    79: ("JUMPXEQKN",        "AD",   "AUX_K",    True),
    80: ("JUMPXEQKS",        "AD",   "AUX_K",    True),
    81: ("IDIV",             "ABC",  "NONE",     False),
    82: ("IDIVK",            "ABC",  "C",        False),
    87: ("CALLFB",           "ABC",  "NONE",     True),
    89: ("FASTPCALL",        "ABC",  "NONE",     False),
}


@dataclass
class luauconst:
    kind: str
    value: Any


@dataclass
class luauinsn:
    pc: int
    op: int
    name: str
    mode: str
    kmode: str
    a: int = 0
    b: int = 0
    c: int = 0
    d: int = 0
    ud: int = 0
    e: int = 0
    aux: int | None = None


@dataclass
class luauproto:
    maxstack: int
    numparams: int
    nups: int
    isvararg: int
    sizecode: int
    insns: list[luauinsn]
    consts: list[luauconst]
    protos: list["luauproto"] = field(default_factory=list)
    childids: list[int] = field(default_factory=list)
    linedefined: int = 0
    debugname: str = ""


def compileluaubinary(
    source: str,
    compilerpath: str = "/tmp/luau_bin/luau-compile",
    opt: int = 1,
    debug: int = 0,
) -> bytes:
    with tempfile.NamedTemporaryFile("wb", suffix=".luau", delete=False) as tf:
        tf.write(source.lstrip("\ufeff").encode("utf-8") if isinstance(source, str) else source)
        tmp = tf.name
    try:
        res = subprocess.run(
            [compilerpath, "--binary", f"-O{opt}", f"-g{debug}", tmp],
            capture_output=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"luau-compile failed: {res.stderr.decode('utf-8', 'replace')}")
        data = res.stdout
        if not data or data[0] == 0:
            raise RuntimeError(f"luau-compile error: {data[1:].decode('utf-8', 'replace')}")
        return data
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def parseluaubytecode(data: bytes) -> luauproto:
    pos = 0
    n = len(data)

    def ru8() -> int:
        nonlocal pos
        v = data[pos]
        pos += 1
        return v

    def rvi() -> int:
        nonlocal pos
        r = 0
        sh = 0
        while True:
            b = data[pos]
            pos += 1
            r |= (b & 0x7F) << sh
            sh += 7
            if not (b & 0x80):
                return r

    def ru32() -> int:
        nonlocal pos
        v = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        return v

    def rf64() -> float:
        nonlocal pos
        v = struct.unpack_from("<d", data, pos)[0]
        pos += 8
        return v

    def rf32() -> float:
        nonlocal pos
        v = struct.unpack_from("<f", data, pos)[0]
        pos += 4
        return v

    version = ru8()
    if version < 3 or version > 20:
        raise ValueError(f"Unsupported Luau bytecode version: {version}")
    typesversion = ru8() if version >= 4 else 0

    strcount = rvi()
    strings: list[bytes] = []
    for unused in range(strcount):
        ln = rvi()
        strings.append(data[pos : pos + ln])
        pos += ln

    if typesversion == 3:
        while True:
            idx = ru8()
            if idx == 0:
                break
            sref = rvi()

    protocount = rvi()
    flatprotos: list[luauproto] = []
    hasprotosize = version >= 10
    if hasprotosize:
        tpos = pos
        ok = True
        for unused in range(protocount):
            if tpos >= n:
                ok = False
                break
            r = 0; sh = 0
            while tpos < n:
                b = data[tpos]; tpos += 1
                r |= (b & 0x7F) << sh; sh += 7
                if not (b & 0x80): break
            tpos += r
        if not (ok and n - 5 <= tpos < n):
            hasprotosize = False

    for unused in range(protocount):
        protoend = None
        if hasprotosize:
            psize = rvi()
            protoend = pos + psize
        maxstack = ru8()
        numparams = ru8()
        nups = ru8()
        isvararg = ru8()
        if version >= 4:
            flags = ru8()
            typesize = rvi()
            pos += typesize
        sizecode = rvi()
        words = [ru32() for unused in range(sizecode)]
        insns: list[luauinsn] = []
        i = 0
        while i < sizecode:
            w = words[i]
            op = w & 0xFF
            if op not in luauopcodes:
                raise ValueError(f"Unknown Luau opcode {op} at pc={i}")
            name, mode, kmode, hasaux = luauopcodes[op]
            a = (w >> 8) & 0xFF
            b = (w >> 16) & 0xFF
            c = (w >> 24) & 0xFF
            ud = (w >> 16) & 0xFFFF
            d = ud if ud < 32768 else ud - 65536
            ue = (w >> 8) & 0xFFFFFF
            e = ue if ue < 8388608 else ue - 16777216
            aux = words[i + 1] if hasaux else None
            insns.append(luauinsn(pc=i, op=op, name=name, mode=mode, kmode=kmode,
                                  a=a, b=b, c=c, d=d, ud=ud, e=e, aux=aux))
            i += 2 if hasaux else 1

        sizek = rvi()
        consts: list[luauconst] = []
        for unused in range(sizek):
            kt = ru8()
            if kt == 0:
                consts.append(luauconst("nil", None))
            elif kt == 1:
                consts.append(luauconst("bool", ru8() != 0))
            elif kt == 2:
                consts.append(luauconst("num", rf64()))
            elif kt == 3:
                sidx = rvi()
                consts.append(luauconst("str", strings[sidx - 1] if sidx > 0 else b""))
            elif kt == 4:
                iid = ru32()
                consts.append(luauconst("import", iid))
            elif kt == 5:
                tlen = rvi()
                tkeys = [rvi() for unused in range(tlen)]
                consts.append(luauconst("table", tkeys))
            elif kt == 6:
                fid = rvi()
                consts.append(luauconst("closure", fid))
            elif kt == 7:
                x, y, z, wv = rf32(), rf32(), rf32(), rf32()
                consts.append(luauconst("vector", (x, y, z, wv)))
            elif kt == 8:
                tlen = rvi()
                pairs = []
                for unused in range(tlen):
                    kk = rvi()
                    vk = ru32()
                    pairs.append((kk, None if vk == 0xFFFFFFFF else vk))
                consts.append(luauconst("table", pairs))
            else:
                raise ValueError(f"Unknown Luau constant tag {kt}")

        sizep = rvi()
        childids = [rvi() for unused in range(sizep)]

        linedef = 0
        dbgname = ""
        if protoend is not None:
            if pos < protoend:
                linedef = rvi()
            if pos < protoend:
                didx = rvi()
                if 1 <= didx <= len(strings):
                    dbgname = strings[didx - 1].decode("utf-8", "replace")
            pos = protoend
        else:
            linedef = rvi()
            didx = rvi()
            if 1 <= didx <= len(strings):
                dbgname = strings[didx - 1].decode("utf-8", "replace")
            if ru8() != 0:
                linegaplog2 = ru8()
                pos += sizecode
                intervals = ((sizecode - 1) >> linegaplog2) + 1
                pos += intervals * 4
            if ru8() != 0:
                locvars = rvi()
                for unused in range(locvars):
                    rvi(); rvi(); rvi(); ru8()
                upvals = rvi()
                for unused in range(upvals):
                    rvi()

        flatprotos.append(luauproto(
            maxstack=maxstack, numparams=numparams, nups=nups,
            isvararg=isvararg, sizecode=sizecode, insns=insns,
            consts=consts, childids=childids,
            linedefined=linedef, debugname=dbgname,
        ))

    mainid = rvi()

    def clonetree(pid: int) -> luauproto:
        src = flatprotos[pid]
        children = [clonetree(cid) for cid in src.childids]
        idtolocal = {cid: idx for idx, cid in enumerate(src.childids)}
        newconsts: list[luauconst] = []
        for kc in src.consts:
            if kc.kind == "closure":
                gid = kc.value
                if gid not in idtolocal:
                    idtolocal[gid] = len(children)
                    children.append(clonetree(gid))
                newconsts.append(luauconst("closure", idtolocal[gid]))
            elif kc.kind == "import":
                newconsts.append(luauconst("nil", None))
            else:
                newconsts.append(luauconst(kc.kind, kc.value))
        return luauproto(
            maxstack=src.maxstack, numparams=src.numparams, nups=src.nups,
            isvararg=src.isvararg, sizecode=src.sizecode,
            insns=[luauinsn(**vars(ins)) for ins in src.insns],
            consts=newconsts, protos=children,
            linedefined=src.linedefined, debugname=src.debugname,
        )

    return clonetree(mainid)
