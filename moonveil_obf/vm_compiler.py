import dataclasses
import struct
import types
from typing import Any

from .ast_passes import (
    ecall, efn, egrp, eidx, eidxname, eloc, enil, enum, estr, etable,
    sassign, slocal, sreturn, parseluauast, passapplyastmacros,
    passconstantfold, passdce, runastpipeline,
)
from .config import obfuscationconfig, vmbuildparams
from .crypto import (
    b64encode, b85encode_custom, chacha20xor, sha256raw,
    shuffled_b85_alphabet, xorkeylength, xorsalted,
)
from .luau_bc import luauconst, luauinsn, luauproto, compileluaubinary, parseluaubytecode
from .lzss import lzsscompress
from .prng import obfrng
from .serializer import luauemitter, formatluastring

allconstkinds = ("nil", "bool", "num", "str", "table", "closure", "vector")
allkmodes = (
    "NONE", "A", "B", "C", "D", "E",
    "AUX", "IMPORT", "AUX_BOOL", "AUX_K", "AUX_U16",
)

permabcops = {
    "LOADB", "GETTABLE", "SETTABLE", "GETTABLEKS", "SETTABLEKS",
    "GETTABLEN", "SETTABLEN", "NAMECALL", "CALL",
    "ADD", "SUB", "MUL", "DIV", "MOD", "POW", "IDIV",
    "ADDK", "SUBK", "MULK", "DIVK", "MODK", "POWK", "IDIVK",
    "SUBRK", "DIVRK", "AND", "OR", "ANDK", "ORK",
    "CONCAT", "NOT", "MINUS", "LENGTH", "NEWTABLE", "SETLIST",
    "PREPVARARGS",
}

muxabops = {
    "MOVE", "GETUPVAL", "SETUPVAL", "LOADNIL", "CLOSEUPVALS", "RETURN", "GETVARARGS",
}

jumpdops = {
    "JUMP", "JUMPBACK", "JUMPIF", "JUMPIFNOT",
    "JUMPIFEQ", "JUMPIFLE", "JUMPIFLT",
    "JUMPIFNOTEQ", "JUMPIFNOTLE", "JUMPIFNOTLT",
    "FORNPREP", "FORNLOOP", "FORGLOOP",
    "FORGPREP", "FORGPREP_INEXT", "FORGPREP_NEXT",
    "JUMPXEQKNIL", "JUMPXEQKB", "JUMPXEQKN", "JUMPXEQKS",
}

strkops = {
    "LOADK", "LOADKX", "GETGLOBAL", "SETGLOBAL",
    "GETTABLEKS", "SETTABLEKS", "NAMECALL", "JUMPXEQKS",
    "ANDK", "ORK",
}

fastcallnoaux = {"FASTCALL", "FASTCALL1", "FASTPCALL"}
fastcallaux = {"FASTCALL2", "FASTCALL2K", "FASTCALL3"}


def tou32(v: int) -> int:
    return v & 0xFFFFFFFF


def encodevarintu32(val: int, u8key: int = 0) -> bytes:
    val &= 0xFFFFFFFF
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append((b | 0x80) ^ u8key)
        else:
            out.append(b ^ u8key)
            return bytes(out)


def decodevarintu32(data: bytes, pos: int, u8key: int = 0) -> tuple[int, int]:
    r = 0
    sh = 0
    while True:
        b = data[pos] ^ u8key
        pos += 1
        r |= (b & 0x7F) << sh
        sh += 7
        if not (b & 0x80):
            return r & 0xFFFFFFFF, pos


def serializemoonveilbytecode(
    rootproto: luauproto,
    encodedwordsfn,
    u8key: int,
    varintkey: int,
    u32key: int,
    consttags: dict[str, int],
) -> bytes:
    vik = tou32(varintkey)
    u32k = tou32(u32key)
    out = bytearray()

    def wu8(v: int) -> None:
        out.append((v ^ u8key) & 0xFF)

    def wvi(v: int) -> None:
        out.extend(encodevarintu32(tou32(v) ^ vik, u8key))

    def wu32_raw(v: int, mask: int) -> None:
        out.extend(struct.pack("<I", tou32(v) ^ mask))

    def writeproto(p: luauproto) -> None:
        words = encodedwordsfn(p)
        wu8(p.maxstack)
        wu8(p.numparams)
        wu8(p.nups)
        wvi(len(words))
        for widx, w in enumerate(words, 1):
            rkey = u32k ^ ((widx * 73244475) & 0xFFFFFFFF)
            wu32_raw(w, rkey)
        wvi(len(p.consts))
        for kidx, kc in enumerate(p.consts, 1):
            wu8(consttags[kc.kind])
            if kc.kind == "nil":
                pass
            elif kc.kind == "bool":
                wu8(1 if kc.value else 0)
            elif kc.kind == "num":
                nlo, nhi = struct.unpack("<II", struct.pack("<d", float(kc.value)))
                wu32_raw(nlo, u32k ^ ((kidx * 314159265) & 0xFFFFFFFF))
                wu32_raw(nhi, u32k ^ ((kidx * 271828183) & 0xFFFFFFFF))
            elif kc.kind == "str":
                raw = kc.value if isinstance(kc.value, (bytes, bytearray)) else str(kc.value).encode("utf-8")
                wvi(len(raw))
                if raw:
                    out.extend(raw)
            elif kc.kind == "table":
                pass
            elif kc.kind == "closure":
                wvi(int(kc.value))
            elif kc.kind == "vector":
                x, y, z = kc.value[0], kc.value[1], kc.value[2]
                v0, v1, v2 = struct.unpack("<III", struct.pack("<fff", float(x), float(y), float(z)))
                wu32_raw(v0, u32k ^ ((kidx * 314159265) & 0xFFFFFFFF))
                wu32_raw(v1, u32k ^ ((kidx * 271828183) & 0xFFFFFFFF))
                wu32_raw(v2, u32k ^ ((kidx * 161803399) & 0xFFFFFFFF))
            else:
                raise ValueError(f"Unsupported constant kind: {kc.kind}")
        wvi(len(p.protos))
        for cp in p.protos:
            writeproto(cp)

    writeproto(rootproto)
    return bytes(out)


def deserializemoonveilbytecoderaw(
    data: bytes,
    u8key: int,
    varintkey: int,
    u32key: int,
    tagtokind: dict[int, str],
) -> tuple[dict[str, Any], int]:
    vik = tou32(varintkey)
    u32k = tou32(u32key)
    pos = 0

    def ru8() -> int:
        nonlocal pos
        v = data[pos] ^ u8key
        pos += 1
        return v

    def rvi() -> int:
        nonlocal pos
        raw, pos = decodevarintu32(data, pos, u8key)
        return raw ^ vik

    def ru32_raw(mask: int) -> int:
        nonlocal pos
        raw = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        return raw ^ mask

    def readproto() -> dict[str, Any]:
        nonlocal pos
        ms = ru8()
        np = ru8()
        nu = ru8()
        sc = rvi()
        words = [ru32_raw(u32k ^ ((widx * 73244475) & 0xFFFFFFFF)) for widx in range(1, sc + 1)]
        sk = rvi()
        consts = []
        for kidx in range(1, sk + 1):
            tg = ru8()
            kind = tagtokind[tg]
            if kind == "nil":
                consts.append(("nil", None))
            elif kind == "bool":
                consts.append(("bool", ru8() != 0))
            elif kind == "num":
                nlo = ru32_raw(u32k ^ ((kidx * 314159265) & 0xFFFFFFFF))
                nhi = ru32_raw(u32k ^ ((kidx * 271828183) & 0xFFFFFFFF))
                consts.append(("num_raw", struct.pack("<II", nlo, nhi)))
            elif kind == "str":
                ln = rvi()
                s = data[pos : pos + ln] if ln > 0 else b""
                pos += ln
                consts.append(("str", s))
            elif kind == "table":
                consts.append(("table", None))
            elif kind == "closure":
                consts.append(("closure", rvi()))
            elif kind == "vector":
                v0 = ru32_raw(u32k ^ ((kidx * 314159265) & 0xFFFFFFFF))
                v1 = ru32_raw(u32k ^ ((kidx * 271828183) & 0xFFFFFFFF))
                v2 = ru32_raw(u32k ^ ((kidx * 161803399) & 0xFFFFFFFF))
                consts.append(("vec_raw", struct.pack("<III", v0, v1, v2)))
            else:
                raise ValueError(f"Unknown kind {kind}")
        sp = rvi()
        protos = [readproto() for unused in range(sp)]
        return dict(ms=ms, np=np, nu=nu, words=words, consts=consts, protos=protos)

    tree = readproto()
    return tree, pos


def reserializemoonveilbytecoderaw(
    tree: dict[str, Any],
    u8key: int,
    varintkey: int,
    u32key: int,
    kindtotag: dict[str, int],
) -> bytes:
    vik = tou32(varintkey)
    u32k = tou32(u32key)
    out = bytearray()

    def wu8(v: int) -> None:
        out.append((v ^ u8key) & 0xFF)

    def wvi(v: int) -> None:
        out.extend(encodevarintu32(tou32(v) ^ vik, u8key))

    def wu32_raw(v: int, mask: int) -> None:
        out.extend(struct.pack("<I", tou32(v) ^ mask))

    def wp(p: dict[str, Any]) -> None:
        wu8(p["ms"]); wu8(p["np"]); wu8(p["nu"])
        wvi(len(p["words"]))
        for widx, w in enumerate(p["words"], 1):
            wu32_raw(w, u32k ^ ((widx * 73244475) & 0xFFFFFFFF))
        wvi(len(p["consts"]))
        for kidx, (kind, val) in enumerate(p["consts"], 1):
            basek = "num" if kind == "num_raw" else ("vector" if kind == "vec_raw" else kind)
            wu8(kindtotag[basek])
            if kind == "nil" or kind == "table":
                pass
            elif kind == "bool":
                wu8(1 if val else 0)
            elif kind == "num_raw":
                nlo, nhi = struct.unpack("<II", val)
                wu32_raw(nlo, u32k ^ ((kidx * 314159265) & 0xFFFFFFFF))
                wu32_raw(nhi, u32k ^ ((kidx * 271828183) & 0xFFFFFFFF))
            elif kind == "str":
                wvi(len(val))
                if val: out.extend(val)
            elif kind == "closure":
                wvi(val)
            elif kind == "vec_raw":
                v0, v1, v2 = struct.unpack("<III", val)
                wu32_raw(v0, u32k ^ ((kidx * 314159265) & 0xFFFFFFFF))
                wu32_raw(v1, u32k ^ ((kidx * 271828183) & 0xFFFFFFFF))
                wu32_raw(v2, u32k ^ ((kidx * 161803399) & 0xFFFFFFFF))
        wvi(len(p["protos"]))
        for cp in p["protos"]: wp(cp)

    wp(tree)
    return bytes(out)


@dataclasses.dataclass
class resolvedvmspec:
    u8key: int
    varintkey: int
    u32key: int
    stringsalt: bytes
    chachasigma: tuple[int, int, int, int]
    chachanonce: bytes
    keychunks: tuple[bytes, bytes, bytes, bytes]
    probename: str
    tracetag: str
    upvallayout: tuple[int, int, int]
    consttags: dict[str, int]
    opmodes: dict[str, int]
    kmodes: dict[str, int]
    metakeys: dict[str, int]
    protokeys: dict[str, int]
    instkeys: dict[str, int]
    varargkeys: dict[str, int]
    opcodemap: dict[str, int]
    abcperms: dict[str, tuple[str, str, str]]
    xorcall: tuple[int, int, int]
    xorloadn: tuple[int, int]
    xornewclos: tuple[int, int]
    muxtable: dict[str, list[tuple[int, str, int, int]]]
    oplist: list[tuple[int, int, bool]]


def resolvevmspec(rng: obfrng, cfg: obfuscationconfig, usedops: set[str]) -> resolvedvmspec:
    vp: vmbuildparams = cfg.vmparams
    u8key = vp.u8key if vp.u8key is not None else rng.randint(1, 255)
    varintkey = vp.varintkey if vp.varintkey is not None else rng.i32()
    u32key = vp.u32key if vp.u32key is not None else rng.i32()
    saltlen = rng.randint(5, 8)
    stringsalt = vp.stringsalt if vp.stringsalt is not None else rng.randbytes(saltlen)
    sigma = vp.chachasigma if vp.chachasigma is not None else (rng.u32(), rng.u32(), rng.u32(), rng.u32())
    nonce = vp.chachanonce if vp.chachanonce is not None else rng.randbytes(12)
    chunks = vp.keychunks if vp.keychunks is not None else (
        rng.randbytes(16), rng.randbytes(16), rng.randbytes(16), rng.randbytes(16)
    )
    alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    probename = vp.probename or "".join(rng.choice(alpha) for unused in range(9))
    tracetag = vp.tracetag or "".join(rng.choice(alpha + "0123456789") for unused in range(13))

    if vp.upvallayout is not None:
        upvallayout = vp.upvallayout
    else:
        p = [1, 2, 3]; rng.shuffle(p)
        upvallayout = (p[0], p[1], p[2])

    if vp.consttags is not None:
        consttags = dict(vp.consttags)
    else:
        tvals = list(range(len(allconstkinds))); rng.shuffle(tvals)
        consttags = dict(zip(allconstkinds, tvals))

    if vp.opmodes is not None:
        opmodes = dict(vp.opmodes)
    else:
        mvals = list(range(11)); rng.shuffle(mvals)
        opmodes = {
            "ABC": mvals[0], "AD": mvals[1], "AE": mvals[2],
            "NONE": mvals[3], "DUMMY1": mvals[4], "DUMMY2": mvals[5],
        }

    if vp.kmodes is not None:
        kmodes = dict(vp.kmodes)
    else:
        kvals = list(range(len(allkmodes))); rng.shuffle(kvals)
        kmodes = dict(zip(allkmodes, kvals))

    metakeys = vp.metakeys or dict(zip(("opList", "cache", "builtins"), rng.uniqueints(3, 1, 65535)))
    protokeys = vp.protokeys or dict(zip(
        ("maxstack", "numparams", "nups", "code", "protos", "name"),
        rng.uniqueints(6, 1, 65535),
    ))
    instkeys = vp.instkeys or dict(zip(
        ("opcode", "value", "opMode", "kMode", "A", "B", "C", "D", "E", "K", "K2", "K3", "KC", "kn", "aux"),
        rng.uniqueints(15, 1, 65535),
    ))
    varargkeys = vp.varargkeys or dict(zip(("len", "list"), rng.uniqueints(2, 1, 65535)))

    allopnames = sorted(usedops | {"NOP", "NOP_AUX"})
    if vp.opcodemap is not None:
        opcodemap = dict(vp.opcodemap)
    else:
        ids = rng.sample(range(256), len(allopnames))
        opcodemap = dict(zip(allopnames, ids))

    abcperms: dict[str, tuple[str, str, str]] = {}
    for op in sorted(permabcops):
        if cfg.vmshuffleoperands:
            sl = ["A", "B", "C"]; rng.shuffle(sl)
            abcperms[op] = (sl[0], sl[1], sl[2])
        else:
            abcperms[op] = ("A", "B", "C")

    if cfg.vmshuffleoperands:
        xorcall = (rng.randint(1, 255), rng.randint(1, 255), rng.randint(1, 255))
        xorloadn = (rng.randint(1, 255), rng.randint(1, 65535))
        xornewclos = (rng.randint(1, 255), rng.randint(1, 65535))
    else:
        xorcall = (0, 0, 0)
        xorloadn = (0, 0)
        xornewclos = (0, 0)

    def opmeta(name: str) -> tuple[str, str, bool]:
        if name == "NOP":
            return ("NONE", "NONE", False)
        if name == "NOP_AUX":
            return ("NONE", "NONE", True)
        if name == "DECRYPT_K":
            return ("AD", "D", False)
        if name == "DECRYPT_IMPORT":
            return ("AD", "IMPORT", True)
        from .luau_bc import luauopcodes
        for unused, (nm, md, km, ha) in luauopcodes.items():
            if nm == name:
                if md == "ABC" and name in abcperms and km in ("A", "B", "C"):
                    idx = ("A", "B", "C").index(km)
                    km = abcperms[name][idx]
                return (md, km, ha)
        raise KeyError(name)

    if vp.oplist is not None:
        oplist = list(vp.oplist)
    else:
        decoymodes = [opmodes["ABC"], opmodes["AD"], opmodes["AE"], opmodes["NONE"], opmodes["DUMMY1"], opmodes["DUMMY2"]]
        decoykmodes = list(kmodes.values())
        oplist = [
            (rng.choice(decoymodes), rng.choice(decoykmodes), rng.random() < 0.22)
            for unused in range(256)
        ]
        for nm, oid in opcodemap.items():
            md, km, ha = opmeta(nm)
            oplist[oid] = (opmodes[md], kmodes[km], ha)

    return resolvedvmspec(
        u8key=u8key, varintkey=varintkey, u32key=u32key,
        stringsalt=stringsalt, chachasigma=sigma, chachanonce=nonce,
        keychunks=chunks, probename=probename, tracetag=tracetag,
        upvallayout=upvallayout, consttags=consttags,
        opmodes=opmodes, kmodes=kmodes,
        metakeys=metakeys, protokeys=protokeys,
        instkeys=instkeys, varargkeys=varargkeys,
        opcodemap=opcodemap, abcperms=abcperms,
        xorcall=xorcall, xorloadn=xorloadn, xornewclos=xornewclos,
        muxtable={}, oplist=oplist,
    )


def rewriteprotostringsandfastcalls(
    proto: luauproto,
    rng: obfrng,
    salt: bytes,
    encryptstrings: bool,
) -> None:
    for cp in proto.protos:
        rewriteprotostringsandfastcalls(cp, rng, salt, encryptstrings)

    origconsts = proto.consts
    strkeys: dict[int, int] = {}

    def ensureencrypted(kidx: int) -> int | None:
        if not encryptstrings or kidx < 0 or kidx >= len(origconsts):
            return None
        kc = origconsts[kidx]
        if kc.kind != "str":
            return None
        raw: bytes = kc.value
        if len(raw) == 0:
            return None
        if kidx not in strkeys:
            key = rng.randbytes(xorkeylength(len(raw)))
            origconsts[kidx] = luauconst("str", xorsalted(raw, key, salt))
            keyidx = len(origconsts)
            origconsts.append(luauconst("str", key))
            strkeys[kidx] = keyidx
        return strkeys[kidx]

    newinsns: list[luauinsn] = []
    oldtonew: dict[int, int] = {}
    curpc = 0

    for ins in proto.insns:
        oldtonew[ins.pc] = curpc
        nm = ins.name

        if nm in fastcallnoaux or nm in ("BREAK", "COVERAGE", "NATIVECALL"):
            newinsns.append(luauinsn(pc=curpc, op=0, name="NOP", mode="NONE", kmode="NONE"))
            curpc += 1
            continue
        if nm in fastcallaux:
            newinsns.append(luauinsn(pc=curpc, op=0, name="NOP_AUX", mode="NONE", kmode="NONE", aux=0))
            curpc += 2
            continue
        if nm == "CALLFB":
            copiedcall = luauinsn(
                pc=curpc, op=21, name="CALL", mode="ABC", kmode="NONE",
                a=ins.a, b=ins.b, c=ins.c,
            )
            newinsns.append(copiedcall)
            curpc += 1
            continue
        if nm == "DUPTABLE" and ins.ud < len(origconsts) and origconsts[ins.ud].kind == "table":
            tval = origconsts[ins.ud].value
            presetpairs = [
                (kk, vk) for item in (tval or [])
                if isinstance(item, tuple) and item[1] is not None
                for kk, vk in (item,)
            ]
            newinsns.append(luauinsn(
                pc=curpc, op=54, name="DUPTABLE", mode="AD", kmode="D",
                a=ins.a, d=ins.d, ud=ins.ud,
            ))
            curpc += 1
            if presetpairs:
                tmpr = proto.maxstack
                proto.maxstack = min(255, proto.maxstack + 1)
                for kk, vk in presetpairs:
                    if encryptstrings and len(origconsts) < 65530:
                        vki = ensureencrypted(vk)
                        if vki is not None:
                            newinsns.append(luauinsn(
                                pc=curpc, op=-1, name="DECRYPT_K", mode="AD", kmode="D",
                                a=0, d=vki if vki < 32768 else vki - 65536, ud=vki,
                            ))
                            curpc += 1
                    newinsns.append(luauinsn(
                        pc=curpc, op=5, name="LOADK", mode="AD", kmode="D",
                        a=tmpr, d=vk if vk < 32768 else vk - 65536, ud=vk,
                    ))
                    curpc += 1
                    if encryptstrings and len(origconsts) < 65530:
                        kki = ensureencrypted(kk)
                        if kki is not None:
                            newinsns.append(luauinsn(
                                pc=curpc, op=-1, name="DECRYPT_K", mode="AD", kmode="D",
                                a=0, d=kki if kki < 32768 else kki - 65536, ud=kki,
                            ))
                            curpc += 1
                    newinsns.append(luauinsn(
                        pc=curpc, op=16, name="SETTABLEKS", mode="ABC", kmode="AUX",
                        a=tmpr, b=ins.a, c=0, aux=kk,
                    ))
                    curpc += 2
            continue

        if encryptstrings:
            if nm == "GETIMPORT" and ins.aux is not None:
                cnt = (ins.aux >> 30) & 3
                ids = [(ins.aux >> 20) & 1023, (ins.aux >> 10) & 1023, ins.aux & 1023]
                keyids = [0, 0, 0]
                anyenc = False
                for j in range(cnt):
                    ki = ensureencrypted(ids[j])
                    if ki is not None and ki < 1024:
                        keyids[j] = ki
                        anyenc = True
                    elif ki is not None:
                        pass
                if anyenc:
                    kaux = (cnt << 30) | (keyids[0] << 20) | (keyids[1] << 10) | keyids[2]
                    newinsns.append(luauinsn(
                        pc=curpc, op=-2, name="DECRYPT_IMPORT", mode="AD", kmode="IMPORT",
                        a=0, d=0, ud=0, aux=kaux,
                    ))
                    curpc += 2
            elif nm in strkops:
                kidx = None
                if ins.kmode == "D":
                    kidx = ins.ud
                elif ins.kmode == "C":
                    kidx = ins.c
                elif ins.kmode == "AUX" and ins.aux is not None:
                    kidx = ins.aux
                elif ins.kmode == "AUX_K" and ins.aux is not None:
                    kidx = ins.aux & 0xFFFFFF
                if kidx is not None:
                    if len(origconsts) < 65530:
                        ki = ensureencrypted(kidx)
                        if ki is not None:
                            newinsns.append(luauinsn(
                                pc=curpc, op=-1, name="DECRYPT_K", mode="AD", kmode="D",
                                a=0, d=ki if ki < 32768 else ki - 65536, ud=ki,
                            ))
                            curpc += 1

        copied = luauinsn(
            pc=curpc, op=ins.op, name=nm, mode=ins.mode, kmode=ins.kmode,
            a=ins.a, b=ins.b, c=ins.c, d=ins.d, ud=ins.ud, e=ins.e, aux=ins.aux,
        )
        copied.srcpc = ins.pc
        newinsns.append(copied)
        curpc += 2 if ins.aux is not None else 1

    oldtonew[proto.sizecode] = curpc

    for ins in newinsns:
        oldpc = getattr(ins, "srcpc", None)
        if oldpc is None:
            continue
        if ins.name in jumpdops:
            oldtarget = oldpc + 1 + ins.d
            newtarget = oldtonew[oldtarget]
            newd = newtarget - (ins.pc + 1)
            ins.d = newd
            ins.ud = newd & 0xFFFF
        elif ins.name == "JUMPX":
            oldtarget = oldpc + 1 + ins.e
            newtarget = oldtonew[oldtarget]
            ins.e = newtarget - (ins.pc + 1)

    proto.insns = newinsns
    proto.sizecode = curpc


def collectusedopsandtags(proto: luauproto, ops: set[str], tags: set[str]) -> None:
    for ins in proto.insns:
        ops.add(ins.name)
    for kc in proto.consts:
        tags.add(kc.kind)
    for cp in proto.protos:
        collectusedopsandtags(cp, ops, tags)


def encodeprotowords(proto: luauproto, spec: resolvedvmspec, rng: obfrng, cfg: obfuscationconfig, muxhosts: list[str]) -> list[int]:
    words: list[int] = []
    usedtagsperhost: dict[str, set[int]] = {
        h: {entry[0] for entry in spec.muxtable.get(h, ())} for h in muxhosts
    }
    for ins in proto.insns:
        nm = ins.name
        oid = spec.opcodemap[nm]
        if nm in ("NOP", "NOP_AUX"):
            w = oid
        elif ins.mode == "ABC":
            a, b, c = ins.a & 0xFF, ins.b & 0xFF, ins.c & 0xFF
            if cfg.vmmultiplexab and nm in muxabops and len(muxhosts) >= 2 and c == 0 and rng.random() < 0.35:
                host = rng.choice(muxhosts)
                if len(spec.muxtable.get(host, ())) < 4:
                    ut = usedtagsperhost.setdefault(host, set())
                    tag = rng.randint(1, 255)
                    while tag in ut:
                        tag = rng.randint(1, 255)
                    ut.add(tag)
                    keya = rng.randint(1, 255)
                    keyb = rng.randint(1, 255)
                    spec.muxtable.setdefault(host, []).append((tag, nm, keya, keyb))
                    hostoid = spec.opcodemap[host]
                    w = hostoid | ((a ^ keya) << 8) | ((b ^ keyb) << 16) | (tag << 24)
                    words.append(w)
                    continue
            if nm == "CALL":
                a ^= spec.xorcall[0]
                b ^= spec.xorcall[1]
                c ^= spec.xorcall[2]
            if nm in spec.abcperms:
                pa, pb, pcs = spec.abcperms[nm]
                slots = {"A": 0, "B": 0, "C": 0}
                slots[pa] = a
                slots[pb] = b
                slots[pcs] = c
                a, b, c = slots["A"], slots["B"], slots["C"]
            w = oid | (a << 8) | (b << 16) | (c << 24)
        elif ins.mode == "AD":
            a = ins.a & 0xFF
            ud = ins.ud & 0xFFFF
            if nm == "LOADN":
                a ^= spec.xorloadn[0]
                ud ^= spec.xorloadn[1]
            elif nm == "NEWCLOSURE":
                a ^= spec.xornewclos[0]
                ud ^= spec.xornewclos[1]
            w = oid | (a << 8) | (ud << 16)
        elif ins.mode == "AE":
            ue = ins.e & 0xFFFFFF
            w = oid | (ue << 8)
        else:
            w = oid
        words.append(w)
        if ins.aux is not None:
            words.append(ins.aux & 0xFFFFFFFF)
    return words


def buildstage15source(
    spec: resolvedvmspec,
    cfg: obfuscationconfig,
    prechecks: list[str] | None = None,
) -> str:
    s0, s1, s2, sbad = spec.keychunks
    l0 = formatluastring(s0)
    l1 = formatluastring(s1)
    l2 = formatluastring(s2)
    lb = formatluastring(sbad)
    probe = formatluastring(spec.probename.encode("ascii"))
    tag = formatluastring(spec.tracetag.encode("ascii"))
    lock = cfg.effectiveenvlock()

    gluaupoison = "    _key = _key .. _kb\n" if lock == "luau" else ""
    gelse = "    _key = _key .. _kb" if lock == "rbx" else "    _key = _key .. _k1"
    eluaupoison = "    _key = _key .. _kb\n" if lock == "luau" else ""
    eelse = "    _key = _key .. _kb" if lock == "rbx" else "    _key = _key .. _k2"

    parts = [
        f"local _k0 = {l0}",
        f"local _k1 = {l1}",
        f"local _k2 = {l2}",
        f"local _kb = {lb}",
        f"local _p = {probe}",
        f"local _tag = {tag}",
        "local _key = _k0",
        "local _g, _en, _dbg, _v3, _cf, _tk = game, Enum, debug, Vector3, CFrame, task",
        "local _tp, _tof, _pc, _req, _rgt, _gmt, _smt = type, typeof, pcall, rawequal, rawget, getmetatable, setmetatable",
        "local _str, _b32, _tbl = string, bit32, table",
        "local _ok, _err",
        "if _tp(_b32) ~= 'table' or _tp(_str) ~= 'table' or _tp(_tbl) ~= 'table' or _tp(_pc) ~= 'function' then _key = _key .. _kb end",
        "if _tp(_dbg) == 'table' and _tp(_dbg.info) == 'function' then",
        "    local _dinf = _dbg.info",
        "    local _cfns = {_str.byte, _str.char, _str.sub, _str.unpack, _str.pack, _b32.bxor, _b32.band, _b32.lshift, _b32.rshift, _tbl.concat}",
        "    for _ci = 1, #_cfns do",
        "        local _fn = _cfns[_ci]",
        "        local _s, _l = _dinf(_fn, 'sl')",
        "        if _s ~= '[C]' or _l ~= -1 then _key = _key .. _kb end",
        "    end",
        "end",
        "if _g then",
        f"{gluaupoison}    if _tp(_g) ~= 'userdata' then _key = _key .. _kb end",
        "    if not _tof or _tof(_g) ~= 'Instance' then _key = _key .. _kb end",
        "    if _gmt then local _mok, _mt = _pc(_gmt, _g) if _mok and _tp(_mt) == 'table' then _key = _key .. _kb end end",
        "    _ok, _err = _pc(function() if #_g then _key = _key .. _kb end end)",
        "    if not _ok and _err and tostring(_err):find(_p, 1, true) then return _kb end",
        "    _ok, _err = _pc(function() if _g.workspace and #_key == 16 then _key = _key .. _k1 end if _g[_p] then _key = _key .. _kb end end)",
        "    if not _ok and not (_err and tostring(_err):find(_p, 1, true)) then return _kb end",
        "    _ok, _err = _pc(function() _g() _key = _key .. _kb end)",
        "    if _ok or (_err and tostring(_err):find(_p, 1, true)) then return _kb end",
        "    _ok, _err = _pc(function() if _g.GetService and #_key == 16 then _key = _key .. _k1 end if _g[_p] then _key = _key .. _kb end end)",
        "    if not _ok and not (_err and tostring(_err):find(_p, 1, true)) then return _kb end",
        "    _ok, _err = _pc(function() return _g.ClassName == 'DataModel' and _g:IsA('DataModel') == true and _g:IsA('Workspace') == false and _tp(_g.PlaceId) == 'number' and _tp(_g.GameId) == 'number' end)",
        "    if not _ok or not _err then _key = _key .. _kb end",
        "    _ok, _err = _pc(function() local _ps1, _ps2 = _g:GetService('Players'), _g:GetService('Players') return _tp(_ps1) == 'userdata' and _tof and _tof(_ps1) == 'Instance' and _ps1 == _ps2 end)",
        "    if not _ok or not _err then _key = _key .. _kb end",
        "    if not _v3 or not _cf or not _tk then",
        "        _key = _key .. _kb",
        "    else",
        "        _ok, _err = _pc(function() local _va, _vb = _v3.new(3, 4, 0), _v3.new(1, 2, 3) return _tof(_va) == 'Vector3' and _va.Magnitude == 5 and (_va + _vb).Z == 3 and _tof(_cf.new()) == 'CFrame' and _cf.new(1, 2, 3).Position.Y == 2 end)",
        "        if not _ok or not _err then _key = _key .. _kb end",
        "        if _tp(_tk) ~= 'table' or _tp(_tk.wait) ~= 'function' then _key = _key .. _kb end",
        "    end",
        "else",
        gelse,
        "end",
        "if _en then",
        f"{eluaupoison}    if not _tof or _tof(_en) ~= 'Enums' then _key = _key .. _kb end",
        "    _ok, _err = _pc(function() if _en.Material and #_key == 32 then _key = _key .. _k2 end if _en[_p] then _key = _key .. _kb end end)",
        "    if not _ok and not (_err and tostring(_err):find(_p, 1, true)) then return _kb end",
        "    _ok, _err = _pc(function() if _en.Font and #_key == 32 then _key = _key .. _k2 end if _en[_p] then _key = _key .. _kb end end)",
        "    if not _ok and not (_err and tostring(_err):find(_p, 1, true)) then return _kb end",
        "    _ok, _err = _pc(function() return _tof(_en.KeyCode) == 'Enum' and _tof(_en.KeyCode.A) == 'EnumItem' and _en.KeyCode.A.Value == 97 end)",
        "    if not _ok or not _err then _key = _key .. _kb end",
        "    if _tp(_en) ~= 'userdata' then _key = _key .. _kb end",
        "    _ok, _err = _pc(function() _en() _key = _key .. _kb end)",
        "    if _ok or (_err and tostring(_err):find(_p, 1, true)) then return _kb end",
        "else",
        eelse,
        "end",
    ]
    if cfg.vmchecklineintegrity:
        parts.append(
            "if _tp(_dbg) ~= 'table' then return _kb end\n"
            "local function _tb_fn() return _dbg.traceback(_tag) end\n"
            "local _tb = _dbg.traceback(_tag)\n"
            "if _tp(_tb) ~= 'string' then return _kb end\n"
            "local _nl = _tb:find('\\n', 1, true)\n"
            "if not _nl or _tb:sub(1, _nl - 1) ~= _tag then _key = _key .. _kb end\n"
            "local _it = _tb:gmatch(':(%d*) ')\n"
            "local _first = _it()\n"
            "local _cnt = 1\n"
            "for _ln in _it do\n"
            "    if _first ~= _ln and _cnt < 2 then _key = _key .. _kb end\n"
            "    _cnt = _cnt + 1\n"
            "end\n"
            "local _ac = 0\n"
            "for _al in _str.gmatch(_tb .. ' ', ':(%d+)[ \\r\\n]') do\n"
            "    _ac = _ac + 1\n"
            "    if _first ~= nil and _ac <= 2 and _al ~= _first then _key = _key .. _kb end\n"
            "end\n"
            "if _cnt < 2 then _key = _key .. _kb end\n"
            "local _cur_ln = _dbg.info(1, 'l')\n"
            "if _first == nil or _cur_ln == nil or ('' .. tostring(_cur_ln)) ~= _first then _key = _key .. _kb end\n"
            "local _ = _tb_fn\n"
        )
    if prechecks:
        for cond in prechecks:
            parts.append(f"if not ({cond}) then _key = _key .. _kb end")
    parts.append("return _key")
    return "\n".join(parts) + "\n"


def buildstage1loaderproto(s15lzss: bytes, s2ct: bytes, nonce: bytes) -> luauproto:
    consts = [
        luauconst("str", s15lzss),
        luauconst("str", s2ct),
        luauconst("str", nonce),
    ]
    insns = [
        luauinsn(0, 65, "PREPVARARGS", "ABC", "NONE", a=0),
        luauinsn(1, 9,  "GETUPVAL", "ABC", "NONE", a=0, b=0),
        luauinsn(2, 9,  "GETUPVAL", "ABC", "NONE", a=1, b=1),
        luauinsn(3, 5,  "LOADK",    "AD",  "D",    a=2, d=0, ud=0),
        luauinsn(4, 21, "CALL",     "ABC", "NONE", a=1, b=2, c=2),
        luauinsn(5, 53, "NEWTABLE", "ABC", "NONE", a=2, b=0, c=0, aux=0),
        luauinsn(7, 21, "CALL",     "ABC", "NONE", a=0, b=3, c=2),
        luauinsn(8, 21, "CALL",     "ABC", "NONE", a=0, b=1, c=2),
        luauinsn(9,  9,  "GETUPVAL", "ABC", "NONE", a=1, b=3),
        luauinsn(10, 6,  "MOVE",     "ABC", "NONE", a=2, b=0),
        luauinsn(11, 21, "CALL",     "ABC", "NONE", a=1, b=2, c=2),
        luauinsn(12, 9,  "GETUPVAL", "ABC", "NONE", a=2, b=2),
        luauinsn(13, 5,  "LOADK",    "AD",  "D",    a=3, d=1, ud=1),
        luauinsn(14, 5,  "LOADK",    "AD",  "D",    a=4, d=2, ud=2),
        luauinsn(15, 6,  "MOVE",     "ABC", "NONE", a=5, b=1),
        luauinsn(16, 21, "CALL",     "ABC", "NONE", a=2, b=4, c=2),
        luauinsn(17, 9,  "GETUPVAL", "ABC", "NONE", a=3, b=1),
        luauinsn(18, 6,  "MOVE",     "ABC", "NONE", a=4, b=2),
        luauinsn(19, 21, "CALL",     "ABC", "NONE", a=3, b=2, c=2),
        luauinsn(20, 9,  "GETUPVAL", "ABC", "NONE", a=0, b=0),
        luauinsn(21, 6,  "MOVE",     "ABC", "NONE", a=1, b=3),
        luauinsn(22, 53, "NEWTABLE", "ABC", "NONE", a=2, b=0, c=0, aux=0),
        luauinsn(24, 21, "CALL",     "ABC", "NONE", a=0, b=3, c=2),
        luauinsn(25, 63, "GETVARARGS", "ABC", "NONE", a=1, b=0),
        luauinsn(26, 21, "CALL",       "ABC", "NONE", a=0, b=0, c=0),
        luauinsn(27, 22, "RETURN",     "ABC", "NONE", a=0, b=0),
    ]
    return luauproto(maxstack=8, numparams=0, nups=4, isvararg=1, sizecode=28, insns=insns, consts=consts, protos=[])


def buildstage1closureloaderproto(s15lzss: bytes, s2ct: bytes, nonce: bytes) -> luauproto:
    consts = [
        luauconst("str", s15lzss),
        luauconst("str", s2ct),
        luauconst("str", nonce),
    ]
    insns = [
        luauinsn(0,  9,  "GETUPVAL", "ABC", "NONE", a=0, b=0),
        luauinsn(1,  9,  "GETUPVAL", "ABC", "NONE", a=1, b=1),
        luauinsn(2,  5,  "LOADK",    "AD",  "D",    a=2, d=0, ud=0),
        luauinsn(3,  21, "CALL",     "ABC", "NONE", a=1, b=2, c=2),
        luauinsn(4,  53, "NEWTABLE", "ABC", "NONE", a=2, b=0, c=0, aux=0),
        luauinsn(6,  21, "CALL",     "ABC", "NONE", a=0, b=3, c=2),
        luauinsn(7,  21, "CALL",     "ABC", "NONE", a=0, b=1, c=2),
        luauinsn(8,  9,  "GETUPVAL", "ABC", "NONE", a=1, b=3),
        luauinsn(9,  6,  "MOVE",     "ABC", "NONE", a=2, b=0),
        luauinsn(10, 21, "CALL",     "ABC", "NONE", a=1, b=2, c=2),
        luauinsn(11, 9,  "GETUPVAL", "ABC", "NONE", a=2, b=2),
        luauinsn(12, 5,  "LOADK",    "AD",  "D",    a=3, d=1, ud=1),
        luauinsn(13, 5,  "LOADK",    "AD",  "D",    a=4, d=2, ud=2),
        luauinsn(14, 6,  "MOVE",     "ABC", "NONE", a=5, b=1),
        luauinsn(15, 21, "CALL",     "ABC", "NONE", a=2, b=4, c=2),
        luauinsn(16, 9,  "GETUPVAL", "ABC", "NONE", a=3, b=1),
        luauinsn(17, 6,  "MOVE",     "ABC", "NONE", a=4, b=2),
        luauinsn(18, 21, "CALL",     "ABC", "NONE", a=3, b=2, c=2),
        luauinsn(19, 9,  "GETUPVAL", "ABC", "NONE", a=0, b=0),
        luauinsn(20, 6,  "MOVE",     "ABC", "NONE", a=1, b=3),
        luauinsn(21, 9,  "GETUPVAL", "ABC", "NONE", a=2, b=4),
        luauinsn(22, 21, "CALL",     "ABC", "NONE", a=0, b=3, c=2),
        luauinsn(23, 22, "RETURN",   "ABC", "NONE", a=0, b=2),
    ]
    return luauproto(maxstack=8, numparams=0, nups=5, isvararg=0, sizecode=24, insns=insns, consts=consts, protos=[])


def buildstage1rawbcloaderproto(s15lzss: bytes, s2ct: bytes, nonce: bytes) -> luauproto:
    consts = [
        luauconst("str", s15lzss),
        luauconst("str", s2ct),
        luauconst("str", nonce),
    ]
    insns = [
        luauinsn(0,  9,  "GETUPVAL", "ABC", "NONE", a=0, b=0),
        luauinsn(1,  9,  "GETUPVAL", "ABC", "NONE", a=1, b=1),
        luauinsn(2,  5,  "LOADK",    "AD",  "D",    a=2, d=0, ud=0),
        luauinsn(3,  21, "CALL",     "ABC", "NONE", a=1, b=2, c=2),
        luauinsn(4,  53, "NEWTABLE", "ABC", "NONE", a=2, b=0, c=0, aux=0),
        luauinsn(6,  21, "CALL",     "ABC", "NONE", a=0, b=3, c=2),
        luauinsn(7,  21, "CALL",     "ABC", "NONE", a=0, b=1, c=2),
        luauinsn(8,  9,  "GETUPVAL", "ABC", "NONE", a=1, b=3),
        luauinsn(9,  6,  "MOVE",     "ABC", "NONE", a=2, b=0),
        luauinsn(10, 21, "CALL",     "ABC", "NONE", a=1, b=2, c=2),
        luauinsn(11, 9,  "GETUPVAL", "ABC", "NONE", a=2, b=2),
        luauinsn(12, 5,  "LOADK",    "AD",  "D",    a=3, d=1, ud=1),
        luauinsn(13, 5,  "LOADK",    "AD",  "D",    a=4, d=2, ud=2),
        luauinsn(14, 6,  "MOVE",     "ABC", "NONE", a=5, b=1),
        luauinsn(15, 21, "CALL",     "ABC", "NONE", a=2, b=4, c=2),
        luauinsn(16, 9,  "GETUPVAL", "ABC", "NONE", a=3, b=1),
        luauinsn(17, 6,  "MOVE",     "ABC", "NONE", a=4, b=2),
        luauinsn(18, 21, "CALL",     "ABC", "NONE", a=3, b=2, c=2),
        luauinsn(19, 22, "RETURN",   "ABC", "NONE", a=3, b=2),
    ]
    return luauproto(maxstack=8, numparams=0, nups=4, isvararg=0, sizecode=20, insns=insns, consts=consts, protos=[])


def renderophandler(name: str, spec: resolvedvmspec, rng: obfrng) -> str:
    ik = spec.instkeys
    pk = spec.protokeys
    mk = spec.metakeys
    vk = spec.varargkeys
    uvval, uvstore, uvidx = spec.upvallayout
    ak, bk, ck, dk, ek = ik["A"], ik["B"], ik["C"], ik["D"], ik["E"]
    kkey, k2k, k3k, kck, knk, auxk, opk = ik["K"], ik["K2"], ik["K3"], ik["KC"], ik["kn"], ik["aux"], ik["opcode"]

    def pslot(logical: str) -> str:
        if name in spec.abcperms:
            idx = ("A", "B", "C").index(logical)
            return f"inst[{ik[spec.abcperms[name][idx]]}]"
        return f"inst[{ik[logical]}]"

    a = pslot("A")
    b = pslot("B")
    c = pslot("C")
    d = f"inst[{dk}]"
    e = f"inst[{ek}]"
    k = f"inst[{kkey}]"
    k2 = f"inst[{k2k}]"
    k3 = f"inst[{k3k}]"
    kcslot = f"inst[{kck}]"
    kn = f"inst[{knk}]"
    aux = f"inst[{auxk}]"
    nopid = spec.opcodemap["NOP"]
    nopauxid = spec.opcodemap["NOP_AUX"]

    base = ""
    if name == "NOP":
        base = ""
    elif name == "NOP_AUX":
        base = "pc = pc + 1"
    elif name == "DECRYPT_K":
        saltlit = formatluastring(spec.stringsalt)
        base = (
            f"local _ni = code[pc] "
            f"local _ct = _ni[{kkey}] "
            f"local _fk = {saltlit} .. {k} "
            f"local _kl = #_fk "
            f"local _buf = _tcreate(#_ct) "
            f"for _j = 1, #_ct do "
            f"  _buf[_j] = _schar(_bxor(_sbyte(_ct, _j), _sbyte(_fk, ((_j - 1) % _kl) + 1))) "
            f"end "
            f"_ni[{kkey}] = _tconcat(_buf) "
            f"inst[{opk}] = {nopid}"
        )
    elif name == "DECRYPT_IMPORT":
        saltlit = formatluastring(spec.stringsalt)
        base = (
            f"pc = pc + 1 "
            f"local _ni = code[pc] "
            f"local _cnt = {kcslot} "
            f"local function _dx(_s, _k) "
            f"  if type(_s) ~= 'string' or type(_k) ~= 'string' or #_s == 0 then return _s end "
            f"  local _fk, _buf = {saltlit} .. _k, _tcreate(#_s) "
            f"  for _j = 1, #_s do "
            f"    _buf[_j] = _schar(_bxor(_sbyte(_s, _j), _sbyte(_fk, ((_j - 1) % #_fk) + 1))) "
            f"  end "
            f"  return _tconcat(_buf) "
            f"end "
            f"if _cnt >= 1 then _ni[{kkey}] = _dx(_ni[{kkey}], {k}) end "
            f"if _cnt >= 2 then _ni[{k2k}] = _dx(_ni[{k2k}], {k2}) end "
            f"if _cnt >= 3 then _ni[{k3k}] = _dx(_ni[{k3k}], {k3}) end "
            f"inst[{opk}] = {nopauxid}"
        )
    elif name == "LOADNIL":
        base = f"stack[{a}] = nil"
    elif name == "LOADB":
        base = f"stack[{a}] = {b} == 1 if {c} ~= 0 then pc = pc + {c} end"
    elif name == "LOADN":
        ka, kd = spec.xorloadn
        aex = f"_bxor(inst[{ak}], {ka})" if ka else f"inst[{ak}]"
        dex = f"_bxor(_band(inst[{dk}], 65535), {kd})" if kd else f"_band(inst[{dk}], 65535)"
        base = f"local _rd = {dex} if _rd >= 32768 then _rd = _rd - 65536 end stack[{aex}] = _rd"
    elif name == "LOADK":
        base = f"stack[inst[{ak}]] = {k}"
    elif name == "LOADKX":
        base = f"pc = pc + 1 stack[{a}] = {k}"
    elif name == "MOVE":
        base = f"stack[{a}] = stack[{b}]"
    elif name == "GETGLOBAL":
        base = f"pc = pc + 1 stack[{a}] = _env[{k}]"
    elif name == "SETGLOBAL":
        base = f"pc = pc + 1 _env[{k}] = stack[{a}]"
    elif name == "GETUPVAL":
        base = f"local _uv = upvals[{b} + 1] stack[{a}] = _uv[{uvstore}][_uv[{uvidx}]]"
    elif name == "SETUPVAL":
        base = f"local _uv = upvals[{b} + 1] _uv[{uvstore}][_uv[{uvidx}]] = stack[{a}]"
    elif name == "CLOSEUPVALS":
        base = (
            f"local _lim = {a} "
            f"for _ui, _uv in open_upvals do "
            f"  if _ui >= _lim then "
            f"    _uv[{uvval}] = _uv[{uvstore}][_uv[{uvidx}]] "
            f"    _uv[{uvstore}] = _uv "
            f"    _uv[{uvidx}] = {uvval} "
            f"    open_upvals[_ui] = nil "
            f"  end "
            f"end"
        )
    elif name == "GETIMPORT":
        base = (
            f"pc = pc + 1 "
            f"local _cnt = {kcslot} "
            f"local _v = _env[{k}] "
            f"if _cnt == 2 then _v = _v[{k2}] elseif _cnt == 3 then _v = _v[{k2}][{k3}] end "
            f"stack[inst[{ak}]] = _v"
        )
    elif name == "GETTABLE":
        base = f"stack[{a}] = stack[{b}][stack[{c}]]"
    elif name == "SETTABLE":
        base = f"stack[{b}][stack[{c}]] = stack[{a}]"
    elif name == "GETTABLEKS":
        base = f"pc = pc + 1 stack[{a}] = stack[{b}][{k}]"
    elif name == "SETTABLEKS":
        base = f"pc = pc + 1 stack[{b}][{k}] = stack[{a}]"
    elif name == "GETTABLEN":
        base = f"stack[{a}] = stack[{b}][{c} + 1]"
    elif name == "SETTABLEN":
        base = f"stack[{b}][{c} + 1] = stack[{a}]"
    elif name == "NEWCLOSURE":
        ka, kd = spec.xornewclos
        aex = f"_bxor(inst[{ak}], {ka})" if ka else f"inst[{ak}]"
        dex = f"_bxor(_band(inst[{dk}], 65535), {kd})" if kd else f"_band(inst[{dk}], 65535)"
        base = (
            f"local _cp = protos[{dex} + 1] "
            f"local _nu = _cp[{pk['nups']}] "
            f"local _nuvs = _tcreate(_nu) "
            f"stack[{aex}] = _wrap_proto(_cp, _nuvs) "
            f"for _i = 1, _nu do "
            f"  local _ci = code[pc] pc = pc + 1 "
            f"  local _ct = _ci[{ak}] local _cb = _ci[{bk}] "
            f"  if _ct == 0 then "
            f"    local _u = {{[{uvval}] = stack[_cb], [{uvidx}] = {uvval}}} _u[{uvstore}] = _u _nuvs[_i] = _u "
            f"  elseif _ct == 1 then "
            f"    local _u = open_upvals[_cb] "
            f"    if not _u then _u = {{[{uvstore}] = stack, [{uvidx}] = _cb}} open_upvals[_cb] = _u end "
            f"    _nuvs[_i] = _u "
            f"  else "
            f"    _nuvs[_i] = upvals[_cb + 1] "
            f"  end "
            f"end"
        )
    elif name == "DUPCLOSURE":
        base = (
            f"local _cp = protos[{k} + 1] "
            f"local _nu = _cp[{pk['nups']}] "
            f"local _nuvs = _tcreate(_nu) "
            f"stack[inst[{ak}]] = _wrap_proto(_cp, _nuvs) "
            f"for _i = 1, _nu do "
            f"  local _ci = code[pc] pc = pc + 1 "
            f"  local _ct = _ci[{ak}] local _cb = _ci[{bk}] "
            f"  if _ct == 0 then "
            f"    local _u = {{[{uvval}] = stack[_cb], [{uvidx}] = {uvval}}} _u[{uvstore}] = _u _nuvs[_i] = _u "
            f"  elseif _ct == 1 then "
            f"    local _u = open_upvals[_cb] "
            f"    if not _u then _u = {{[{uvstore}] = stack, [{uvidx}] = _cb}} open_upvals[_cb] = _u end "
            f"    _nuvs[_i] = _u "
            f"  else "
            f"    _nuvs[_i] = upvals[_cb + 1] "
            f"  end "
            f"end"
        )
    elif name == "CAPTURE":
        base = ""
    elif name == "NAMECALL":
        base = f"pc = pc + 1 local _oa = {a} local _ob = stack[{b}] stack[_oa + 1] = _ob stack[_oa] = _ob[{k}]"
    elif name == "CALL":
        ka, kb, kc = spec.xorcall
        ax = f"_bxor({a}, {ka})" if ka else a
        bx = f"_bxor({b}, {kb})" if kb else b
        cx = f"_bxor({c}, {kc})" if kc else c
        base = (
            f"local _fa, _fb, _fc = {ax}, {bx}, {cx} "
            f"local _par = if _fb == 0 then (top - _fa) else (_fb - 1) "
            f"local _rp = _mv_pack(stack[_fa](_mv_unpack(stack, _fa + 1, _fa + _par))) "
            f"local _rl, _rc = _rp[1], _rp[2] "
            f"if _fc == 0 then "
            f"  top = _fa + _rc - 1 "
            f"  _tmove(_rl, 1, _rc, _fa, stack) "
            f"else "
            f"  _rc = _fc - 1 "
            f"  _tmove(_rl, 1, _rc, _fa, stack) "
            f"end"
        )
    elif name == "RETURN":
        base = (
            f"for _ui, _uv in open_upvals do "
            f"  _uv[{uvval}] = _uv[{uvstore}][_uv[{uvidx}]] "
            f"  _uv[{uvstore}] = _uv "
            f"  _uv[{uvidx}] = {uvval} "
            f"  open_upvals[_ui] = nil "
            f"end "
            f"local _ra, _rb = {a}, {b} "
            f"local _nb = if _rb == 0 then (top - _ra + 1) else (_rb - 1) "
            f"return _mv_unpack(stack, _ra, _ra + _nb - 1)"
        )
    elif name in ("JUMP", "JUMPBACK"):
        base = f"pc = pc + {d}"
    elif name == "JUMPX":
        base = f"pc = pc + {e}"
    elif name == "JUMPIF":
        base = f"if stack[inst[{ak}]] then pc = pc + {d} end"
    elif name == "JUMPIFNOT":
        base = f"if not stack[inst[{ak}]] then pc = pc + {d} end"
    elif name == "JUMPIFEQ":
        base = f"if stack[inst[{ak}]] == stack[{aux}] then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPIFNOTEQ":
        base = f"if stack[inst[{ak}]] ~= stack[{aux}] then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPIFLE":
        base = f"if stack[inst[{ak}]] <= stack[{aux}] then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPIFNOTLE":
        base = f"if not (stack[inst[{ak}]] <= stack[{aux}]) then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPIFLT":
        base = f"if stack[inst[{ak}]] < stack[{aux}] then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPIFNOTLT":
        base = f"if not (stack[inst[{ak}]] < stack[{aux}]) then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPXEQKNIL":
        base = f"if (stack[inst[{ak}]] == nil) ~= {kn} then pc = pc + {d} else pc = pc + 1 end"
    elif name == "JUMPXEQKB":
        base = f"local _v = stack[inst[{ak}]] if (type(_v) == 'boolean' and _v == {k}) ~= {kn} then pc = pc + {d} else pc = pc + 1 end"
    elif name in ("JUMPXEQKN", "JUMPXEQKS"):
        base = f"if (stack[inst[{ak}]] == {k}) ~= {kn} then pc = pc + {d} else pc = pc + 1 end"
    elif name == "ADD":
        base = f"stack[{a}] = stack[{b}] + stack[{c}]"
    elif name == "SUB":
        base = f"stack[{a}] = stack[{b}] - stack[{c}]"
    elif name == "MUL":
        base = f"stack[{a}] = stack[{b}] * stack[{c}]"
    elif name == "DIV":
        base = f"stack[{a}] = stack[{b}] / stack[{c}]"
    elif name == "IDIV":
        base = f"stack[{a}] = stack[{b}] // stack[{c}]"
    elif name == "MOD":
        base = f"stack[{a}] = stack[{b}] % stack[{c}]"
    elif name == "POW":
        base = f"stack[{a}] = stack[{b}] ^ stack[{c}]"
    elif name == "ADDK":
        base = f"stack[{a}] = stack[{b}] + {k}"
    elif name == "SUBK":
        base = f"stack[{a}] = stack[{b}] - {k}"
    elif name == "MULK":
        base = f"stack[{a}] = stack[{b}] * {k}"
    elif name == "DIVK":
        base = f"stack[{a}] = stack[{b}] / {k}"
    elif name == "IDIVK":
        base = f"stack[{a}] = stack[{b}] // {k}"
    elif name == "MODK":
        base = f"stack[{a}] = stack[{b}] % {k}"
    elif name == "POWK":
        base = f"stack[{a}] = stack[{b}] ^ {k}"
    elif name == "SUBRK":
        base = f"stack[{a}] = {k} - stack[{c}]"
    elif name == "DIVRK":
        base = f"stack[{a}] = {k} / stack[{c}]"
    elif name == "AND":
        base = f"local _vb = stack[{b}] stack[{a}] = if _vb then stack[{c}] else _vb"
    elif name == "OR":
        base = f"local _vb = stack[{b}] stack[{a}] = if _vb then _vb else stack[{c}]"
    elif name == "ANDK":
        base = f"local _vb = stack[{b}] stack[{a}] = if _vb then {k} else _vb"
    elif name == "ORK":
        base = f"local _vb = stack[{b}] stack[{a}] = if _vb then _vb else {k}"
    elif name == "CONCAT":
        base = (
            f"local _sb, _sc = {b}, {c} "
            f"local _acc = stack[_sb] "
            f"for _i = _sb + 1, _sc do _acc = _acc .. stack[_i] end "
            f"stack[{a}] = _acc"
        )
    elif name == "NOT":
        base = f"stack[{a}] = not stack[{b}]"
    elif name == "MINUS":
        base = f"stack[{a}] = -stack[{b}]"
    elif name == "LENGTH":
        base = f"stack[{a}] = #stack[{b}]"
    elif name == "NEWTABLE":
        base = f"pc = pc + 1 stack[{a}] = _tcreate({aux})"
    elif name == "DUPTABLE":
        base = f"stack[inst[{ak}]] = {{}}"
    elif name == "SETLIST":
        base = (
            f"pc = pc + 1 "
            f"local _sa, _sb, _sc = {a}, {b}, {c} "
            f"local _cnt = if _sc == 0 then (top - _sb + 1) else (_sc - 1) "
            f"_tmove(stack, _sb, _sb + _cnt - 1, {aux}, stack[_sa])"
        )
    elif name == "FORNPREP":
        base = (
            f"local _fa = inst[{ak}] "
            f"local _lim = stack[_fa] local _stp = stack[_fa + 1] local _idx = stack[_fa + 2] "
            f"if type(_lim) ~= 'number' then _lim = tonumber(_lim) stack[_fa] = _lim end "
            f"if type(_stp) ~= 'number' then _stp = tonumber(_stp) stack[_fa + 1] = _stp end "
            f"if type(_idx) ~= 'number' then _idx = tonumber(_idx) stack[_fa + 2] = _idx end "
            f"if not (if _stp >= 0 then (_idx <= _lim) else (_stp < 0 and _lim <= _idx)) then pc = pc + {d} end"
        )
    elif name == "FORNLOOP":
        base = (
            f"local _fa = inst[{ak}] "
            f"local _lim = stack[_fa] local _stp = stack[_fa + 1] local _idx = stack[_fa + 2] + _stp "
            f"stack[_fa + 2] = _idx "
            f"if (if _stp >= 0 then (_idx <= _lim) else (_stp < 0 and _lim <= _idx)) then pc = pc + {d} end"
        )
    elif name == "FORGPREP":
        base = (
            f"local _fa = inst[{ak}] "
            f"local _fn = stack[_fa] "
            f"if type(_fn) ~= 'function' then "
            f"  local _mt = getmetatable(_fn) "
            f"  if _mt and _mt.__iter then "
            f"    stack[_fa], stack[_fa + 1], stack[_fa + 2] = _mt.__iter(_fn) "
            f"  else "
            f"    stack[_fa], stack[_fa + 1], stack[_fa + 2] = pairs(_fn) "
            f"  end "
            f"end "
            f"pc = pc + {d}"
        )
    elif name == "FORGPREP_INEXT":
        base = f"pc = pc + {d}"
    elif name == "FORGPREP_NEXT":
        base = f"pc = pc + {d}"
    elif name == "FORGLOOP":
        base = (
            f"local _fa = inst[{ak}] "
            f"local _nr = {k} "
            f"local _rl = {{stack[_fa](stack[_fa + 1], stack[_fa + 2])}} "
            f"if _rl[1] ~= nil then "
            f"  stack[_fa + 2] = _rl[1] "
            f"  for _i = 1, _nr do stack[_fa + 2 + _i] = _rl[_i] end "
            f"  pc = pc + {d} "
            f"else "
            f"  pc = pc + 1 "
            f"end"
        )
    elif name == "PREPVARARGS":
        base = ""
    elif name == "GETVARARGS":
        base = (
            f"local _ga, _gb = {a}, {b} - 1 "
            f"if _gb < 0 then "
            f"  _gb = varargs[{vk['len']}] "
            f"  top = _ga + _gb - 1 "
            f"end "
            f"_tmove(varargs[{vk['list']}], 1, _gb, _ga, stack)"
        )
    else:
        raise NotImplementedError(f"VM handler not implemented for Luau opcode: {name}")

    aliases = spec.muxtable.get(name)
    if aliases:
        branches = []
        for idx, (tag, targetop, keya, keyb) in enumerate(aliases):
            kw = "if" if idx == 0 else "elseif"
            tgtoid = spec.opcodemap[targetop]
            items = [
                f"[{opk}] = {tgtoid}",
                f"[{ak}] = _bxor(inst[{ak}], {keya})",
                f"[{bk}] = _bxor(inst[{bk}], {keyb})",
                f"[{ck}] = 0",
            ]
            rng.shuffle(items)
            branches.append(f"{kw} inst[{ck}] == {tag} then pc = pc - 1 code[pc] = {{{', '.join(items)}}}")
        return " ".join(branches) + f" else {base} end"
    return base


def buildopcodebstlua(items: list[tuple[int, str]], rng: obfrng) -> str:
    n = len(items)
    if n == 1:
        return items[0][1]
    mid = (n - 1) // 2
    left = items[: mid + 1]
    right = items[mid + 1 :]
    lo = left[-1][0]
    hi = right[0][0]
    r = rng.random()
    if r < 0.26:
        cond = f"op <= {lo}"
        tb, eb = buildopcodebstlua(left, rng), buildopcodebstlua(right, rng)
    elif r < 0.65:
        cond = f"op > {lo}"
        tb, eb = buildopcodebstlua(right, rng), buildopcodebstlua(left, rng)
    elif r < 0.85:
        cond = f"op < {hi}"
        tb, eb = buildopcodebstlua(left, rng), buildopcodebstlua(right, rng)
    else:
        cond = f"op >= {hi}"
        tb, eb = buildopcodebstlua(right, rng), buildopcodebstlua(left, rng)
    if eb.startswith("if "):
        return f"if {cond} then {tb} else{eb}"
    return f"if {cond} then {tb} else {eb} end"


SHA256_K_RAW = (
    1116352408, 1899447441, 3049323471, 3921009573, 961987163, 1508970993, 2453635748, 2870763221,
    3624381080, 310598401, 607225278, 1426881987, 1925078388, 2162078206, 2614888103, 3248222580,
    3835390401, 4022224774, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986,
    2554220882, 2821834349, 2952996808, 3210313671, 3336571891, 3584528711, 113926993, 338241895,
    666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, 2177026350, 2456956037,
    2730485921, 2820302411, 3259730800, 3345764771, 3516065817, 3600352804, 4094571909, 275423344,
    430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779,
    1955562222, 2024104815, 2227730452, 2361852424, 2428436474, 2756734187, 3204031479, 3329325298,
)
SHA256_H0_RAW = (
    1779033703, 3144134277, 1013904242, 2773480762,
    1359893119, 2600822924, 528734635, 1541459225,
)


def emitchachasha256lua(sigma: tuple[int, int, int, int], rng: obfrng) -> str:
    s0, s1, s2, s3 = sigma
    mseed = rng.u32()
    mstep = rng.randint(1000003, 99999999)
    hseed = rng.u32()
    hstep = rng.randint(1000003, 99999999)
    kmasked = ",".join(str(v ^ ((mseed + i * mstep) & 0xFFFFFFFF)) for i, v in enumerate(SHA256_K_RAW, 1))
    hmasked = ",".join(str(v ^ ((hseed + i * hstep) & 0xFFFFFFFF)) for i, v in enumerate(SHA256_H0_RAW, 1))
    return f"""
local _mv_chacha20 = (function()
    local _bx, _ba, _bo, _ls, _rs, _ss, _sp, _su, _sr, _tp, _tu, _ti = bit32.bxor, bit32.band, bit32.bor, bit32.lshift, bit32.rshift, string.sub, string.pack, string.unpack, string.rep, table.pack, table.unpack, table.insert
    local function _qr(_s, _a, _b, _c, _d)
        local _x, _y, _z, _w = _s[_a], _s[_b], _s[_c], _s[_d]
        local _t
        _x = _ba(_x + _y, 4294967295); _t = _bx(_w, _x); _w = _ba(_bo(_ls(_t, 16), _rs(_t, 16)), 4294967295)
        _z = _ba(_z + _w, 4294967295); _t = _bx(_y, _z); _y = _ba(_bo(_ls(_t, 12), _rs(_t, 20)), 4294967295)
        _x = _ba(_x + _y, 4294967295); _t = _bx(_w, _x); _w = _ba(_bo(_ls(_t, 8), _rs(_t, 24)), 4294967295)
        _z = _ba(_z + _w, 4294967295); _t = _bx(_y, _z); _y = _ba(_bo(_ls(_t, 7), _rs(_t, 25)), 4294967295)
        _s[_a], _s[_b], _s[_c], _s[_d] = _x, _y, _z, _w
        return _s
    end
    local _st, _wk = {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}, {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}
    local _blk = function(_kw, _ctr, _nw)
        _st[1], _st[2], _st[3], _st[4] = {s0}, {s1}, {s2}, {s3}
        for _i = 1, 8 do _st[_i + 4] = _kw[_i] end
        _st[13] = _ctr
        for _i = 1, 3 do _st[_i + 13] = _nw[_i] end
        for _i = 1, 16 do _wk[_i] = _st[_i] end
        for _i = 1, 10 do
            _qr(_wk, 1, 5, 9, 13); _qr(_wk, 2, 6, 10, 14); _qr(_wk, 3, 7, 11, 15); _qr(_wk, 4, 8, 12, 16)
            _qr(_wk, 1, 6, 11, 16); _qr(_wk, 2, 7, 12, 13); _qr(_wk, 3, 8, 9, 14); _qr(_wk, 4, 5, 10, 15)
        end
        for _i = 1, 16 do _st[_i] = _ba(_st[_i] + _wk[_i], 4294967295) end
        return _st
    end
    local function _xblk(_kw, _ctr, _nw, _d, _off)
        local _rem = #_d - _off + 1
        if _rem < 64 then
            local _tail = _ss(_d, _off)
            _d = _tail .. _sr('\\0', 64 - _rem)
            _off = 1
        end
        local _dw, _ks = _tp(_su('<I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4', _d, _off)), _blk(_kw, _ctr, _nw)
        for _i = 1, 16 do _dw[_i] = _bx(_dw[_i], _ks[_i]) end
        local _out = _sp('<I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4', _tu(_dw, 1, 16))
        if _rem < 64 then _out = _ss(_out, 1, _rem) end
        return _out
    end
    local function _join(_t)
        local _s = ''
        for _i = 1, #_t do _s = _s .. _t[_i] end
        return _s
    end
    local function _crypt(_k, _ctr, _n, _d)
        local _kw, _nw, _res, _off = _tp(_su('<I4I4I4I4I4I4I4I4', _k)), _tp(_su('<I4I4I4', _n)), {{}}, 1
        while _off <= #_d do
            _ti(_res, _xblk(_kw, _ctr, _nw, _d, _off))
            _off = _off + 64
            _ctr = _ba(_ctr + 1, 4294967295)
        end
        return _join(_res)
    end
    return function(_data, _nonce, _key)
        return _crypt(_key, 0, _nonce, _data)
    end
end)()

local _mv_sha256 = (function()
    local _bn, _bx, _rs, _ls, _ba, _bo, _ti, _tu, _sr, _sc, _sb = bit32.bnot, bit32.bxor, bit32.rshift, bit32.lshift, bit32.band, bit32.bor, table.insert, table.unpack, string.rep, string.char, string.byte
    local _k = {{{kmasked}}}
    for _i = 1, 64 do _k[_i] = _bx(_k[_i], _ba({mseed} + _i * {mstep}, 4294967295)) end
    local _h0 = {{{hmasked}}}
    for _i = 1, 8 do _h0[_i] = _bx(_h0[_i], _ba({hseed} + _i * {hstep}, 4294967295)) end
    local function _rr(_v, _n)
        local _lo, _hi = _rs(_v, _n), _ls(_v, 32 - _n)
        return _ba(_bo(_lo, _hi), 4294967295)
    end
    local _hash = function(_msg)
        local function _pad(_m)
            local _bl = #_m * 8
            local _hi, _lo = (_bl - (_bl % 4294967296)) / 4294967296, _bl % 4294967296
            _m = _m .. '\\128' .. _sr('\\0', (56 - ((#_m + 1) % 64)) % 64)
            _m = _m .. _sc(_ba(_rs(_hi, 24), 255), _ba(_rs(_hi, 16), 255), _ba(_rs(_hi, 8), 255), _ba(_hi, 255), _ba(_rs(_lo, 24), 255), _ba(_rs(_lo, 16), 255), _ba(_rs(_lo, 8), 255), _ba(_lo, 255))
            return _m
        end
        local function _split(_m)
            local _cs = {{}}
            for _i = 1, #_m, 64 do _ti(_cs, _m:sub(_i, _i + 63)) end
            return _cs
        end
        local function _comp(_blk, _h)
            local _w = {{}}
            for _i = 1, 64 do
                if _i <= 16 then
                    _w[_i] = _bo(_ls(_sb(_blk, (_i - 1) * 4 + 1), 24), _ls(_sb(_blk, (_i - 1) * 4 + 2), 16), _ls(_sb(_blk, (_i - 1) * 4 + 3), 8), _sb(_blk, (_i - 1) * 4 + 4))
                else
                    local _s0, _s1 = _bx(_rr(_w[_i - 15], 7), _rr(_w[_i - 15], 18), _rs(_w[_i - 15], 3)), _bx(_rr(_w[_i - 2], 17), _rr(_w[_i - 2], 19), _rs(_w[_i - 2], 10))
                    _w[_i] = _ba(_w[_i - 16] + _s0 + _w[_i - 7] + _s1, 4294967295)
                end
            end
            local _a, _b, _c, _d, _e, _f, _g, _hv = _tu(_h)
            for _i = 1, 64 do
                local _S1, _ch = _bx(_rr(_e, 6), _rr(_e, 11), _rr(_e, 25)), _bx(_ba(_e, _f), _ba(_bn(_e), _g))
                local _t1, _S0, _maj = _ba(_hv + _S1 + _ch + _k[_i] + _w[_i], 4294967295), _bx(_rr(_a, 2), _rr(_a, 13), _rr(_a, 22)), _bx(_ba(_a, _b), _ba(_a, _c), _ba(_b, _c))
                local _t2 = _ba(_S0 + _maj, 4294967295)
                _hv = _g; _g = _f; _f = _e; _e = _ba(_d + _t1, 4294967295); _d = _c; _c = _b; _b = _a; _a = _ba(_t1 + _t2, 4294967295)
            end
            return _ba(_h[1] + _a, 4294967295), _ba(_h[2] + _b, 4294967295), _ba(_h[3] + _c, 4294967295), _ba(_h[4] + _d, 4294967295), _ba(_h[5] + _e, 4294967295), _ba(_h[6] + _f, 4294967295), _ba(_h[7] + _g, 4294967295), _ba(_h[8] + _hv, 4294967295)
        end
        _msg = _pad(_msg)
        local _cs, _hv = _split(_msg), {{_tu(_h0)}}
        local _out = ''
        for _, _c in ipairs(_cs) do _hv = {{_comp(_c, _hv)}} end
        for _, _v in ipairs(_hv) do
            _out = _out .. _sc(_ba(_rs(_v, 24), 255)) .. _sc(_ba(_rs(_v, 16), 255)) .. _sc(_ba(_rs(_v, 8), 255)) .. _sc(_ba(_v, 255))
        end
        return _out
    end
    return _hash
end)()
"""


def buildvmruntimesource(
    spec: resolvedvmspec,
    usedops: set[str],
    usedtags: set[str],
    rng: obfrng,
    cfg: obfuscationconfig,
    includemkuv: bool = False,
    includebundle: bool = False,
    includekeyedloader: bool = False,
    debugnames: list[str] | None = None,
    b85alpha: str | None = None,
) -> tuple[str, int]:
    oplistentries = [f"{{{m},{km},{'true' if ha else 'false'}}}" for (m, km, ha) in spec.oplist]
    metapairs = [
        f"[{spec.metakeys['opList']}] = {{{','.join(oplistentries)}}}",
        f"[{spec.metakeys['cache']}] = {{}}",
        f"[{spec.metakeys['builtins']}] = {{}}",
    ]
    rng.shuffle(metapairs)

    ik = spec.instkeys
    pk = spec.protokeys
    mk = spec.metakeys
    vk = spec.varargkeys
    om = spec.opmodes
    km = spec.kmodes

    instinitfields = [
        f"[{ik['opcode']}] = _op",
        f"[{ik['value']}] = _w",
        f"[{ik['opMode']}] = _om",
        f"[{ik['kMode']}] = _km",
        f"[{ik['A']}] = 0", f"[{ik['B']}] = 0", f"[{ik['C']}] = 0",
        f"[{ik['D']}] = 0", f"[{ik['E']}] = 0",
        f"[{ik['K']}] = nil", f"[{ik['K2']}] = nil", f"[{ik['K3']}] = nil",
        f"[{ik['KC']}] = 0", f"[{ik['kn']}] = false", f"[{ik['aux']}] = 0",
    ]
    rng.shuffle(instinitfields)

    tagbranches = []
    vilit = str(spec.varintkey)
    u32lit = str(spec.u32key)
    u8lit = str(spec.u8key)

    def rvisnip(dst: str) -> str:
        return (
            f"_rr, _rs = 0, 0 "
            f"repeat "
            f"_pos = _pos + 1 "
            f"_rb = _bxor(_sunpack('B', _bc, _pos - 1), {u8lit}) "
            f"_rr = _bor(_rr, _lshift(_band(_rb, 127), _rs)) "
            f"_rs = _rs + 7 "
            f"until _band(_rb, 128) == 0 "
            f"{dst} = _bxor(_rr, {vilit})"
        )

    for kkind in sorted(sorted(usedtags), key=lambda x: rng.random()):
        tg = spec.consttags[kkind]
        if kkind == "nil":
            body = "_cv = nil"
        elif kkind == "bool":
            body = f"_pos = _pos + 1 _cv = (_bxor(_sunpack('B', _bc, _pos - 1), {spec.u8key}) ~= 0)"
        elif kkind == "num":
            body = (
                f"local _nlo = _bxor(_sunpack('<I4', _bc, _pos), _bxor({u32lit}, _ki * 314159265)) "
                f"local _nhi = _bxor(_sunpack('<I4', _bc, _pos + 4), _bxor({u32lit}, _ki * 271828183)) "
                f"_pos = _pos + 8 "
                f"_cv = _sunpack('<d', _spack('<I4I4', _nlo, _nhi))"
            )
        elif kkind == "str":
            body = f"{rvisnip('local _sl')} if _sl > 1000000 or _pos + _sl > #_bc + 1 then error('runtime error', 0) end if _sl == 0 then _cv = '' else _cv = _sunpack('c' .. _sl, _bc, _pos) _pos = _pos + _sl end"
        elif kkind == "table":
            body = "_cv = {}"
        elif kkind == "closure":
            body = rvisnip("_cv")
        elif kkind == "vector":
            body = (
                f"local _v0 = _bxor(_sunpack('<I4', _bc, _pos), _bxor({u32lit}, _ki * 314159265)) "
                f"local _v1 = _bxor(_sunpack('<I4', _bc, _pos + 4), _bxor({u32lit}, _ki * 271828183)) "
                f"local _v2 = _bxor(_sunpack('<I4', _bc, _pos + 8), _bxor({u32lit}, _ki * 161803399)) "
                f"_pos = _pos + 12 "
                f"local _vx, _vy, _vz = _sunpack('<fff', _spack('<I4I4I4', _v0, _v1, _v2)) "
                f"_cv = vector.create(_vx, _vy, _vz)"
            )
        else:
            continue
        tagbranches.append((tg, body))
    tagiflines = []
    for i, (tg, body) in enumerate(tagbranches):
        kw = "if" if i == 0 else "elseif"
        tagiflines.append(f"{kw} _tg == {tg} then {body}")
    tagifstr = (" ".join(tagiflines) + " else error('runtime error', 0) end") if tagiflines else ""

    activeids = sorted(
        [(spec.opcodemap[nm], renderophandler(nm, spec, rng)) for nm in sorted(usedops | {"NOP", "NOP_AUX"})],
        key=lambda x: x[0],
    )
    bstlua = buildopcodebstlua(activeids, rng)
    muxcount = sum(len(v) for v in spec.muxtable.values())

    needcrypto = bool(cfg.vmencryptedloader) or bool(includekeyedloader)
    cryptolua = emitchachasha256lua(spec.chachasigma, rng) if needcrypto else ""
    active_b85 = b85alpha or shuffled_b85_alphabet(rng)
    b85lit = formatluastring(active_b85.encode("ascii"))
    uvval, uvstore, uvidx = spec.upvallayout
    mkuvlua = ""
    if includemkuv:
        mkuvlua = f"""
local function _mv_mk_uv(_v)
    local _u = {{[{uvval}] = _v, [{uvidx}] = {uvval}}}
    _u[{uvstore}] = _u
    return _u
end
"""
        if cfg.vmencryptedloader:
            if includebundle:
                uv4items = ["[1] = _u1", "[2] = _u2", "[3] = _u3", "[4] = _u4"]
                rng.shuffle(uv4items)
                mkuvlua += f"""
local function _mv_load_enc_bc(_b64_raw)
    local _u1, _u2, _u3, _u4
    _u1 = _mv_mk_uv(_vm_load)
    _u2 = _mv_mk_uv(_mv_lzss)
    _u3 = _mv_mk_uv(_mv_chacha20)
    _u4 = _mv_mk_uv(_mv_sha256)
    return _vm_load(_b64_raw, {{{','.join(uv4items)}}})()
end
"""
            else:
                uvitems = ["[1] = _u1", "[2] = _u2", "[3] = _u3", "[4] = _u4", "[5] = _u5"]
                rng.shuffle(uvitems)
                mkuvlua += f"""
local function _mv_load_enc(_b64_raw, _user_uvs)
    local _u1, _u2, _u3, _u4, _u5
    _u1 = _mv_mk_uv(_vm_load)
    _u2 = _mv_mk_uv(_mv_lzss)
    _u3 = _mv_mk_uv(_mv_chacha20)
    _u4 = _mv_mk_uv(_mv_sha256)
    _u5 = _mv_mk_uv(_user_uvs)
    return _vm_load(_b64_raw, {{{','.join(uvitems)}}})()
end
"""
    if includekeyedloader:
        mkuvlua += """
local function _mv_load_keyed(_ct_raw, _nonce, _key_str, _user_uvs)
    return _vm_load(_mv_lzss(_mv_chacha20(_ct_raw, _nonce, _mv_sha256(_key_str))), _user_uvs or {})
end
"""

    if debugnames:
        dbgtblentries = ",".join(formatluastring(nm.encode("utf-8", "replace")) for nm in debugnames)
        dbgnamedecl = f"local _mv_dbg_names, _mv_dbg_i = {{{dbgtblentries}}}, 0"
        dbgnamestep = "_mv_dbg_i = _mv_dbg_i + 1 local _pnm = _mv_dbg_names[_mv_dbg_i] or ''"
        protonameexpr = "_pnm"
    else:
        dbgnamedecl = ""
        dbgnamestep = ""
        protonameexpr = "''"

    protoretfields = [
        f"[{pk['maxstack']}] = _ms",
        f"[{pk['numparams']}] = _np",
        f"[{pk['nups']}] = _nu",
        f"[{pk['code']}] = _code",
        f"[{pk['protos']}] = _protos",
        f"[{pk['name']}] = {protonameexpr}",
    ]
    rng.shuffle(protoretfields)

    rtsrc = f"""
local _mv_select = (select)

local _mv_pack = (function(...)
    return {{[1] = {{...}}, [2] = _mv_select('#', ...)}}
end)

local _mv_unpack = ((function()
    local function _u(_t, _i, _j)
        if _i > _j then return end
        return _t[_i], _u(_t, _i + 1, _j)
    end
    return _u
end)())

local _mv_outer_b64 = (function(_e)
    local _ab, _mp, _sb, _sc, _tc = {b85lit}, {{}}, string.byte, string.char, table.concat
    for _i = 1, 85 do _mp[_sb(_ab, _i)] = _i - 1 end
    local _n, _out, _p = #_e, {{}}, 1
    while _p <= _n do
        local _rem = _n - _p + 1
        local _take = _rem >= 5 and 5 or _rem
        if _take < 2 then break end
        local _v = 0
        for _j = 0, 4 do
            local _d = _j < _take and _mp[_sb(_e, _p + _j)] or 84
            if not _d then error('runtime error', 0) end
            _v = _v * 85 + _d
        end
        local _b3 = _v % 256; _v = (_v - _b3) / 256
        local _b2 = _v % 256; _v = (_v - _b2) / 256
        local _b1 = _v % 256; _v = (_v - _b1) / 256
        local _b0 = _v % 256
        if _take == 5 then
            _out[#_out + 1] = _sc(_b0, _b1, _b2, _b3)
        elseif _take == 4 then
            _out[#_out + 1] = _sc(_b0, _b1, _b2)
        elseif _take == 3 then
            _out[#_out + 1] = _sc(_b0, _b1)
        else
            _out[#_out + 1] = _sc(_b0)
        end
        _p = _p + _take
    end
    return _tc(_out)
end)

local _lzu, _lzs, _lzb, _lzl, _lzr, _lza, _lzc, _mv_lz_cache = string.unpack, string.sub, string.byte, bit32.lshift, bit32.rshift, bit32.band, table.concat, {{}}
local _mv_lzss = (function(_data)
    local _hit = _mv_lz_cache[_data]
    if _hit then return _hit end
    local _wmax, _lspan, _pos, _out, _win = _lzl(1, 11), _lzl(1, 5), 1, {{}}, ''
    while _pos <= #_data do
        local _fl = _lzb(_data, _pos)
        _pos = _pos + 1
        for _bi = 1, 8 do
            local _ch = nil
            if _lza(_fl, 1) ~= 0 then
                if _pos <= #_data then
                    _ch = _lzs(_data, _pos, _pos)
                    _pos = _pos + 1
                end
            else
                if _pos + 1 <= #_data then
                    local _ref = _lzu('>I2', _data, _pos)
                    _pos = _pos + 2
                    local _hd, _ml = #_win - _lzr(_ref, 5), _lza(_ref, (_lspan - 1)) + 3
                    if _hd < 1 or _hd > #_win then error('runtime error', 0) end
                    _ch = _lzs(_win, _hd, _hd + _ml - 1)
                end
            end
            _fl = _lzr(_fl, 1)
            if _ch then
                _out[#_out + 1] = _ch
                _win = _lzs(_win .. _ch, -_wmax)
            end
        end
    end
    local _res = _lzc(_out)
    _mv_lz_cache[_data] = _res
    return _res
end)
{cryptolua}
local _sunpack, _spack, _sbyte, _schar, _tmove, _tcreate, _tconcat, _tclear, _setmt, _getfenv, _bor, _bxor, _band, _btest, _rshift, _lshift, _bex, _vm_meta = string.unpack, string.pack, string.byte, string.char, table.move, table.create, table.concat, table.clear, setmetatable, {('function() return setmetatable({assert=assert,error=error,ipairs=ipairs,next=next,pairs=pairs,pcall=pcall,print=print,rawequal=rawequal,rawget=rawget,rawlen=rawlen,rawset=rawset,select=select,setmetatable=setmetatable,getmetatable=getmetatable,tonumber=tonumber,tostring=tostring,type=type,typeof=typeof,unpack=unpack,xpcall=xpcall,newproxy=newproxy,loadstring=loadstring,require=require,warn=warn,bit32=bit32,buffer=buffer,coroutine=coroutine,debug=debug,math=math,os=os,string=string,table=table,task=task,utf8=utf8,vector=vector,game=game,workspace=workspace,script=script,shared=shared,Enum=Enum,Instance=Instance,Vector2=Vector2,Vector3=Vector3,CFrame=CFrame,Color3=Color3,_VERSION=_VERSION,_G=_G},{__index=_G or {}}) end' if cfg.envwrapper else 'getfenv')}, bit32.bor, bit32.bxor, bit32.band, bit32.btest, bit32.rshift, bit32.lshift, bit32.extract, {{{','.join(metapairs)}}}
{dbgnamedecl}

local _vm_deser = (function(_bc)
    local _hit = _vm_meta[{mk['cache']}][_bc]
    if _hit then return _hit end
    local _pos = 1

    local function _MV_CFF_READ_PROTO()
        {dbgnamestep}
        if _pos + 3 > #_bc + 1 then error('runtime error', 0) end
        local _opl, _rr, _rs, _rb = _vm_meta[{mk['opList']}], 0, 0, 0
        local _ms = _bxor(_sunpack('B', _bc, _pos), {u8lit})
        local _np = _bxor(_sunpack('B', _bc, _pos + 1), {u8lit})
        local _nu = _bxor(_sunpack('B', _bc, _pos + 2), {u8lit})
        _pos = _pos + 3
        {rvisnip('local _sc')}
        if _sc > 2000000 or _pos + _sc * 4 > #_bc + 1 then error('runtime error', 0) end
        local _code = _tcreate(_sc)
        local _i = 1
        while _i <= _sc do
            local _w = _bxor(_sunpack('<I4', _bc, _pos), _bxor({u32lit}, _i * 73244475))
            _pos = _pos + 4
            local _op = _band(_w, 255)
            local _info = _opl[_op + 1]
            if not _info then error('runtime error', 0) end
            local _om, _km, _ha = _info[1], _info[2], _info[3]
            local _inst = {{{','.join(instinitfields)}}}
            if _om == {om['ABC']} then
                _inst[{ik['A']}] = _band(_rshift(_w, 8), 255)
                _inst[{ik['B']}] = _band(_rshift(_w, 16), 255)
                _inst[{ik['C']}] = _band(_rshift(_w, 24), 255)
            elseif _om == {om['AD']} then
                _inst[{ik['A']}] = _band(_rshift(_w, 8), 255)
                local _dv = _rshift(_w, 16)
                if _dv >= 32768 then _dv = _dv - 65536 end
                _inst[{ik['D']}] = _dv
            elseif _om == {om['AE']} then
                local _ev = _rshift(_w, 8)
                if _ev >= 8388608 then _ev = _ev - 16777216 end
                _inst[{ik['E']}] = _ev
            end
            _code[_i] = _inst
            _i = _i + 1
            if _ha then
                if _i > _sc or _pos + 4 > #_bc + 1 then error('runtime error', 0) end
                _inst[{ik['aux']}] = _bxor(_sunpack('<I4', _bc, _pos), _bxor({u32lit}, _i * 73244475))
                _pos = _pos + 4
                _code[_i] = {{}}
                _i = _i + 1
            end
        end

        {rvisnip('local _sk')}
        if _sk > 500000 then error('runtime error', 0) end
        local _ks = _tcreate(_sk)
        for _ki = 1, _sk do
            if _pos > #_bc then error('runtime error', 0) end
            _pos = _pos + 1
            local _tg = _bxor(_sunpack('B', _bc, _pos - 1), {u8lit})
            local _cv = nil
            {tagifstr}
            _ks[_ki] = _cv
        end

        for _ci = 1, _sc do
            local _inst = _code[_ci]
            local _km = _inst[{ik['kMode']}]
            if _km ~= nil then
                if _km == {km['A']} then
                    _inst[{ik['K']}] = _ks[_inst[{ik['A']}] + 1]
                elseif _km == {km['B']} then
                    _inst[{ik['K']}] = _ks[_inst[{ik['B']}] + 1]
                elseif _km == {km['C']} then
                    _inst[{ik['K']}] = _ks[_inst[{ik['C']}] + 1]
                elseif _km == {km['D']} then
                    _inst[{ik['K']}] = _ks[_band(_inst[{ik['D']}], 65535) + 1]
                elseif _km == {km['E']} then
                    _inst[{ik['K']}] = _ks[_inst[{ik['E']}] + 1]
                elseif _km == {km['AUX']} then
                    _inst[{ik['K']}] = _ks[_inst[{ik['aux']}] + 1]
                elseif _km == {km['IMPORT']} then
                    local _ax = _inst[{ik['aux']}]
                    local _cnt = _rshift(_ax, 30)
                    _inst[{ik['KC']}] = _cnt
                    _inst[{ik['K']}] = _ks[_band(_rshift(_ax, 20), 1023) + 1]
                    if _cnt >= 2 then _inst[{ik['K2']}] = _ks[_band(_rshift(_ax, 10), 1023) + 1] end
                    if _cnt >= 3 then _inst[{ik['K3']}] = _ks[_band(_ax, 1023) + 1] end
                elseif _km == {km['AUX_BOOL']} then
                    local _ax = _inst[{ik['aux']}]
                    _inst[{ik['kn']}] = (_bex(_ax, 31, 1) == 1)
                    _inst[{ik['K']}] = (_bex(_ax, 0, 1) == 1)
                elseif _km == {km['AUX_K']} then
                    local _ax = _inst[{ik['aux']}]
                    _inst[{ik['kn']}] = (_bex(_ax, 31, 1) == 1)
                    _inst[{ik['K']}] = _ks[_band(_ax, 16777215) + 1]
                elseif _km == {km['AUX_U16']} then
                    _inst[{ik['K']}] = _band(_inst[{ik['aux']}], 65535)
                end
            end
        end

        {rvisnip('local _sp')}
        if _sp > 100000 then error('runtime error', 0) end
        local _protos = _tcreate(_sp)
        for _pi = 1, _sp do
            _protos[_pi] = _MV_CFF_READ_PROTO()
        end
        return {{{','.join(protoretfields)}}}
    end

    local _res = _MV_CFF_READ_PROTO()
    _vm_meta[{mk['cache']}][_bc] = _res
    return _res
end)

local _vm_load = (function(_bc, _init_uvs{', _is_bundle' if includebundle else ''})
    local _main, _env, _coro_cache = _vm_deser(_bc), _getfenv(), _setmt({{}}, {{__mode = 'k'}})

    local function _wrap_proto(_proto, upvals)
        local code, protos, _ms, _np, _pck, _eh = _proto[{pk['code']}], _proto[{pk['protos']}], _proto[{pk['maxstack']}], _proto[{pk['numparams']}], function(...) return {{...}}, _mv_select('#', ...) end
        _eh = function(_err) return _err end

        local function _MV_CFF_EXEC(stack, varargs)
            local pc, top, open_upvals, _open_res = 1, -1, _setmt({{}}, {{__mode = 'v'}}), {{}}
            while true do
                local inst = code[pc]
                local op = inst[{ik['opcode']}]
                pc = pc + 1
                {bstlua}
            end
            for _uk, _uv in open_upvals do
                _uv[{uvval}] = _uv[{uvstore}][_uv[{uvidx}]]
                _uv[{uvstore}] = _uv
                _uv[{uvidx}] = {uvval}
                open_upvals[_uk] = nil
            end
            for _rk, _rv in _open_res do
                _tclear(_rv)
                _open_res[_rk] = nil
            end
        end

        return function(...)
            local _args, _argc = _pck(...)
            local _stack, _varargs = _tcreate(_ms), {{[{vk['len']}] = 0, [{vk['list']}] = {{}}}}
            if _np > 0 then
                _tmove(_args, 1, _np, 0, _stack)
            end
            if _np < _argc then
                _varargs[{vk['len']}] = _argc - _np
                _tmove(_args, _np + 1, _argc, 1, _varargs[{vk['list']}])
            end
            return _MV_CFF_EXEC(_stack, _varargs)
        end
    end

    {f"if _is_bundle then local _bp = _main[{pk['protos']}] return function(_si, _su) return _wrap_proto(_bp[_si], _su or {{}}) end end" if includebundle else ""}
    return _wrap_proto(_main, _init_uvs or {{}})
end)
{mkuvlua}
"""
    return rtsrc, muxcount


def tagvmruntimeast(node: Any, hideselect: bool = False) -> None:
    if isinstance(node, dict):
        t = node.get("type")
        if t == "AstStatLocalFunction":
            nm = node["name"]["name"]
            if nm in ("_MV_CFF_READ_PROTO", "_MV_CFF_EXEC", "_MV_CFF_WRAP"):
                node["func"]["_want_cff"] = True
                if nm == "_MV_CFF_EXEC":
                    node["func"]["_cff_exit_bridge"] = True
            elif nm == "_wrap_proto":
                node["func"]["skipcff"] = True
                for sub in node["func"]["body"]["body"]:
                    st = sub.get("type")
                    if st == "AstStatLocal" and sub.get("values"):
                        for sv in sub["values"]:
                            while isinstance(sv, dict) and sv.get("type") == "AstExprGroup":
                                sv = sv["expr"]
                            if isinstance(sv, dict) and sv.get("type") == "AstExprFunction":
                                sv["skipcff"] = True
                                sv["skipcfftree"] = True
                                sv["skiploopoff"] = True
                    elif st == "AstStatAssign" and sub.get("values"):
                        sv = sub["values"][0]
                        while isinstance(sv, dict) and sv.get("type") == "AstExprGroup":
                            sv = sv["expr"]
                        if isinstance(sv, dict) and sv.get("type") == "AstExprFunction":
                            sv["skipcff"] = True
                            sv["skipcfftree"] = True
                            sv["skiploopoff"] = True
                    elif st == "AstStatReturn" and sub.get("list"):
                        rv = sub["list"][0]
                        while isinstance(rv, dict) and rv.get("type") == "AstExprGroup":
                            rv = rv["expr"]
                        if isinstance(rv, dict) and rv.get("type") == "AstExprFunction":
                            rv["_want_cff"] = True
            elif nm in ("_mv_mk_uv", "_mv_load_enc", "_mv_load_enc_bc", "_mv_load_keyed"):
                node["func"]["skipcff"] = True
                node["func"]["skiploopoff"] = True
            elif nm in ("_ru8", "_ru32", "_rvi"):
                node["func"]["skipcff"] = True
                node["func"]["skipcfftree"] = True
                node["func"]["skiploopoff"] = True
            elif nm in ("_vm_deser", "_vm_load"):
                node["_no_hoist"] = True
                node["func"]["skipcff"] = True
        elif t == "AstStatAssign" and node.get("vars") and len(node["vars"]) == 2:
            v0, v1 = node["vars"][0], node["vars"][1]
            if v0.get("type") == "AstExprLocal" and (v0.get("local") or {}).get("name") == "_uv_pool":
                vals = node.get("values") or []
                if len(vals) >= 2 and vals[1].get("type") == "AstExprFunction":
                    vals[1]["skipcff"] = True
                    vals[1]["skipcfftree"] = True
                    vals[1]["skiploopoff"] = True
        elif t == "AstStatLocal" and node.get("vars"):
            vname = node["vars"][0]["name"]
            if vname in ("_sunpack", "_uv_pool"):
                node["_no_hoist"] = True
            elif vname in ("_vm_deser", "_vm_load") and node.get("values"):
                node["_no_hoist"] = True
                fnv = node["values"][0]
                while isinstance(fnv, dict) and fnv.get("type") == "AstExprGroup":
                    fnv = fnv["expr"]
                if isinstance(fnv, dict) and fnv.get("type") == "AstExprFunction":
                    fnv["skipcff"] = True
            elif vname == "_mv_mk_slot":
                node["_stdlib_slot"] = True
            elif vname == "_mv_gsub" or (vname == "_mv_select" and not hideselect):
                node["skiphide"] = True
                node["skipstrenc"] = True
            elif vname == "_mv_outer_b64" and node.get("values"):
                v0 = node["values"][0]
                v0["skipcff"] = True
                v0["skipcfftree"] = True
                v0["skiploopoff"] = True
                v0["skipstrenc"] = True
                v0["skiphide"] = True
                v0["skipnumobf"] = True
                v0["skipinv"] = True
            elif vname in ("_mv_pack", "_mv_unpack", "_mv_lzss", "_mv_chacha20", "_mv_sha256") and node.get("values"):
                v0 = node["values"][0]
                v0["skipcff"] = True
                v0["skipcfftree"] = True
                v0["skiploopoff"] = True
        for v in node.values():
            if isinstance(v, (dict, list)):
                tagvmruntimeast(v, hideselect=hideselect)
    elif isinstance(node, list):
        for it in node:
            if isinstance(it, (dict, list)):
                tagvmruntimeast(it, hideselect=hideselect)


def collectprotodebugnames(p: luauproto, out: list[str]) -> None:
    out.append(p.debugname or "")
    for ch in p.protos:
        collectprotodebugnames(ch, out)


def compilevm(source: str, rng: obfrng, cfg: obfuscationconfig) -> tuple[str, dict[str, Any]]:
    prechecks: list[str] = []
    compilesrc = source
    macrohints = ("MV_", "LPH_", "VM_PROTECT", "--!mv:")
    needpreast = cfg.foldconstants or cfg.deadcodeelimination or (
        cfg.enablemacros and any(h in source for h in macrohints)
    )
    if needpreast:
        preroot, preug = parseluauast(source, cfg.luauastpath)
        if cfg.enablemacros:
            mnames = set(cfg.vmmacronames or ()) | {"MV_ENC_FUNC", "LPH_ENCFUNC"}
            stripnestedmacros(preroot, mnames)
            prechecks, unused, unused = passapplyastmacros(
                preroot, preug, collectprechecks=cfg.vmencryptedloader
            )
        if cfg.foldconstants:
            passconstantfold(preroot)
        if cfg.deadcodeelimination:
            passdce(preroot)
        compilesrc = luauemitter(renamemap={}, bit32spacequirk=False).emitroot(preroot)

    userbcraw = compileluaubinary(
        compilesrc, cfg.luaucompilepath, opt=cfg.vmcompileopt, debug=1 if cfg.vmdebuginfo else 0
    )
    userproto = parseluaubytecode(userbcraw)
    dbgnames: list[str] | None = None
    if cfg.vmdebuginfo:
        dbgnames = []
        collectprotodebugnames(userproto, dbgnames)

    vp = cfg.vmparams
    salt = vp.stringsalt if vp.stringsalt is not None else rng.randbytes(rng.randint(5, 8))
    vpcopy = dataclasses.replace(vp, stringsalt=salt)
    cfgeff = dataclasses.replace(cfg, vmparams=vpcopy)

    rewriteprotostringsandfastcalls(userproto, rng, salt, cfg.vmencryptstrings)

    usedops: set[str] = set()
    usedtags: set[str] = set()
    collectusedopsandtags(userproto, usedops, usedtags)

    s15proto: luauproto | None = None
    if cfg.vmencryptedloader:
        sigma = vp.chachasigma if vp.chachasigma is not None else (rng.u32(), rng.u32(), rng.u32(), rng.u32())
        nonce = vp.chachanonce if vp.chachanonce is not None else rng.randbytes(12)
        chunks = vp.keychunks if vp.keychunks is not None else (
            rng.randbytes(16), rng.randbytes(16), rng.randbytes(16), rng.randbytes(16)
        )
        alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        probename = vp.probename or "".join(rng.choice(alpha) for unused in range(9))
        tracetag = vp.tracetag or "".join(rng.choice(alpha + "0123456789") for unused in range(13))
        vpcopy = dataclasses.replace(
            vpcopy, chachasigma=sigma, chachanonce=nonce, keychunks=chunks,
            probename=probename, tracetag=tracetag,
        )
        cfgeff = dataclasses.replace(cfg, vmparams=vpcopy)
        tmpspec = types.SimpleNamespace(keychunks=chunks, probename=probename, tracetag=tracetag)
        s15src = buildstage15source(tmpspec, cfgeff, prechecks=prechecks)
        s15bcraw = compileluaubinary(s15src, cfg.luaucompilepath, opt=1)
        s15proto = parseluaubytecode(s15bcraw)
        rewriteprotostringsandfastcalls(s15proto, rng, salt, cfg.vmencryptstrings)
        collectusedopsandtags(s15proto, usedops, usedtags)
        usedops.update({"PREPVARARGS", "GETUPVAL", "LOADK", "CALL", "NEWTABLE", "MOVE", "GETVARARGS", "RETURN"})
        if cfg.vmencryptstrings:
            usedops.add("DECRYPT_K")
        usedtags.add("str")

    spec = resolvevmspec(rng, cfgeff, usedops)
    muxhosts = sorted(op for op in usedops if op in muxabops)

    def encfn(p: luauproto) -> list[int]:
        return encodeprotowords(p, spec, rng, cfgeff, muxhosts)

    s2bc = serializemoonveilbytecode(userproto, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
    s2lz = lzsscompress(s2bc)

    manifest: dict[str, Any] = {
        "mode": "LOADER_4UV" if cfg.vmencryptedloader else "DIRECT_VM",
        "compile_type": cfg.compiletype,
        "vm_type": cfg.vmtype,
        "env_lock": cfg.effectiveenvlock() if cfg.vmencryptedloader else None,
        "u8_key": spec.u8key,
        "varint_key": spec.varintkey,
        "u32_key": spec.u32key,
        "string_salt_hex": spec.stringsalt.hex(),
        "upval_layout": spec.upvallayout,
        "const_tags": {k: spec.consttags[k] for k in sorted(usedtags)},
        "op_modes": {k: spec.opmodes[k] for k in ("ABC", "AD", "AE")},
        "k_modes": spec.kmodes,
        "opList_key": spec.metakeys["opList"],
        "active_opcodes": len(usedops),
        "stage2_bc_bytes": len(s2bc),
        "stage2_lzss_bytes": len(s2lz),
        "prechecks_count": len(prechecks),
    }
    if dbgnames is not None:
        manifest["debug_proto_names"] = dbgnames

    b85alpha = shuffled_b85_alphabet(rng)
    if cfg.vmencryptedloader:
        assert s15proto is not None
        s15bc = serializemoonveilbytecode(s15proto, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
        s15lz = lzsscompress(s15bc)
        preimage = spec.keychunks[0] + spec.keychunks[1] + spec.keychunks[2]
        digest = sha256raw(preimage)
        s2ct = chacha20xor(s2lz, spec.chachanonce, digest, spec.chachasigma, counter=0)
        s1proto = buildstage1loaderproto(s15lz, s2ct, spec.chachanonce)
        rewriteprotostringsandfastcalls(s1proto, rng, salt, cfg.vmencryptstrings)
        s1bc = serializemoonveilbytecode(s1proto, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
        outerb64 = b85encode_custom(s1bc, b85alpha)
        manifest.update({
            "chacha_sigma": spec.chachasigma,
            "chacha_nonce_hex": spec.chachanonce.hex(),
            "stage1_5_bc_bytes": len(s15bc),
            "stage1_5_lzss_bytes": len(s15lz),
            "stage1_bc_bytes": len(s1bc),
            "outer_b64_chars": len(outerb64),
        })
    else:
        outerb64 = b85encode_custom(s2lz, b85alpha)
        manifest["outer_b64_chars"] = len(outerb64)

    rtsrc, muxcount = buildvmruntimesource(
        spec, usedops, usedtags, rng, cfgeff, includemkuv=False, debugnames=dbgnames, b85alpha=b85alpha
    )
    manifest["mux_aliases"] = muxcount

    uvval, uvstore, uvidx = spec.upvallayout
    uvtail = f"""
local _mv_mk_slot, _vm_run
local _uv_pool
_uv_pool, _mv_mk_slot = {{[0] = 0}}, function() _uv_pool[0] = _uv_pool[0] + 1 return {{[{uvstore}] = _uv_pool, [{uvidx}] = _uv_pool[0]}} end
_vm_run = _vm_load
"""
    if cfg.vmencryptedloader:
        uvitems = ["[1] = _u1", "[2] = _u2", "[3] = _u3", "[4] = _u4"]
        rng.shuffle(uvitems)
        epiloguelua = uvtail + f"""
return (function()
    local _u1, _u2, _u3, _u4
    _u1 = {{[{uvval}] = _vm_run, [{uvidx}] = {uvval}}}; _u1[{uvstore}] = _u1
    _u2 = {{[{uvval}] = _mv_lzss, [{uvidx}] = {uvval}}}; _u2[{uvstore}] = _u2
    _u3 = {{[{uvval}] = _mv_chacha20, [{uvidx}] = {uvval}}}; _u3[{uvstore}] = _u3
    _u4 = {{[{uvval}] = _mv_sha256, [{uvidx}] = {uvval}}}; _u4[{uvstore}] = _u4
    return _vm_run(_mv_outer_b64(__MV_PAYLOAD__), {{{','.join(uvitems)}}})
end)()(...)
"""
    else:
        epiloguelua = uvtail + """
return (function()
    return _vm_run(_mv_lzss(_mv_outer_b64(__MV_PAYLOAD__)), {})
end)()(...)
"""

    root, ug = parseluauast(rtsrc + epiloguelua, cfg.luauastpath)
    payloadbytes = outerb64.encode("ascii")
    tagvmruntimeast(root)

    def injectpayload(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "AstExprCall" and node.get("args") and len(node["args"]) == 1:
                a0 = node["args"][0]
                if a0.get("type") == "AstExprGlobal" and a0.get("global") == "__MV_PAYLOAD__":
                    pnode = estr(payloadbytes, skipenc=True)
                    pnode["_is_vm_payload"] = True
                    node["args"][0] = pnode
                    node["_str_sugar"] = True
                    return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    injectpayload(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    injectpayload(it)

    injectpayload(root)
    output = runastpipeline(root, ug, rng, cfgeff, vmmode=True)
    return output, manifest


def ismacrocallee(expr: dict[str, Any], macronames: set[str]) -> bool:
    t = expr.get("type")
    if t == "AstExprGlobal":
        return expr.get("global") in macronames
    if t == "AstExprLocal":
        return expr["local"].get("name") in macronames
    return False


def stripnestedmacros(node: Any, macronames: set[str]) -> Any:
    if isinstance(node, dict):
        t = node.get("type")
        if t == "AstExprCall" and not node.get("self") and ismacrocallee(node["func"], macronames):
            args = node.get("args") or []
            if len(args) >= 1 and args[0].get("type") == "AstExprFunction":
                return stripnestedmacros(args[0], macronames)
        if t == "AstStatBlock":
            newbody = []
            for st in node["body"]:
                if (
                    st.get("type") == "AstStatExpr"
                    and st["expr"].get("type") == "AstExprCall"
                    and not st["expr"].get("self")
                    and ismacrocallee(st["expr"]["func"], macronames)
                    and len(st["expr"].get("args") or []) == 0
                ):
                    continue
                newbody.append(stripnestedmacros(st, macronames))
            node["body"] = newbody
            return node
        for k, v in list(node.items()):
            if isinstance(v, dict):
                node[k] = stripnestedmacros(v, macronames)
            elif isinstance(v, list):
                node[k] = [stripnestedmacros(it, macronames) for it in v]
    elif isinstance(node, list):
        return [stripnestedmacros(it, macronames) for it in node]
    return node


def hasmacrodirective(fn: dict[str, Any], macronames: set[str]) -> bool:
    body = fn["body"]["body"]
    found = False
    kept = []
    for st in body:
        if (
            st.get("type") == "AstStatExpr"
            and st["expr"].get("type") == "AstExprCall"
            and not st["expr"].get("self")
            and ismacrocallee(st["expr"]["func"], macronames)
            and len(st["expr"].get("args") or []) == 0
        ):
            found = True
            continue
        kept.append(st)
    if found:
        fn["body"]["body"] = kept
    return found


def funcstatdottedname(nameexpr: dict[str, Any]) -> str:
    t = nameexpr.get("type")
    if t == "AstExprGlobal":
        return nameexpr.get("global", "")
    if t == "AstExprLocal":
        return nameexpr["local"].get("name", "")
    if t == "AstExprIndexName":
        op = nameexpr.get("op", ".")
        return f"{funcstatdottedname(nameexpr['expr'])}{op}{nameexpr['index']}"
    return ""


def collectfreeouteruids(fn: dict[str, Any]) -> list[int]:
    bound: set[int] = set()
    if isinstance(fn.get("self"), dict) and "_uid" in fn["self"]:
        bound.add(fn["self"]["_uid"])
    for a in fn.get("args") or []:
        bound.add(a["_uid"])

    def scandecls(nd: Any) -> None:
        if isinstance(nd, dict):
            t = nd.get("type")
            if t == "AstStatLocal":
                for v in nd["vars"]: bound.add(v["_uid"])
            elif t == "AstStatFor":
                bound.add(nd["var"]["_uid"])
            elif t == "AstStatForIn":
                for v in nd["vars"]: bound.add(v["_uid"])
            elif t == "AstStatLocalFunction":
                bound.add(nd["name"]["_uid"])
            elif t == "AstExprFunction":
                if isinstance(nd.get("self"), dict) and "_uid" in nd["self"]:
                    bound.add(nd["self"]["_uid"])
                for a in nd.get("args") or []:
                    bound.add(a["_uid"])
            for v in nd.values():
                if isinstance(v, (dict, list)):
                    scandecls(v)
        elif isinstance(nd, list):
            for it in nd:
                scandecls(it)

    scandecls(fn["body"])

    free: list[int] = []
    seen: set[int] = set()

    def scanrefs(nd: Any) -> None:
        if isinstance(nd, dict):
            if nd.get("type") == "AstExprLocal":
                u = nd["local"].get("_uid")
                if u is not None and u not in bound and u not in seen:
                    seen.add(u)
                    free.append(u)
                return
            for v in nd.values():
                if isinstance(v, (dict, list)):
                    scanrefs(v)
        elif isinstance(nd, list):
            for it in nd:
                scanrefs(it)

    scanrefs(fn["body"])
    return free


def compilefunctiontoproto(
    fn: dict[str, Any],
    freeuids: list[int],
    compilerpath: str,
    opt: int,
) -> tuple[luauproto, list[int]]:
    rmap: dict[int, str] = {}
    upparams: list[str] = []
    for idx, u in enumerate(freeuids):
        nm = f"__mv_u{idx}"
        rmap[u] = nm
        upparams.append(nm)

    localcounter = 0
    def namelocals(nd: Any) -> None:
        nonlocal localcounter
        if isinstance(nd, dict):
            if nd.get("type") == "AstLocal":
                u = nd.get("_uid")
                if u is not None and u not in rmap:
                    rmap[u] = f"__mv_l{localcounter}"
                    localcounter += 1
                return
            for v in nd.values():
                if isinstance(v, (dict, list)):
                    namelocals(v)
        elif isinstance(nd, list):
            for it in nd:
                namelocals(it)

    if isinstance(fn.get("self"), dict):
        namelocals(fn["self"])
    for a in fn.get("args") or []:
        namelocals(a)
    namelocals(fn["body"])

    emitter = luauemitter(renamemap=rmap, bit32spacequirk=False)
    fnparams: list[str] = []
    if isinstance(fn.get("self"), dict):
        fnparams.append(rmap[fn["self"]["_uid"]])
    for a in fn.get("args") or []:
        fnparams.append(rmap[a["_uid"]])
    if fn.get("vararg"):
        fnparams.append("...")
    bodycode = emitter.emitblock(fn["body"]["body"])
    innersrc = f"function({','.join(fnparams)}) {bodycode} end"

    if not freeuids:
        wrappersrc = f"return {innersrc}\n"
        rootp = parseluaubytecode(compileluaubinary(wrappersrc, compilerpath, opt=opt))
        for ins in rootp.insns:
            if ins.name == "NEWCLOSURE":
                return rootp.protos[ins.ud], []
            if ins.name == "DUPCLOSURE":
                cid = rootp.consts[ins.ud].value
                return rootp.protos[cid], []
        raise RuntimeError("Failed to locate compiled inner closure prototype")

    wrappersrc = f"return function({','.join(upparams)}) return {innersrc} end\n"
    rootp = parseluaubytecode(compileluaubinary(wrappersrc, compilerpath, opt=opt))
    midp: luauproto | None = None
    for ins in rootp.insns:
        if ins.name == "NEWCLOSURE":
            midp = rootp.protos[ins.ud]
            break
        if ins.name == "DUPCLOSURE":
            midp = rootp.protos[rootp.consts[ins.ud].value]
            break
    if midp is None:
        raise RuntimeError("Failed to locate wrapper prototype for selective VM function")

    regtoparam: dict[int, int] = {i: i for i in range(len(freeuids))}
    targetp: luauproto | None = None
    upvaluids: list[int] = []
    insns = midp.insns
    for i, ins in enumerate(insns):
        if ins.name == "MOVE":
            if ins.b in regtoparam:
                regtoparam[ins.a] = regtoparam[ins.b]
            else:
                regtoparam.pop(ins.a, None)
        elif ins.name in ("NEWCLOSURE", "DUPCLOSURE"):
            if ins.name == "NEWCLOSURE":
                targetp = midp.protos[ins.ud]
            else:
                targetp = midp.protos[midp.consts[ins.ud].value]
            for j in range(targetp.nups):
                cap = insns[i + 1 + j]
                assert cap.name == "CAPTURE", f"Expected CAPTURE after {ins.name}, got {cap.name}"
                pidx = regtoparam.get(cap.b)
                if pidx is None:
                    raise RuntimeError(f"Unmapped captured register R{cap.b} in selective VM wrapper")
                upvaluids.append(freeuids[pidx])
            break
    if targetp is None:
        raise RuntimeError("Failed to locate target closure prototype inside selective VM wrapper")
    return targetp, upvaluids


def offsetastuids(node: Any, delta: int) -> None:
    if isinstance(node, dict):
        if node.get("type") == "AstLocal" and "_uid" in node:
            node["_uid"] += delta
            return
        for v in node.values():
            if isinstance(v, (dict, list)):
                offsetastuids(v, delta)
    elif isinstance(node, list):
        for it in node:
            if isinstance(it, (dict, list)):
                offsetastuids(it, delta)


def findtoplocals(stats: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for st in stats:
        t = st.get("type")
        if t == "AstStatLocal":
            for v in st.get("vars") or []:
                found[v["name"]] = v
        elif t == "AstStatLocalFunction":
            found[st["name"]["name"]] = st["name"]
    return found


def compileselectivevm(source: str, rng: obfrng, cfg: obfuscationconfig) -> tuple[str, dict[str, Any]]:
    root, ug = parseluauast(source, cfg.luauastpath)
    prechecks: list[str] = []
    forcedencstr = False
    forcedcff = False
    if cfg.enablemacros:
        prechecks, forcedencstr, forcedcff = passapplyastmacros(root, ug, collectprechecks=cfg.vmencryptedloader)
    if cfg.foldconstants:
        passconstantfold(root)
    if cfg.deadcodeelimination:
        passdce(root)

    macronames = set(cfg.vmmacronames or ())
    targetnames = set(cfg.vmfunctions or ())

    selected: list[dict[str, Any]] = []

    def registerfn(
        fnnode: dict[str, Any],
        label: str,
        enckeybytes: bytes | None = None,
        runtimekeyexpr: dict[str, Any] | None = None,
        lazykeyfn: bool = False,
    ) -> dict[str, Any]:
        stripnestedmacros(fnnode["body"], macronames | {"MV_ENC_FUNC", "LPH_ENCFUNC"})
        freeuids = collectfreeouteruids(fnnode)
        sid = len(selected)
        ph: dict[str, Any] = {"type": "AstExprRaw", "code": f"__MV_SLOT_{sid}__", "_mv_slot_id": sid}
        selected.append({
            "id": sid,
            "label": label,
            "fn": fnnode,
            "free_uids": freeuids,
            "placeholder": ph,
            "enc_key_bytes": enckeybytes,
            "runtime_key_expr": runtimekeyexpr,
            "lazy_key_fn": lazykeyfn,
        })
        return ph

    def discoverexpr(e: dict[str, Any]) -> dict[str, Any]:
        t = e["type"]
        if t == "AstExprCall" and not e.get("self") and ismacrocallee(e["func"], {"MV_ENC_FUNC", "LPH_ENCFUNC"}):
            args = e.get("args") or []
            if len(args) >= 2 and args[0].get("type") == "AstExprFunction" and args[1].get("type") == "AstExprConstantString":
                rawk = args[1]["value"]
                kb = rawk if isinstance(rawk, (bytes, bytearray)) else str(rawk).encode("latin1")
                if len(args) >= 3:
                    rkraw = args[2]
                    islazy = rkraw.get("type") == "AstExprFunction"
                    rkexpr = discoverexpr(rkraw)
                    return registerfn(args[0], f"<enc#{len(selected)}>", bytes(kb), rkexpr, lazykeyfn=islazy)
                return registerfn(args[0], f"<enc#{len(selected)}>", bytes(kb), estr(bytes(kb)), lazykeyfn=False)
        if t == "AstExprCall" and not e.get("self") and ismacrocallee(e["func"], macronames):
            args = e.get("args") or []
            if len(args) in (1, 2, 3) and args[0].get("type") == "AstExprFunction":
                return registerfn(args[0], f"<anon#{len(selected)}>")
        if t == "AstExprFunction":
            if e.get("_mv_directive") == "vm" or hasmacrodirective(e, macronames):
                return registerfn(e, f"<anon#{len(selected)}>")
            discoverblock(e["body"]["body"])
            return e
        if t in ("AstExprGroup", "AstExprUnary", "AstExprTypeAssertion"):
            e["expr"] = discoverexpr(e["expr"])
        elif t == "AstExprBinary":
            e["left"] = discoverexpr(e["left"])
            e["right"] = discoverexpr(e["right"])
        elif t == "AstExprIndexName":
            e["expr"] = discoverexpr(e["expr"])
        elif t == "AstExprIndexExpr":
            e["expr"] = discoverexpr(e["expr"])
            e["index"] = discoverexpr(e["index"])
        elif t == "AstExprCall":
            e["func"] = discoverexpr(e["func"])
            e["args"] = [discoverexpr(a) for a in e.get("args") or []]
        elif t == "AstExprTable":
            for it in e.get("items") or []:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = discoverexpr(it["key"])
                it["value"] = discoverexpr(it["value"])
        elif t == "AstExprIfElse":
            e["condition"] = discoverexpr(e["condition"])
            e["trueExpr"] = discoverexpr(e["trueExpr"])
            e["falseExpr"] = discoverexpr(e["falseExpr"])
        elif t == "AstExprInterpString":
            e["expressions"] = [discoverexpr(x) for x in e.get("expressions") or []]
        return e

    def discoverblock(stats: list[dict[str, Any]]) -> None:
        for idx, st in enumerate(stats):
            t = st["type"]
            if t == "AstStatLocalFunction":
                nm = st["name"]["name"]
                fn = st["func"]
                if nm in targetnames or st.get("_mv_directive") == "vm" or fn.get("_mv_directive") == "vm" or hasmacrodirective(fn, macronames):
                    ph = registerfn(fn, nm)
                    stats[idx] = slocal([st["name"]], [ph], fromlocalfn=True)
                else:
                    discoverblock(fn["body"]["body"])
            elif t == "AstStatFunction":
                dotted = funcstatdottedname(st["name"])
                short = dotted.split(":")[-1].split(".")[-1]
                fn = st["func"]
                if dotted in targetnames or short in targetnames or st.get("_mv_directive") == "vm" or fn.get("_mv_directive") == "vm" or hasmacrodirective(fn, macronames):
                    ph = registerfn(fn, dotted or f"<fn#{len(selected)}>")
                    lhs = st["name"]
                    if lhs.get("type") == "AstExprIndexName" and lhs.get("op") == ":":
                        lhs = eidxname(discoverexpr(lhs["expr"]), lhs["index"])
                    else:
                        lhs = discoverexpr(lhs)
                    stats[idx] = sassign([lhs], [ph])
                else:
                    discoverblock(fn["body"]["body"])
            elif t == "AstStatLocal":
                st["values"] = [discoverexpr(v) for v in st.get("values") or []]
            elif t == "AstStatAssign":
                st["vars"] = [discoverexpr(v) for v in st["vars"]]
                st["values"] = [discoverexpr(v) for v in st["values"]]
            elif t == "AstStatCompoundAssign":
                st["var"] = discoverexpr(st["var"])
                st["value"] = discoverexpr(st["value"])
            elif t == "AstStatExpr":
                st["expr"] = discoverexpr(st["expr"])
            elif t == "AstStatReturn":
                st["list"] = [discoverexpr(v) for v in st.get("list") or []]
            elif t == "AstStatIf":
                st["condition"] = discoverexpr(st["condition"])
                discoverblock(st["thenbody"]["body"])
                eb = st.get("elsebody")
                while eb is not None:
                    if eb["type"] == "AstStatIf":
                        eb["condition"] = discoverexpr(eb["condition"])
                        discoverblock(eb["thenbody"]["body"])
                        eb = eb.get("elsebody")
                    else:
                        discoverblock(eb["body"])
                        eb = None
            elif t in ("AstStatWhile", "AstStatRepeat"):
                st["condition"] = discoverexpr(st["condition"])
                discoverblock(st["body"]["body"])
            elif t == "AstStatFor":
                st["from"] = discoverexpr(st["from"])
                st["to"] = discoverexpr(st["to"])
                if st.get("step") is not None:
                    st["step"] = discoverexpr(st["step"])
                discoverblock(st["body"]["body"])
            elif t == "AstStatForIn":
                st["values"] = [discoverexpr(v) for v in st["values"]]
                discoverblock(st["body"]["body"])
            elif t == "AstStatBlock":
                discoverblock(st["body"])

    discoverblock(root["body"])

    if not selected:
        out = runastpipeline(
            root, ug, rng, cfg, vmmode=False,
            macrosalreadyapplied=True, forcedencstr=forcedencstr, forcedcff=forcedcff,
        )
        return out, {
            "mode": "SELECTIVE_VM_NONE",
            "selective_vm_count": 0,
            "selective_functions": [],
            "output_bytes": len(out.encode("utf-8")),
        }

    vp = cfg.vmparams
    salt = vp.stringsalt if vp.stringsalt is not None else rng.randbytes(rng.randint(5, 8))
    vpcopy = dataclasses.replace(vp, stringsalt=salt)
    cfgeff = dataclasses.replace(cfg, vmparams=vpcopy)

    usedops: set[str] = set()
    usedtags: set[str] = set()
    allcaptureduids: set[int] = set()

    for entry in selected:
        proto, uvuids = compilefunctiontoproto(
            entry["fn"], entry["free_uids"], cfg.luaucompilepath, cfg.vmcompileopt
        )
        rewriteprotostringsandfastcalls(proto, rng, salt, cfg.vmencryptstrings)
        collectusedopsandtags(proto, usedops, usedtags)
        entry["proto"] = proto
        entry["upval_uids"] = uvuids
        allcaptureduids.update(uvuids)

    plainentries = [e for e in selected if e["enc_key_bytes"] is None]
    keyedentries = [e for e in selected if e["enc_key_bytes"] is not None]
    haskeyed = bool(keyedentries)
    usebundle = bool(cfg.vmselectivebundle) and len(plainentries) > 1
    if usebundle:
        usedops.add("RETURN")

    s15proto: luauproto | None = None
    if cfg.vmencryptedloader or haskeyed:
        sigma = vp.chachasigma if vp.chachasigma is not None else (rng.u32(), rng.u32(), rng.u32(), rng.u32())
        nonce = vp.chachanonce if vp.chachanonce is not None else rng.randbytes(12)
        vpcopy = dataclasses.replace(vpcopy, chachasigma=sigma, chachanonce=nonce)
        cfgeff = dataclasses.replace(cfg, vmparams=vpcopy)
    if cfg.vmencryptedloader:
        chunks = vp.keychunks if vp.keychunks is not None else (
            rng.randbytes(16), rng.randbytes(16), rng.randbytes(16), rng.randbytes(16)
        )
        alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        probename = vp.probename or "".join(rng.choice(alpha) for unused in range(9))
        tracetag = vp.tracetag or "".join(rng.choice(alpha + "0123456789") for unused in range(13))
        vpcopy = dataclasses.replace(
            vpcopy, keychunks=chunks, probename=probename, tracetag=tracetag,
        )
        cfgeff = dataclasses.replace(cfg, vmparams=vpcopy)
        tmpspec = types.SimpleNamespace(keychunks=chunks, probename=probename, tracetag=tracetag)
        s15src = buildstage15source(tmpspec, cfgeff, prechecks=prechecks)
        s15proto = parseluaubytecode(compileluaubinary(s15src, cfg.luaucompilepath, opt=1))
        rewriteprotostringsandfastcalls(s15proto, rng, salt, cfg.vmencryptstrings)
        collectusedopsandtags(s15proto, usedops, usedtags)
        usedops.update({"GETUPVAL", "LOADK", "CALL", "NEWTABLE", "MOVE", "RETURN"})
        if cfg.vmencryptstrings:
            usedops.add("DECRYPT_K")
        usedtags.add("str")

    spec = resolvevmspec(rng, cfgeff, usedops)
    muxhosts = sorted(op for op in usedops if op in muxabops)

    def encfn(p: luauproto) -> list[int]:
        return encodeprotowords(p, spec, rng, cfgeff, muxhosts)

    s15lz: bytes | None = None
    digest: bytes | None = None
    if cfg.vmencryptedloader:
        assert s15proto is not None
        s15bc = serializemoonveilbytecode(s15proto, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
        s15lz = lzsscompress(s15bc)
        digest = sha256raw(spec.keychunks[0] + spec.keychunks[1] + spec.keychunks[2])

    b85alpha = shuffled_b85_alphabet(rng)
    fnmanifests: list[dict[str, Any]] = []
    bundleb64bytes: bytes | None = None
    bundlemeta: dict[str, Any] = {}
    if usebundle:
        bundleproto = luauproto(
            maxstack=2, numparams=0, nups=0, isvararg=0,
            sizecode=1,
            insns=[luauinsn(0, 22, "RETURN", "ABC", "NONE", a=0, b=1)],
            consts=[],
            protos=[e["proto"] for e in plainentries],
        )
        bundlebc = serializemoonveilbytecode(bundleproto, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
        bundlelz = lzsscompress(bundlebc)
        if cfg.vmencryptedloader:
            assert s15lz is not None and digest is not None
            ct = chacha20xor(bundlelz, spec.chachanonce, digest, spec.chachasigma, counter=0)
            s1p = buildstage1rawbcloaderproto(s15lz, ct, spec.chachanonce)
            rewriteprotostringsandfastcalls(s1p, rng, salt, cfg.vmencryptstrings)
            s1bc = serializemoonveilbytecode(s1p, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
            b64str = b85encode_custom(s1bc, b85alpha)
            bundlemeta.update({
                "bundle_bc_bytes": len(bundlebc),
                "bundle_lzss_bytes": len(bundlelz),
                "stage1_bc_bytes": len(s1bc),
                "outer_b64_chars": len(b64str),
            })
        else:
            b64str = b85encode_custom(bundlelz, b85alpha)
            bundlemeta.update({
                "bundle_bc_bytes": len(bundlebc),
                "bundle_lzss_bytes": len(bundlelz),
                "outer_b64_chars": len(b64str),
            })
        bundleb64bytes = b64str.encode("ascii")
        for slotidx, entry in enumerate(plainentries, start=1):
            entry["bundle_slot"] = slotidx
            fnmanifests.append({
                "id": entry["id"],
                "slot": slotidx,
                "label": entry["label"],
                "upvalues": len(entry["upval_uids"]),
            })
    else:
        for entry in plainentries:
            bc = serializemoonveilbytecode(entry["proto"], encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
            lz = lzsscompress(bc)
            if cfg.vmencryptedloader:
                assert s15lz is not None and digest is not None
                fnnonce = spec.chachanonce if entry["id"] == 0 else rng.randbytes(12)
                ct = chacha20xor(lz, fnnonce, digest, spec.chachasigma, counter=0)
                s1p = buildstage1closureloaderproto(s15lz, ct, fnnonce)
                rewriteprotostringsandfastcalls(s1p, rng, salt, cfg.vmencryptstrings)
                s1bc = serializemoonveilbytecode(s1p, encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
                b64str = b85encode_custom(s1bc, b85alpha)
                fnmanifests.append({
                    "id": entry["id"], "label": entry["label"],
                    "upvalues": len(entry["upval_uids"]),
                    "bc_bytes": len(bc), "lzss_bytes": len(lz),
                    "stage1_bc_bytes": len(s1bc), "b64_chars": len(b64str),
                })
            else:
                b64str = b85encode_custom(lz, b85alpha)
                fnmanifests.append({
                    "id": entry["id"], "label": entry["label"],
                    "upvalues": len(entry["upval_uids"]),
                    "bc_bytes": len(bc), "lzss_bytes": len(lz),
                    "b64_chars": len(b64str),
                })
            entry["b64_bytes"] = b64str.encode("ascii")
        if len(plainentries) == 1 and not keyedentries:
            bundlemeta["outer_b64_chars"] = fnmanifests[0]["b64_chars"]

    for entry in keyedentries:
        bc = serializemoonveilbytecode(entry["proto"], encfn, spec.u8key, spec.varintkey, spec.u32key, spec.consttags)
        lz = lzsscompress(bc)
        knonce = rng.randbytes(12)
        kdigest = sha256raw(entry["enc_key_bytes"])
        kct = chacha20xor(lz, knonce, kdigest, spec.chachasigma, counter=0)
        b64str = b85encode_custom(kct, b85alpha)
        entry["b64_bytes"] = b64str.encode("ascii")
        entry["keyed_nonce"] = knonce
        fnmanifests.append({
            "id": entry["id"], "label": entry["label"], "keyed_enc": True,
            "upvalues": len(entry["upval_uids"]),
            "bc_bytes": len(bc), "lzss_bytes": len(lz), "b64_chars": len(b64str),
        })

    needmkuv = bool(allcaptureduids) or cfg.vmencryptedloader
    rtsrc, muxcount = buildvmruntimesource(
        spec, usedops, usedtags, rng, cfgeff,
        includemkuv=needmkuv, includebundle=usebundle, includekeyedloader=haskeyed, b85alpha=b85alpha,
    )
    rtroot, rtug = parseluauast(rtsrc, cfg.luauastpath)
    uidoffset = ug.n + 16
    offsetastuids(rtroot, uidoffset)
    ug.n = uidoffset + rtug.n + 16
    tagvmruntimeast(rtroot, hideselect=True)
    for st in rtroot["body"]:
        st["vmruntimestat"] = True

    rtlocs = findtoplocals(rtroot["body"])
    locb64 = rtlocs["_mv_outer_b64"]
    loclzss = rtlocs["_mv_lzss"]
    locvmload = rtlocs["_vm_load"]
    locmkuv = rtlocs.get("_mv_mk_uv")
    locloadenc = rtlocs.get("_mv_load_enc")
    locloadencbc = rtlocs.get("_mv_load_enc_bc")
    locloadkeyed = rtlocs.get("_mv_load_keyed")

    locbundlefn: dict[str, Any] | None = None
    if usebundle:
        assert bundleb64bytes is not None
        locbundlefn = ug.makelocal("_mv_bf")
        b64call = ecall(eloc(locb64), [estr(bundleb64bytes, skipenc=True)], strsugar=True)
        if cfg.vmencryptedloader:
            assert locloadencbc is not None
            bcexpr = ecall(eloc(locloadencbc), [b64call])
        else:
            bcexpr = ecall(eloc(loclzss), [b64call])
        bundleinit = slocal(
            [locbundlefn],
            [ecall(eloc(locvmload), [bcexpr, enil(), {"type": "AstExprConstantBool", "value": True}])],
            vmruntimestat=True,
        )
        rtroot["body"].append(bundleinit)

    uvval = spec.upvallayout[0]

    uidtocellloc: dict[int, dict[str, Any]] = {}
    def recordouterlocals(nd: Any) -> None:
        if isinstance(nd, dict):
            if nd.get("type") == "AstLocal":
                u = nd.get("_uid")
                if u in allcaptureduids and u not in uidtocellloc:
                    uidtocellloc[u] = nd
                return
            for v in nd.values():
                if isinstance(v, (dict, list)):
                    recordouterlocals(v)
        elif isinstance(nd, list):
            for it in nd:
                recordouterlocals(it)
    recordouterlocals(root)

    def makemkuvcall(valexpr: dict[str, Any]) -> dict[str, Any]:
        assert locmkuv is not None
        return ecall(eloc(locmkuv), [valexpr])

    def buildloaderexpr(sid: int, loopboxmap: dict[int, dict[str, Any]]) -> dict[str, Any]:
        entry = selected[sid]
        uvitems = []
        for idx, u in enumerate(entry["upval_uids"], start=1):
            cellloc = loopboxmap.get(u, uidtocellloc[u])
            uvitems.append({"kind": "general", "key": enum(idx, skipobf=True), "value": eloc(cellloc)})
        rng.shuffle(uvitems)
        uvtbl = etable(uvitems)
        if entry["enc_key_bytes"] is not None:
            assert locloadkeyed is not None
            ctcall = ecall(eloc(locb64), [estr(entry["b64_bytes"], skipenc=True)], strsugar=True)
            noncenode = estr(entry["keyed_nonce"], skipenc=True)
            rk = boxexpr(entry["runtime_key_expr"], loopboxmap)
            if entry["lazy_key_fn"]:
                kcall = ecall({"type": "AstExprGlobal", "global": "tostring"}, [ecall(rk, [])])
                loadcall = ecall(eloc(locloadkeyed), [ctcall, noncenode, kcall, uvtbl])
                return efn([], [sreturn([ecall(loadcall, [{"type": "AstExprVarargs"}])])], vararg=True, skipcff=True)
            kval = ecall({"type": "AstExprGlobal", "global": "tostring"}, [rk])
            return ecall(eloc(locloadkeyed), [ctcall, noncenode, kval, uvtbl])
        if usebundle:
            assert locbundlefn is not None
            return ecall(eloc(locbundlefn), [enum(entry["bundle_slot"], skipobf=True), uvtbl])
        b64call = ecall(eloc(locb64), [estr(entry["b64_bytes"], skipenc=True)], strsugar=True)
        if cfg.vmencryptedloader:
            assert locloadenc is not None
            return ecall(eloc(locloadenc), [b64call, uvtbl])
        return ecall(eloc(locvmload), [ecall(eloc(loclzss), [b64call]), uvtbl])

    def boxexpr(e: dict[str, Any], lbm: dict[int, dict[str, Any]]) -> dict[str, Any]:
        if "_mv_slot_id" in e:
            return buildloaderexpr(e["_mv_slot_id"], lbm)
        t = e["type"]
        if t == "AstExprLocal":
            u = e["local"].get("_uid")
            if u in allcaptureduids:
                cell = lbm.get(u, uidtocellloc[u])
                return eidx(eloc(cell), enum(uvval, skipobf=True))
            return e
        if t == "AstExprFunction":
            boxfn(e, lbm)
            return e
        if t in ("AstExprGroup", "AstExprUnary", "AstExprTypeAssertion"):
            e["expr"] = boxexpr(e["expr"], lbm)
        elif t == "AstExprBinary":
            e["left"] = boxexpr(e["left"], lbm)
            e["right"] = boxexpr(e["right"], lbm)
        elif t == "AstExprIndexName":
            e["expr"] = boxexpr(e["expr"], lbm)
        elif t == "AstExprIndexExpr":
            e["expr"] = boxexpr(e["expr"], lbm)
            e["index"] = boxexpr(e["index"], lbm)
        elif t == "AstExprCall":
            e["func"] = boxexpr(e["func"], lbm)
            e["args"] = [boxexpr(a, lbm) for a in e.get("args") or []]
        elif t == "AstExprTable":
            for it in e.get("items") or []:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = boxexpr(it["key"], lbm)
                it["value"] = boxexpr(it["value"], lbm)
        elif t == "AstExprIfElse":
            e["condition"] = boxexpr(e["condition"], lbm)
            e["trueExpr"] = boxexpr(e["trueExpr"], lbm)
            e["falseExpr"] = boxexpr(e["falseExpr"], lbm)
        elif t == "AstExprInterpString":
            e["expressions"] = [boxexpr(x, lbm) for x in e.get("expressions") or []]
        return e

    def boxfn(fn: dict[str, Any], lbm: dict[str, Any]) -> None:
        paraminits: list[dict[str, Any]] = []
        sublbm = dict(lbm)
        if isinstance(fn.get("self"), dict) and fn["self"]["_uid"] in allcaptureduids:
            sl = fn["self"]
            cell = ug.makelocal("_mv_uv_self")
            sublbm[sl["_uid"]] = cell
            paraminits.append(slocal([cell], [makemkuvcall(eloc(sl))]))
        for a in fn.get("args") or []:
            if a["_uid"] in allcaptureduids:
                paraminits.append(sassign([eloc(a)], [makemkuvcall(eloc(a))]))
        fn["body"]["body"] = paraminits + boxblock(fn["body"]["body"], sublbm)

    def boxblock(stats: list[dict[str, Any]], lbm: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for st in stats:
            t = st["type"]
            if t == "AstStatLocal":
                vs = st["vars"]
                vals = st.get("values") or []
                if st.get("fromlocalfn") and len(vs) == 1 and vs[0]["_uid"] in allcaptureduids:
                    v = vs[0]
                    out.append(slocal([v], [makemkuvcall(enil())]))
                    out.append(sassign([eidx(eloc(v), enum(uvval, skipobf=True))], [boxexpr(vals[0], lbm)]))
                elif any(v["_uid"] in allcaptureduids for v in vs):
                    rwvals = [boxexpr(x, lbm) for x in vals]
                    if len(vs) == 1:
                        init = rwvals[0] if rwvals else enil()
                        out.append(slocal([vs[0]], [makemkuvcall(init)]))
                    else:
                        tmps = [ug.makelocal("_mv_bt") for unused in vs]
                        out.append(slocal(tmps, rwvals))
                        wrapped = [
                            makemkuvcall(eloc(tv)) if v["_uid"] in allcaptureduids else eloc(tv)
                            for v, tv in zip(vs, tmps)
                        ]
                        out.append(slocal(vs, wrapped))
                else:
                    st["values"] = [boxexpr(x, lbm) for x in vals]
                    out.append(st)
            elif t == "AstStatLocalFunction":
                boxfn(st["func"], lbm)
                if st["name"]["_uid"] in allcaptureduids:
                    v = st["name"]
                    out.append(slocal([v], [makemkuvcall(enil())]))
                    out.append(sassign([eidx(eloc(v), enum(uvval, skipobf=True))], [st["func"]]))
                else:
                    out.append(st)
            elif t == "AstStatFunction":
                st["name"] = boxexpr(st["name"], lbm)
                boxfn(st["func"], lbm)
                out.append(st)
            elif t == "AstStatAssign":
                st["vars"] = [boxexpr(x, lbm) for x in st["vars"]]
                st["values"] = [boxexpr(x, lbm) for x in st["values"]]
                out.append(st)
            elif t == "AstStatCompoundAssign":
                st["var"] = boxexpr(st["var"], lbm)
                st["value"] = boxexpr(st["value"], lbm)
                out.append(st)
            elif t == "AstStatExpr":
                st["expr"] = boxexpr(st["expr"], lbm)
                out.append(st)
            elif t == "AstStatReturn":
                st["list"] = [boxexpr(x, lbm) for x in st.get("list") or []]
                out.append(st)
            elif t == "AstStatIf":
                cur: dict[str, Any] | None = st
                while cur is not None and cur["type"] == "AstStatIf":
                    cur["condition"] = boxexpr(cur["condition"], lbm)
                    cur["thenbody"]["body"] = boxblock(cur["thenbody"]["body"], lbm)
                    eb = cur.get("elsebody")
                    if eb is None:
                        cur = None
                    elif eb["type"] == "AstStatIf":
                        cur = eb
                    else:
                        eb["body"] = boxblock(eb["body"], lbm)
                        cur = None
                out.append(st)
            elif t in ("AstStatWhile", "AstStatRepeat"):
                st["condition"] = boxexpr(st["condition"], lbm)
                st["body"]["body"] = boxblock(st["body"]["body"], lbm)
                out.append(st)
            elif t == "AstStatFor":
                st["from"] = boxexpr(st["from"], lbm)
                st["to"] = boxexpr(st["to"], lbm)
                if st.get("step") is not None:
                    st["step"] = boxexpr(st["step"], lbm)
                lv = st["var"]
                if lv["_uid"] in allcaptureduids:
                    cell = ug.makelocal("_mv_uv_fi")
                    sublbm = dict(lbm)
                    sublbm[lv["_uid"]] = cell
                    st["body"]["body"] = [slocal([cell], [makemkuvcall(eloc(lv))])] + boxblock(st["body"]["body"], sublbm)
                else:
                    st["body"]["body"] = boxblock(st["body"]["body"], lbm)
                out.append(st)
            elif t == "AstStatForIn":
                st["values"] = [boxexpr(x, lbm) for x in st["values"]]
                sublbm = dict(lbm)
                inits = []
                for lv in st["vars"]:
                    if lv["_uid"] in allcaptureduids:
                        cell = ug.makelocal("_mv_uv_gi")
                        sublbm[lv["_uid"]] = cell
                        inits.append(slocal([cell], [makemkuvcall(eloc(lv))]))
                st["body"]["body"] = inits + boxblock(st["body"]["body"], sublbm)
                out.append(st)
            elif t == "AstStatBlock":
                st["body"] = boxblock(st["body"], lbm)
                out.append(st)
            else:
                out.append(st)
        return out

    root["body"] = rtroot["body"] + boxblock(root["body"], {})
    output = runastpipeline(
        root, ug, rng, cfgeff, vmmode=False, selectivevm=True,
        macrosalreadyapplied=True, forcedencstr=forcedencstr, forcedcff=forcedcff,
    )

    manifest: dict[str, Any] = {
        "mode": "SELECTIVE_LOADER_4UV" if cfg.vmencryptedloader else "SELECTIVE_DIRECT_VM",
        "compile_type": cfg.compiletype,
        "vm_type": cfg.vmtype,
        "env_lock": cfg.effectiveenvlock() if cfg.vmencryptedloader else None,
        "bundled": usebundle,
        "selective_vm_count": len(selected),
        "keyed_enc_count": len(keyedentries),
        "prechecks_count": len(prechecks),
        "selective_functions": fnmanifests,
        **bundlemeta,
        "u8_key": spec.u8key,
        "varint_key": spec.varintkey,
        "u32_key": spec.u32key,
        "string_salt_hex": spec.stringsalt.hex(),
        "upval_layout": spec.upvallayout,
        "const_tags": {k: spec.consttags[k] for k in sorted(usedtags)},
        "op_modes": {k: spec.opmodes[k] for k in ("ABC", "AD", "AE")},
        "opList_key": spec.metakeys["opList"],
        "active_opcodes": len(usedops),
        "mux_aliases": muxcount,
        "output_bytes": len(output.encode("utf-8")),
    }
    if cfg.vmencryptedloader:
        manifest["chacha_sigma"] = spec.chachasigma
    return output, manifest
