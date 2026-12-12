import copy
import json
import math
import os
import re
import subprocess
import tempfile
from typing import Any

from .config import obfuscationconfig
from .crypto import B85_BASE_ALPHABET, b64encode, b85encode_custom, shuffled_b85_alphabet, xorkeylength, xorrepeat
from .lzss import lzsscompress
from .prng import obfrng
from .renamer import generateidentpool
from .serializer import luauemitter, formatluanumber


class uidgen:
    def __init__(self, start: int = 1):
        self.n = start

    def next(self) -> int:
        v = self.n
        self.n += 1
        return v

    def makelocal(self, name: str) -> dict[str, Any]:
        return {"type": "AstLocal", "name": name, "_uid": self.next()}


def enil() -> dict[str, Any]:
    return {"type": "AstExprConstantNil"}

def ebool(v: bool) -> dict[str, Any]:
    return {"type": "AstExprConstantBool", "value": bool(v)}

def enum(v: int | float, skipobf: bool = False, raw: str | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstExprConstantNumber", "value": v}
    if skipobf:
        d["skipnumobf"] = True
    if raw is not None:
        d["_raw_num"] = raw
    return d

def estr(b: bytes | str, skipenc: bool = False) -> dict[str, Any]:
    if isinstance(b, str):
        b = b.encode("utf-8")
    d: dict[str, Any] = {"type": "AstExprConstantString", "value": b}
    if skipenc:
        d["skipstrenc"] = True
    return d

def eloc(loc: dict[str, Any]) -> dict[str, Any]:
    return {"type": "AstExprLocal", "local": loc}

def eglob(name: str, skiphide: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstExprGlobal", "global": name}
    if skiphide:
        d["skiphide"] = True
    return d

def evararg() -> dict[str, Any]:
    return {"type": "AstExprVarargs"}

def egrp(expr: dict[str, Any]) -> dict[str, Any]:
    return {"type": "AstExprGroup", "expr": expr}

def eun(op: str, expr: dict[str, Any], forceparen: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstExprUnary", "op": op, "expr": expr}
    if forceparen:
        d["_force_paren"] = True
    return d

def ebin(op: str, left: dict[str, Any], right: dict[str, Any], skipnum: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstExprBinary", "op": op, "left": left, "right": right}
    if skipnum:
        d["skipnumobf"] = True
    return d

def eidxname(expr: dict[str, Any], index: str, skiphide: bool = False, nospacedot: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstExprIndexName", "expr": expr, "index": index, "op": "."}
    if skiphide:
        d["skiphide"] = True
    if nospacedot:
        d["_no_space_dot"] = True
    return d

def eidx(expr: dict[str, Any], index: dict[str, Any]) -> dict[str, Any]:
    return {"type": "AstExprIndexExpr", "expr": expr, "index": index}

def ecall(func: dict[str, Any], args: list[dict[str, Any]], selfcall: bool = False, strsugar: bool = False, skipnum: bool = False) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstExprCall", "func": func, "args": args, "self": selfcall}
    if strsugar:
        d["_str_sugar"] = True
    if skipnum:
        d["skipnumobf"] = True
    return d

def etable(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {"type": "AstExprTable", "items": items}

def efn(args: list[dict[str, Any]], body: list[dict[str, Any]], vararg: bool = False, **flags) -> dict[str, Any]:
    d: dict[str, Any] = {
        "type": "AstExprFunction",
        "args": args,
        "vararg": vararg,
        "body": sblock(body),
    }
    d.update(flags)
    return d

def sblock(body: list[dict[str, Any]]) -> dict[str, Any]:
    return {"type": "AstStatBlock", "body": body}


def sexpr(expr: dict[str, Any]) -> dict[str, Any]:
    return {"type": "AstStatExpr", "expr": expr}

def slocal(varlist: list[dict[str, Any]], values: list[dict[str, Any]] | None = None, **flags) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstStatLocal", "vars": varlist, "values": values or []}
    d.update(flags)
    return d

def sassign(varlist: list[dict[str, Any]], values: list[dict[str, Any]], **flags) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "AstStatAssign", "vars": varlist, "values": values}
    d.update(flags)
    return d

def sreturn(lst: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"type": "AstStatReturn", "list": lst or []}

def sif(cond: dict[str, Any], thenbody: list[dict[str, Any]], elsebody: Any | None = None, **flags) -> dict[str, Any]:
    eb = None
    if elsebody is not None:
        if isinstance(elsebody, list):
            eb = sblock(elsebody)
        else:
            eb = elsebody
    d: dict[str, Any] = {
        "type": "AstStatIf",
        "condition": cond,
        "thenbody": sblock(thenbody),
        "elsebody": eb,
    }
    d.update(flags)
    return d

def swhile(cond: dict[str, Any], body: list[dict[str, Any]]) -> dict[str, Any]:
    return {"type": "AstStatWhile", "condition": cond, "body": sblock(body)}

def srepeat(body: list[dict[str, Any]], cond: dict[str, Any]) -> dict[str, Any]:
    return {"type": "AstStatRepeat", "body": sblock(body), "condition": cond}

def sfor(var: dict[str, Any], frm: dict[str, Any], to: dict[str, Any], body: list[dict[str, Any]], step: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"type": "AstStatFor", "var": var, "from": frm, "to": to, "step": step, "body": sblock(body)}

def scontinue() -> dict[str, Any]:
    return {"type": "AstStatContinue"}

def sbreak() -> dict[str, Any]:
    return {"type": "AstStatBreak"}

def slocalfn(name: dict[str, Any], fn: dict[str, Any]) -> dict[str, Any]:
    return {"type": "AstStatLocalFunction", "name": name, "func": fn}


def rewritelua53bitwiseexpr(exprsrc: str) -> str:
    toks: list[tuple[str, str]] = []
    i = 0
    n = len(exprsrc)
    while i < n:
        ch = exprsrc[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if exprsrc[i:i + 2] in ("<<", ">>", "//", "==", "~=", "<=", ">=", ".."):
            toks.append(("OP", exprsrc[i:i + 2]))
            i += 2
            continue
        if ch in "+-*/%^&|~()":
            toks.append(("OP", ch))
            i += 1
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and exprsrc[i + 1].isdigit()):
            j = i
            if exprsrc[i:i + 2].lower() in ("0x", "0b"):
                j += 2
                while j < n and (exprsrc[j].isalnum() or exprsrc[j] == "_"):
                    j += 1
            else:
                while j < n and (exprsrc[j].isdigit() or exprsrc[j] in "._"):
                    j += 1
                if j < n and exprsrc[j] in "eE":
                    j += 1
                    if j < n and exprsrc[j] in "+-":
                        j += 1
                    while j < n and exprsrc[j].isdigit():
                        j += 1
            toks.append(("ATOM", exprsrc[i:j]))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (exprsrc[j].isalnum() or exprsrc[j] == "_"):
                j += 1
            toks.append(("ATOM", exprsrc[i:j]))
            i = j
            continue
        return exprsrc

    if not toks:
        return exprsrc
    if not any(k == "OP" and v in ("&", "|", "~", "<<", ">>") for k, v in toks):
        return exprsrc

    pos = [0]

    def peek() -> tuple[str, str] | None:
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take() -> tuple[str, str]:
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def pbor() -> str:
        l = pbxor()
        while peek() == ("OP", "|"):
            take()
            l = f"__mv_bor({l},{pbxor()})"
        return l

    def pbxor() -> str:
        l = pband()
        while peek() == ("OP", "~"):
            take()
            l = f"__mv_bxor({l},{pband()})"
        return l

    def pband() -> str:
        l = pshift()
        while peek() == ("OP", "&"):
            take()
            l = f"__mv_band({l},{pshift()})"
        return l

    def pshift() -> str:
        l = padd()
        while peek() in (("OP", "<<"), ("OP", ">>")):
            op = take()[1]
            fn = "__mv_shl" if op == "<<" else "__mv_shr"
            l = f"{fn}({l},{padd()})"
        return l

    def padd() -> str:
        l = pmul()
        while peek() in (("OP", "+"), ("OP", "-")):
            op = take()[1]
            l = f"({l}{op}{pmul()})"
        return l

    def pmul() -> str:
        l = punary()
        while peek() in (("OP", "*"), ("OP", "/"), ("OP", "//"), ("OP", "%")):
            op = take()[1]
            l = f"({l}{op}{punary()})"
        return l

    def punary() -> str:
        pk = peek()
        if pk == ("OP", "~"):
            take()
            return f"__mv_bnot({punary()})"
        if pk == ("OP", "-"):
            take()
            return f"(-({punary()}))"
        return ppow()

    def ppow() -> str:
        l = pprim()
        if peek() == ("OP", "^"):
            take()
            return f"({l}^{punary()})"
        return l

    def pprim() -> str:
        pk = peek()
        if pk is None:
            raise ValueError("unexpected eof")
        if pk == ("OP", "("):
            take()
            inner = pbor()
            if peek() != ("OP", ")"):
                raise ValueError("missing )")
            take()
            return f"({inner})"
        if pk[0] == "ATOM":
            return take()[1]
        raise ValueError(f"unexpected token {pk}")

    try:
        out = pbor()
        if pos[0] != len(toks):
            return exprsrc
    except ValueError:
        return exprsrc
    nlcount = exprsrc.count("\n")
    return out + ("\n" * nlcount)


def preprocessmvrewritesource(source: str) -> str:
    if "MV_REWRITE" not in source and "LPH_REWRITE" not in source:
        return source
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if source[i:i + 2] == "--":
            if source[i + 2:i + 4] == "[[":
                end = source.find("]]", i + 4)
                j = (end + 2) if end != -1 else n
            else:
                end = source.find("\n", i + 2)
                j = (end + 1) if end != -1 else n
            out.append(source[i:j])
            i = j
            continue
        if ch in ("'", '"', "`"):
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == ch:
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == "[" and i + 1 < n and source[i + 1] in ("[", "="):
            k = i + 1
            while k < n and source[k] == "=":
                k += 1
            if k < n and source[k] == "[":
                closing = "]" + ("=" * (k - i - 1)) + "]"
                end = source.find(closing, k + 1)
                j = (end + len(closing)) if end != -1 else n
                out.append(source[i:j])
                i = j
                continue
        if (source.startswith("MV_REWRITE", i) or source.startswith("LPH_REWRITE", i)):
            mname = "MV_REWRITE" if source.startswith("MV_REWRITE", i) else "LPH_REWRITE"
            prevok = (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
            k = i + len(mname)
            while k < n and source[k] in " \t":
                k += 1
            if prevok and k < n and source[k] == "(":
                depth = 0
                p = k + 1
                while p < n:
                    pc = source[p]
                    if pc in ("'", '"'):
                        p += 1
                        while p < n and source[p] != pc:
                            p += 2 if source[p] == "\\" else 1
                        p += 1
                        continue
                    if pc == "(":
                        depth += 1
                    elif pc == ")":
                        if depth == 0:
                            break
                        depth -= 1
                    elif pc == "," and depth == 0:
                        break
                    p += 1
                arg0 = source[k + 1:p]
                out.append(source[i:k + 1])
                out.append(rewritelua53bitwiseexpr(arg0))
                i = p
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def parseluauast(source: str, luauastpath: str = "/tmp/luau_bin/luau-ast") -> tuple[dict[str, Any], uidgen]:
    cleaned = source.lstrip("\ufeff") if isinstance(source, str) else source
    srcin = preprocessmvrewritesource(cleaned) if isinstance(cleaned, str) else cleaned
    with tempfile.NamedTemporaryFile("wb", suffix=".luau", delete=False) as tf:
        tf.write(srcin.encode("utf-8") if isinstance(srcin, str) else srcin)
        tmp = tf.name
    try:
        res = subprocess.run([luauastpath, tmp], capture_output=True)
        if res.returncode != 0:
            raise RuntimeError(f"luau-ast failed: {res.stderr.decode('utf-8', 'replace')}")
        data = json.loads(res.stdout.decode("latin1"), strict=False)
        if data.get("errors"):
            raise RuntimeError(f"Luau parse errors: {data['errors'][:3]}")
        root = data["root"]
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    ug = uidgen()
    lockeytouid: dict[tuple[str, str], int] = {}

    def bind(node: Any) -> None:
        if isinstance(node, dict):
            t = node.get("type")
            if t == "AstLocal":
                if "_uid" not in node:
                    key = (node["name"], node.get("location", ""))
                    if key not in lockeytouid:
                        lockeytouid[key] = ug.next()
                    node["_uid"] = lockeytouid[key]
                return
            if t == "AstExprConstantString" and isinstance(node.get("value"), str):
                node["value"] = node["value"].encode("latin1")
            for k, v in node.items():
                if k == "luauType" or k == "annotation" or k == "returnAnnotation" or k == "generics":
                    continue
                if isinstance(v, (dict, list)):
                    bind(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    bind(it)

    bind(root)
    if "--!mv:" in source:
        tagmvdirectives(root, extractmvdirectives(source))
    return root, ug


mvdirectivere = re.compile(r"^\s*--!mv:([A-Za-z_][A-Za-z0-9_]*)(?:\s+(.*))?$")


def extractmvdirectives(source: str) -> dict[int, tuple[str, str]]:
    lines = source.splitlines()
    out: dict[int, tuple[str, str]] = {}
    pending: tuple[str, str] | None = None
    for idx, line in enumerate(lines):
        m = mvdirectivere.match(line)
        if m:
            pending = (m.group(1).lower(), (m.group(2) or "").strip())
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        if pending is not None:
            out[idx] = pending
            pending = None
    return out


def nodestartline(node: dict[str, Any]) -> int | None:
    loc = node.get("location")
    if isinstance(loc, str) and "," in loc:
        try:
            return int(loc.split(",", 1)[0].strip())
        except ValueError:
            return None
    return None


def tagmvdirectives(root: dict[str, Any], directives: dict[int, tuple[str, str]]) -> None:
    if not directives:
        return

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            t = node.get("type")
            if t in ("AstStatLocalFunction", "AstStatFunction", "AstStatLocal"):
                ln = nodestartline(node)
                if ln is not None and ln in directives:
                    dname, darg = directives[ln]
                    node["_mv_directive"] = dname
                    node["_mv_directive_arg"] = darg
                    if t in ("AstStatLocalFunction", "AstStatFunction") and isinstance(node.get("func"), dict):
                        node["func"]["_mv_directive"] = dname
                        node["func"]["_mv_directive_arg"] = darg
                    elif t == "AstStatLocal":
                        vals = node.get("values") or []
                        if len(vals) == 1 and isinstance(vals[0], dict) and vals[0].get("type") == "AstExprFunction":
                            vals[0]["_mv_directive"] = dname
                            vals[0]["_mv_directive_arg"] = darg
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    walk(it)

    walk(root)


def markomitfn(fnnode: dict[str, Any]) -> None:
    for flag in (
        "skipcff", "skipcfftree", "skipstrenc", "skiphide",
        "skipnumobf", "skipinv", "skiploopoff", "_skip_const_pool", "_skip_rename",
    ):
        fnnode[flag] = True


lphmacroaliases: dict[str, str] = {
    "LPH_ENCFUNC": "MV_ENC_FUNC",
    "LPH_PRECHECK": "MV_PRECHECK",
    "LPH_REWRITE": "MV_REWRITE",
    "LPH_OPAQUE": "MV_OPAQUE",
    "LPH_ASSUME": "MV_ASSUME",
    "LPH_OBFUSCATED": "MV_OBFUSCATED",
    "LPH_LINE": "MV_LINE",
    "LPH_CRASH": "MV_CRASH",
    "LPH_NO_VIRTUALIZE": "MV_OMIT",
}

lphnoopmacros: set[str] = {
    "LPH_ENCSTR", "LPH_ENCNUM", "LPH_JIT", "LPH_JIT_MAX", "LPH_NO_UPVALUES",
}


def canonicalmacroname(raw: str | None) -> str | None:
    if raw is None:
        return None
    return lphmacroaliases.get(raw, raw)


def macrocalleename(e: dict[str, Any]) -> str | None:
    if e.get("type") != "AstExprCall" or e.get("self"):
        return None
    fn = e.get("func") or {}
    if fn.get("type") == "AstExprGlobal":
        return fn.get("global")
    if fn.get("type") == "AstExprLocal":
        return (fn.get("local") or {}).get("name")
    return None


def ismacrocall(e: dict[str, Any], name: str) -> bool:
    return canonicalmacroname(macrocalleename(e)) == name


def parsecffdirectiveargs(argstr: str) -> tuple[bool, bool | None, float | None]:
    toks = [t.strip().lower() for t in (argstr or "").split() if t.strip()]
    want = True
    mangleexpr: bool | None = None
    fakeprob: float | None = None
    if len(toks) >= 1 and toks[0] in ("true", "false"):
        want = toks[0] == "true"
    if len(toks) >= 2 and toks[1] in ("true", "false"):
        mangleexpr = toks[1] == "true"
    if len(toks) >= 3:
        try:
            pct = float(toks[2])
            fakeprob = max(0.0, min(1.0, pct / 100.0 if pct > 1.0 else pct))
        except ValueError:
            pass
    return want, mangleexpr, fakeprob


def b32call(op: str, args: list[dict[str, Any]]) -> dict[str, Any]:
    return ecall(eidxname(eglob("bit32"), op), args)


def buildopaquepredicate(
    targetbool: bool,
    preset: str,
    ctxexprs: list[dict[str, Any]],
    assumes: list[tuple[str, int]],
    seedval: int,
) -> dict[str, Any]:
    pr = (preset or "strong").lower()
    rounds = 1 if pr == "fast" else (3 if pr == "extreme" else 2)
    clauses: list[dict[str, Any]] = []
    for r in range(rounds):
        k1 = ((seedval * 1103515245 + (r + 1) * 2654435761) & 0xFFFF) | 1
        k2 = ((seedval * 214013 + (r + 3) * 2531011) & 0x7FFF) | 1
        if ctxexprs:
            cx = copy.deepcopy(ctxexprs[r % len(ctxexprs)])
            cv = egrp(b32call("bxor", [
                {"type": "AstExprIfElse", "condition": ebin("CompareEq", ecall(eglob("type"), [copy.deepcopy(cx)]), estr("number")),
                 "trueExpr": b32call("bor", [cx, enum(0)]), "falseExpr": enum(k1)},
                enum(k2),
            ]))
        else:
            cv = egrp(b32call("bxor", [enum(k1), enum(k2)]))
        kind = (seedval + r) % 3
        if kind == 0:
            cnode = ebin("CompareEq", b32call("band", [copy.deepcopy(cv), b32call("bnot", [cv])]), enum(0))
        elif kind == 1:
            v16 = b32call("band", [cv, enum(65535)])
            cnode = ebin("CompareEq", ebin("Mod", ebin("Mul", copy.deepcopy(v16), egrp(ebin("Add", v16, enum(1)))), enum(2)), enum(0))
        else:
            kk = enum(k1 ^ k2)
            cnode = ebin("CompareEq",
                           b32call("bxor", [copy.deepcopy(cv), copy.deepcopy(kk)]),
                           ebin("Sub", b32call("bor", [copy.deepcopy(cv), copy.deepcopy(kk)]),
                                 b32call("band", [cv, kk])))
        cnode["_no_fold"] = True
        clauses.append(egrp(cnode))
    comb = clauses[0]
    for cl in clauses[1:]:
        comb = ebin("And", comb, cl)
        comb["_no_fold"] = True
    if not targetbool:
        comb = {"type": "AstExprUnary", "op": "Not", "expr": egrp(comb), "_no_fold": True}
    else:
        comb = egrp(comb)
        comb["_no_fold"] = True
    return comb


def mbazero(ctxexprs: list[dict[str, Any]], salt: int) -> dict[str, Any]:
    if ctxexprs:
        cx = copy.deepcopy(ctxexprs[salt % len(ctxexprs)])
        cv = b32call("band", [cx, enum(0xFFFF)])
    else:
        cv = enum((salt * 2654435761) & 0xFFFF)
    if salt % 2 == 0:
        z = b32call("band", [copy.deepcopy(cv), b32call("bnot", [cv])])
    else:
        z = ebin("Sub", b32call("bor", [copy.deepcopy(cv), enum(salt & 0xFF)]),
                  ebin("Add", b32call("bxor", [copy.deepcopy(cv), enum(salt & 0xFF)]),
                        b32call("band", [cv, enum(salt & 0xFF)])))
    z["_no_fold"] = True
    return z


def mbarewriteexpr(
    e: dict[str, Any],
    preset: str,
    ctxexprs: list[dict[str, Any]],
    salt: int,
) -> dict[str, Any]:
    pr = (preset or "strong").lower()
    depth = 1 if pr == "fast" else (3 if pr == "extreme" else 2)

    def tou32(nd: dict[str, Any]) -> dict[str, Any]:
        return b32call("bor", [nd, enum(0)])

    def rw(nd: dict[str, Any], s: int) -> dict[str, Any]:
        t = nd.get("type")
        if t == "AstExprGroup":
            return egrp(rw(nd["expr"], s + 1))
        if t == "AstExprConstantNumber":
            iv = int(nd["value"])
            if float(nd["value"]) == float(iv) and 0 <= iv <= 0xFFFFFFFF and depth >= 2:
                k = ((s * 2654435761 + 0x9E3779B9) & 0x7FFFFFFF)
                r = b32call("bxor", [enum(iv ^ k), enum(k)])
                if depth >= 3:
                    r = ebin("Add", r, mbazero(ctxexprs, s))
                r["_no_fold"] = True
                return r
            return nd
        if t == "AstExprUnary" and nd.get("op") == "Minus":
            a = rw(nd["expr"], s + 3)
            if depth >= 2:
                r = ebin("Sub", mbazero(ctxexprs, s + 1), a)
                r["_no_fold"] = True
                return r
            return {"type": "AstExprUnary", "op": "Minus", "expr": a}
        if t == "AstExprCall" and not nd.get("self"):
            fn = nd.get("func") or {}
            gnm = fn.get("global") if fn.get("type") == "AstExprGlobal" else None
            args = nd.get("args") or []
            if gnm == "__mv_bnot" and len(args) == 1:
                a = rw(args[0], s + 5)
                r = b32call("bxor", [a, enum(0xFFFFFFFF)])
                if depth >= 3:
                    r = b32call("bor", [ebin("Add", r, mbazero(ctxexprs, s + 2)), enum(0)])
                r["_no_fold"] = True
                return r
            if gnm == "__mv_band" and len(args) == 2:
                a, b = rw(args[0], s + 7), rw(args[1], s + 11)
                if depth >= 2:
                    r = b32call("bnot", [b32call("bor", [b32call("bnot", [a]), b32call("bnot", [b])])])
                else:
                    r = b32call("band", [a, b])
                if depth >= 3:
                    r = tou32(ebin("Add", r, mbazero(ctxexprs, s + 4)))
                r["_no_fold"] = True
                return r
            if gnm == "__mv_bor" and len(args) == 2:
                a, b = rw(args[0], s + 13), rw(args[1], s + 17)
                r = ebin("Add", b32call("bxor", [copy.deepcopy(a), copy.deepcopy(b)]),
                          b32call("band", [a, b]))
                if depth >= 3:
                    r = ebin("Add", r, mbazero(ctxexprs, s + 6))
                r["_no_fold"] = True
                return egrp(r)
            if gnm == "__mv_bxor" and len(args) == 2:
                a, b = rw(args[0], s + 19), rw(args[1], s + 23)
                r = ebin("Sub", b32call("bor", [copy.deepcopy(a), copy.deepcopy(b)]),
                          b32call("band", [a, b]))
                if depth >= 3:
                    r = ebin("Add", r, mbazero(ctxexprs, s + 8))
                r["_no_fold"] = True
                return egrp(r)
            if gnm == "__mv_shl" and len(args) == 2:
                a, b = rw(args[0], s + 29), rw(args[1], s + 31)
                r = b32call("lshift", [a, b])
                r["_no_fold"] = True
                return r
            if gnm == "__mv_shr" and len(args) == 2:
                a, b = rw(args[0], s + 37), rw(args[1], s + 41)
                r = b32call("rshift", [a, b])
                r["_no_fold"] = True
                return r
        if t == "AstExprBinary":
            op = nd.get("op")
            def hasmul(x: dict[str, Any]) -> bool:
                xt = x.get("type")
                if xt == "AstExprGroup":
                    return hasmul(x["expr"])
                if xt == "AstExprBinary":
                    return x.get("op") in ("Mul", "Pow") or hasmul(x["left"]) or hasmul(x["right"])
                if xt == "AstExprConstantNumber":
                    return float(x["value"]) < 0 or float(x["value"]) > 0x7FFFFFFF
                return False
            wide = hasmul(nd["left"]) or hasmul(nd["right"])
            a = rw(nd["left"], s + 43)
            b = rw(nd["right"], s + 47)
            if op == "Add":
                if wide:
                    r = ebin("Add", egrp(ebin("Add", a, mbazero(ctxexprs, s + 9))),
                              egrp(ebin("Sub", b, mbazero(ctxexprs, s + 10))))
                elif depth == 1:
                    r = ebin("Add", b32call("bxor", [copy.deepcopy(a), copy.deepcopy(b)]),
                              ebin("Mul", enum(2), b32call("band", [a, b])))
                else:
                    r = ebin("Add",
                              ebin("Add", b32call("bor", [copy.deepcopy(a), copy.deepcopy(b)]),
                                    b32call("band", [a, b])),
                              mbazero(ctxexprs, s + 10))
                r["_no_fold"] = True
                return egrp(r)
            if op == "Sub":
                if wide:
                    r = ebin("Sub", egrp(ebin("Add", a, mbazero(ctxexprs, s + 11))),
                              egrp(ebin("Add", b, mbazero(ctxexprs, s + 12))))
                else:
                    r = ebin("Sub",
                              b32call("bxor", [copy.deepcopy(a), copy.deepcopy(b)]),
                              ebin("Mul", enum(2), b32call("band", [b32call("bnot", [a]), b])))
                    if depth >= 2:
                        r = ebin("Add", r, mbazero(ctxexprs, s + 12))
                r["_no_fold"] = True
                return egrp(r)
            if op == "Mul":
                if depth >= 2:
                    r = ebin("Mul", egrp(ebin("Add", a, mbazero(ctxexprs, s + 14))),
                              egrp(ebin("Add", b, mbazero(ctxexprs, s + 16))))
                else:
                    r = ebin("Mul", a, b)
                if depth >= 3:
                    r = ebin("Sub", r, mbazero(ctxexprs, s + 18))
                r["_no_fold"] = True
                return egrp(r)
            return ebin(op, a, b)
        return nd

    res = rw(e, salt)
    res["_no_fold"] = True
    return res


def makecrashexpr(ug: uidgen) -> dict[str, Any]:
    tmp = ug.makelocal("mv_z")
    fn = efn(
        [],
        [slocal([tmp], [enil()]), sreturn([ecall(eloc(tmp), [])])],
        skipcff=True, skipcfftree=True, skiphide=True, skipstrenc=True,
    )
    return ecall(egrp(fn), [])


def buildstrlzsshelper(ug: uidgen, alphabet: str = B85_BASE_ALPHABET) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    b64stmts, lb64 = buildb85helper(ug, alphabet)
    loclz = ug.makelocal("mv_slz")
    lzsrc = (
        "return function(d) local p,n,o,oi,w=1,#d,{},1,'' "
        "local ba,rs,up,sb=bit32.band,bit32.rshift,string.unpack,string.sub "
        "while p<=n do local f=up('B',d,p) p=p+1 "
        "for _=1,8 do local c=nil "
        "if ba(f,1)==1 then if p<=n then c=sb(d,p,p) p=p+1 end "
        "else if p+1<=n then local r=up('>I2',d,p) p=p+2 "
        "local hd=#w-rs(r,5) c=sb(w,hd,hd+ba(r,31)+2) end end "
        "f=rs(f,1) if c then o[oi]=c oi=oi+1 w=w..c if #w>2048 then w=sb(w,#w-2047) end end "
        "end end return table.concat(o) end"
    )
    lzfnnode: dict[str, Any] = {
        "type": "AstExprRaw",
        "code": lzsrc[len("return "):],
        "skipcff": True, "skipcfftree": True, "skiploopoff": True,
        "skipstrenc": True, "skiphide": True, "skipnumobf": True, "skipinv": True,
    }
    lzdecl = slocal(
        [loclz], [lzfnnode],
        skipcff=True, skipcfftree=True, skiploopoff=True,
        skipstrenc=True, skiphide=True, skipnumobf=True, skipinv=True,
    )
    return b64stmts + [lzdecl], lb64, loclz


def substparamexpr(node: Any, pmap: dict[int, dict[str, Any]]) -> Any:
    if isinstance(node, dict):
        if node.get("type") == "AstExprLocal":
            u = node["local"].get("_uid")
            if u in pmap:
                return copy.deepcopy(pmap[u])
            return copy.deepcopy(node)
        out = {}
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                out[k] = substparamexpr(v, pmap)
            else:
                out[k] = v
        return out
    if isinstance(node, list):
        return [substparamexpr(it, pmap) for it in node]
    return node


def countuidrefs(node: Any, targetuid: int) -> int:
    cnt = 0
    if isinstance(node, dict):
        if node.get("type") == "AstExprLocal" and node["local"].get("_uid") == targetuid:
            return 1
        for v in node.values():
            if isinstance(v, (dict, list)):
                cnt += countuidrefs(v, targetuid)
    elif isinstance(node, list):
        for it in node:
            if isinstance(it, (dict, list)):
                cnt += countuidrefs(it, targetuid)
    return cnt


def isatomicliteralorlocal(e: dict[str, Any]) -> bool:
    return e.get("type") in (
        "AstExprConstantNil", "AstExprConstantBool",
        "AstExprConstantNumber", "AstExprConstantString",
        "AstExprLocal",
    )


def hasvmmacros(source: str, root: dict[str, Any], macronames: tuple[str, ...] = ("MV_VM", "VM_PROTECT")) -> bool:
    dirs = extractmvdirectives(source)
    if any(d == "vm" for d, unused in dirs.values()):
        return True
    mset = set(macronames) | {"MV_ENC_FUNC", "LPH_ENCFUNC"}
    found = False

    def walk(node: Any) -> None:
        nonlocal found
        if found:
            return
        if isinstance(node, dict):
            if node.get("_mv_directive") == "vm":
                found = True
                return
            if node.get("type") == "AstExprCall" and not node.get("self"):
                fn = node.get("func") or {}
                nm = fn.get("global") if fn.get("type") == "AstExprGlobal" else (
                    (fn.get("local") or {}).get("name") if fn.get("type") == "AstExprLocal" else None
                )
                if nm in mset:
                    found = True
                    return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    walk(it)

    walk(root)
    return found


def passapplyastmacros(
    root: dict[str, Any],
    ug: uidgen,
    collectprechecks: bool = False,
) -> tuple[list[str], bool, bool]:
    prechecks: list[str] = []
    hasforcedencstr = False
    hasforcedcff = False
    compresshelpers: tuple[dict[str, Any], dict[str, Any]] | None = None
    indextonummap: dict[str, int] = {}
    usedindexnums: set[int] = set()
    nextindexnum = 1
    assumeslist: list[tuple[str, int]] = []
    macrosalt = [1337]
    compressstmts: list[dict[str, Any]] = []
    inlinedefs: dict[int, dict[str, Any]] = {}

    compressalpha = B85_BASE_ALPHABET

    def ensurecompress() -> tuple[dict[str, Any], dict[str, Any]]:
        nonlocal compresshelpers, compressstmts
        if compresshelpers is None:
            stmts, lb, llz = buildstrlzsshelper(ug, compressalpha)
            compressstmts = stmts
            compresshelpers = (lb, llz)
        return compresshelpers

    def tryregisterinline(uid: int, fn: dict[str, Any]) -> bool:
        body = (fn.get("body") or {}).get("body") or []
        if not body:
            return False
        if countuidrefs(body, uid) > 0:
            return False
        inlinedefs[uid] = fn
        return True

    def clonefnfreshuids(fn: dict[str, Any]) -> dict[str, Any]:
        cloned = copy.deepcopy(fn)
        inneruids: set[int] = set()

        def gatherdecls(nd: Any) -> None:
            if isinstance(nd, dict):
                nt = nd.get("type")
                if nt == "AstExprFunction":
                    for p in nd.get("args") or []:
                        if "_uid" in p: inneruids.add(p["_uid"])
                    if isinstance(nd.get("self"), dict) and "_uid" in nd["self"]:
                        inneruids.add(nd["self"]["_uid"])
                elif nt == "AstStatLocal":
                    for lv in nd.get("vars") or []:
                        if "_uid" in lv: inneruids.add(lv["_uid"])
                elif nt == "AstStatLocalFunction":
                    if isinstance(nd.get("name"), dict) and "_uid" in nd["name"]:
                        inneruids.add(nd["name"]["_uid"])
                elif nt == "AstStatFor":
                    if isinstance(nd.get("var"), dict) and "_uid" in nd["var"]:
                        inneruids.add(nd["var"]["_uid"])
                elif nt == "AstStatForIn":
                    for lv in nd.get("vars") or []:
                        if "_uid" in lv: inneruids.add(lv["_uid"])
                for vv in nd.values():
                    if isinstance(vv, (dict, list)):
                        gatherdecls(vv)
            elif isinstance(nd, list):
                for it in nd:
                    if isinstance(it, (dict, list)):
                        gatherdecls(it)

        gatherdecls(cloned)
        remap = {u: ug.next() for u in inneruids}

        def applyremap(nd: Any) -> None:
            if isinstance(nd, dict):
                if nd.get("type") == "AstLocal" and nd.get("_uid") in remap:
                    nd["_uid"] = remap[nd["_uid"]]
                    return
                for vv in nd.values():
                    if isinstance(vv, (dict, list)):
                        applyremap(vv)
            elif isinstance(nd, list):
                for it in nd:
                    if isinstance(it, (dict, list)):
                        applyremap(it)

        applyremap(cloned)
        return cloned

    rawemitter = luauemitter(renamemap={}, bit32spacequirk=False)

    def allocindexnum(kname: str) -> int:
        nonlocal nextindexnum
        if kname in indextonummap:
            return indextonummap[kname]
        while nextindexnum in usedindexnums:
            nextindexnum += 1
        val = nextindexnum
        usedindexnums.add(val)
        nextindexnum += 1
        indextonummap[kname] = val
        return val

    def xformexpr(e: dict[str, Any]) -> dict[str, Any]:
        nonlocal hasforcedencstr, hasforcedcff
        t = e.get("type")
        if t == "AstExprGlobal":
            cn = canonicalmacroname(e.get("global"))
            if cn == "MV_OBFUSCATED":
                return ebool(True)
            if cn == "MV_LINE":
                ln0 = nodestartline(e)
                return enum((ln0 + 1) if ln0 is not None else 1)
            return e
        rawcallee = macrocalleename(e)
        if rawcallee in lphnoopmacros:
            args = e.get("args") or []
            if len(args) >= 1:
                return xformexpr(args[0])
            return enil()
        if ismacrocall(e, "MV_OMIT"):
            args = e.get("args") or []
            if len(args) >= 1 and args[0].get("type") == "AstExprFunction":
                markomitfn(args[0])
                return args[0]
        if ismacrocall(e, "MV_CFF"):
            args = e.get("args") or []
            if len(args) >= 1 and args[0].get("type") == "AstExprFunction":
                fn0 = args[0]
                want = True
                if len(args) >= 2 and args[1].get("type") == "AstExprConstantBool":
                    want = bool(args[1]["value"])
                if want:
                    fn0["_want_cff"] = True
                    hasforcedcff = True
                else:
                    fn0["skipcff"] = True
                if len(args) >= 3 and args[2].get("type") == "AstExprConstantBool":
                    fn0["_cff_mangle_expr"] = bool(args[2]["value"])
                    if not args[2]["value"]:
                        fn0["skipstrenc"] = True
                        fn0["skiphide"] = True
                if len(args) >= 4 and args[3].get("type") == "AstExprConstantNumber":
                    pct = float(args[3]["value"])
                    fn0["_cff_fake_prob"] = max(0.0, min(1.0, pct / 100.0 if pct > 1.0 else pct))
                xformblock(fn0["body"]["body"])
                return fn0
        if ismacrocall(e, "MV_INLINE"):
            args = e.get("args") or []
            if len(args) >= 1 and args[0].get("type") == "AstExprFunction":
                args[0]["_mv_directive"] = "inline"
                xformblock(args[0]["body"]["body"])
                return args[0]
        if ismacrocall(e, "MV_CRASH"):
            return makecrashexpr(ug)
        if ismacrocall(e, "MV_ASSUME"):
            args = e.get("args") or []
            if len(args) >= 1:
                inner = xformexpr(args[0])
                if len(args) >= 2:
                    ev = asconstnum(args[1])
                    if ev is not None and inner.get("type") in ("AstExprLocal", "AstExprGlobal"):
                        nmk = inner["global"] if inner["type"] == "AstExprGlobal" else inner["local"]["name"]
                        assumeslist.append((nmk, int(ev)))
                return inner
            return enil()
        if ismacrocall(e, "MV_OPAQUE"):
            args = e.get("args") or []
            if len(args) >= 1 and args[0].get("type") == "AstExprConstantBool":
                targetb = bool(args[0]["value"])
                preset = "strong"
                ctxstart = 1
                if len(args) >= 2 and args[1].get("type") == "AstExprConstantString":
                    pv = args[1]["value"]
                    ps = (pv.decode("latin1") if isinstance(pv, (bytes, bytearray)) else str(pv)).lower()
                    if ps in ("fast", "strong", "extreme"):
                        preset = ps
                        ctxstart = 2
                ctxlist = [xformexpr(a) for a in args[ctxstart:ctxstart + 8]]
                macrosalt[0] += 97
                return buildopaquepredicate(targetb, preset, ctxlist, assumeslist, macrosalt[0])
        if ismacrocall(e, "MV_REWRITE"):
            args = e.get("args") or []
            if len(args) >= 1:
                preset = "strong"
                ctxstart = 1
                if len(args) >= 2 and args[1].get("type") == "AstExprConstantString":
                    pv = args[1]["value"]
                    ps = (pv.decode("latin1") if isinstance(pv, (bytes, bytearray)) else str(pv)).lower()
                    if ps in ("fast", "strong", "extreme"):
                        preset = ps
                        ctxstart = 2
                ctxlist = [xformexpr(a) for a in args[ctxstart:ctxstart + 8]]
                macrosalt[0] += 131
                return mbarewriteexpr(xformexpr(args[0]), preset, ctxlist, macrosalt[0])
        if ismacrocall(e, "MV_INDEX_TO_NUM"):
            args = e.get("args") or []
            if len(args) == 1 and args[0].get("type") == "AstExprTable":
                tbl = args[0]
                listidx = 0
                for it in tbl.get("items") or []:
                    k = it["kind"].lower()
                    if k == "list" or "key" not in it:
                        listidx += 1
                        usedindexnums.add(listidx)
                    elif k == "general" and it["key"].get("type") == "AstExprConstantNumber":
                        usedindexnums.add(int(it["key"]["value"]))
                for it in tbl.get("items") or []:
                    k = it["kind"].lower()
                    it["value"] = xformexpr(it["value"])
                    if k == "record" and "key" in it:
                        kv = it["key"]["value"] if isinstance(it["key"], dict) else str(it["key"])
                        ks = kv.decode("latin1") if isinstance(kv, (bytes, bytearray)) else str(kv)
                        nid = allocindexnum(ks)
                        it["kind"] = "general"
                        it["key"] = enum(nid)
                    elif k == "general" and it.get("key", {}).get("type") == "AstExprConstantString":
                        kv = it["key"]["value"]
                        ks = kv.decode("latin1") if isinstance(kv, (bytes, bytearray)) else str(kv)
                        nid = allocindexnum(ks)
                        it["key"] = enum(nid)
                return tbl
        if ismacrocall(e, "MV_ENC_STR"):
            args = e.get("args") or []
            if len(args) == 1 and args[0].get("type") == "AstExprConstantString":
                args[0]["_force_str_enc"] = True
                hasforcedencstr = True
                return args[0]
            if len(args) == 3 and args[0].get("type") == "AstExprConstantString" and args[1].get("type") == "AstExprConstantString":
                raws = args[0]["value"]
                rawk = args[1]["value"]
                sb = raws if isinstance(raws, (bytes, bytearray)) else str(raws).encode("latin1")
                kb = rawk if isinstance(rawk, (bytes, bytearray)) else str(rawk).encode("latin1")
                if len(kb) > 0 and len(sb) > 0:
                    nodes = estr(bytes(sb))
                    nodes["_force_str_enc"] = True
                    nodes["_rt_key_bytes"] = bytes(kb)
                    nodes["_rt_key_expr"] = xformexpr(args[2])
                    hasforcedencstr = True
                    return nodes
                return args[0]
        if ismacrocall(e, "MV_COMPRESS"):
            args = e.get("args") or []
            if len(args) == 1 and args[0].get("type") == "AstExprConstantString":
                raw = args[0]["value"]
                if isinstance(raw, str):
                    raw = raw.encode("latin1")
                lb, llz = ensurecompress()
                b64payload = b85encode_custom(lzsscompress(raw), compressalpha)
                return ecall(
                    eloc(llz),
                    [ecall(eloc(lb), [estr(b64payload, skipenc=True)], strsugar=True)],
                )
        if t == "AstExprFunction":
            d = e.get("_mv_directive")
            if d == "omit":
                markomitfn(e)
                return e
            if d == "cff":
                e["_want_cff"] = True
                hasforcedcff = True
            if not e.get("skipcfftree"):
                xformblock(e["body"]["body"])
            return e
        if t in ("AstExprGroup", "AstExprUnary", "AstExprTypeAssertion"):
            e["expr"] = xformexpr(e["expr"])
        elif t == "AstExprBinary":
            e["left"] = xformexpr(e["left"])
            e["right"] = xformexpr(e["right"])
        elif t == "AstExprIndexName":
            e["expr"] = xformexpr(e["expr"])
        elif t == "AstExprIndexExpr":
            e["expr"] = xformexpr(e["expr"])
            e["index"] = xformexpr(e["index"])
        elif t == "AstExprCall":
            e["func"] = xformexpr(e["func"])
            e["args"] = [xformexpr(a) for a in e.get("args") or []]
        elif t == "AstExprTable":
            for it in e.get("items") or []:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = xformexpr(it["key"])
                it["value"] = xformexpr(it["value"])
        elif t == "AstExprIfElse":
            e["condition"] = xformexpr(e["condition"])
            e["trueExpr"] = xformexpr(e["trueExpr"])
            e["falseExpr"] = xformexpr(e["falseExpr"])
        elif t == "AstExprInterpString":
            e["expressions"] = [xformexpr(x) for x in e.get("expressions") or []]
        return e

    def xformblock(stats: list[dict[str, Any]]) -> None:
        nonlocal hasforcedcff
        newstats: list[dict[str, Any]] = []
        for st in stats:
            t = st.get("type")
            if t == "AstStatExpr" and ismacrocall(st["expr"], "MV_PRECHECK"):
                args = st["expr"].get("args") or []
                if len(args) >= 2 and args[0].get("type") == "AstExprFunction":
                    fnsrc = rawemitter.emitexpr(xformexpr(args[0]))
                    expsrcs = [rawemitter.emitexpr(xformexpr(k)) for k in args[1:]]
                    exptbl = "{" + ",".join(expsrcs) + "}"
                    if collectprechecks:
                        prechecks.append(
                            f"(function() local _r={{({fnsrc})()}} local _e={exptbl} "
                            f"if #_r~={len(expsrcs)} then return false end "
                            f"for _i=1,{len(expsrcs)} do if type(_r[_i])~=type(_e[_i]) or _r[_i]~=_e[_i] then return false end end "
                            f"return true end)()"
                        )
                        continue
                    rawchk = {
                        "type": "AstExprRaw",
                        "code": (
                            f"(function() local _r={{({fnsrc})()}} local _e={exptbl} "
                            f"if #_r~={len(expsrcs)} then return false end "
                            f"for _i=1,{len(expsrcs)} do if type(_r[_i])~=type(_e[_i]) or _r[_i]~=_e[_i] then return false end end "
                            f"return true end)()"
                        ),
                    }
                    newstats.append(sif(
                        {"type": "AstExprUnary", "op": "Not", "expr": rawchk},
                        [sexpr(makecrashexpr(ug))],
                    ))
                    continue
                if len(args) >= 1:
                    condexpr = xformexpr(args[0])
                    if collectprechecks:
                        prechecks.append(rawemitter.emitexpr(condexpr))
                        continue
                    newstats.append(sif(
                        {"type": "AstExprUnary", "op": "Not", "expr": egrp(condexpr)},
                        [sexpr(makecrashexpr(ug))],
                    ))
                    continue
            if t == "AstStatLocalFunction":
                d = st.get("_mv_directive") or st["func"].get("_mv_directive")
                darg = st.get("_mv_directive_arg") or st["func"].get("_mv_directive_arg") or ""
                if d == "omit":
                    markomitfn(st["func"])
                    newstats.append(st)
                    continue
                if d == "cff":
                    want, mexpr, fprob = parsecffdirectiveargs(darg)
                    if want:
                        st["func"]["_want_cff"] = True
                        hasforcedcff = True
                    else:
                        st["func"]["skipcff"] = True
                    if mexpr is False:
                        st["func"]["skipstrenc"] = True
                        st["func"]["skiphide"] = True
                    if fprob is not None:
                        st["func"]["_cff_fake_prob"] = fprob
                xformblock(st["func"]["body"]["body"])
                if d == "inline":
                    tryregisterinline(st["name"]["_uid"], st["func"])
                newstats.append(st)
                continue
            if t == "AstStatFunction":
                d = st.get("_mv_directive") or st["func"].get("_mv_directive")
                darg = st.get("_mv_directive_arg") or st["func"].get("_mv_directive_arg") or ""
                if d == "omit":
                    markomitfn(st["func"])
                    st["skiphide"] = True
                    st["skipstrenc"] = True
                    newstats.append(st)
                    continue
                if d == "cff":
                    want, mexpr, fprob = parsecffdirectiveargs(darg)
                    if want:
                        st["func"]["_want_cff"] = True
                        hasforcedcff = True
                    else:
                        st["func"]["skipcff"] = True
                    if mexpr is False:
                        st["func"]["skipstrenc"] = True
                        st["func"]["skiphide"] = True
                    if fprob is not None:
                        st["func"]["_cff_fake_prob"] = fprob
                st["name"] = xformexpr(st["name"])
                xformblock(st["func"]["body"]["body"])
                newstats.append(st)
                continue
            if t == "AstStatLocal":
                st["values"] = [xformexpr(v) for v in st.get("values") or []]
                vs = st.get("vars") or []
                vals = st.get("values") or []
                if len(vs) == 1 and len(vals) == 1 and vals[0].get("type") == "AstExprFunction":
                    d = st.get("_mv_directive") or vals[0].get("_mv_directive")
                    if d == "inline":
                        tryregisterinline(vs[0]["_uid"], vals[0])
                    elif d == "omit":
                        markomitfn(vals[0])
                    elif d == "cff":
                        vals[0]["_want_cff"] = True
                        hasforcedcff = True
                newstats.append(st)
                continue
            if t == "AstStatAssign":
                st["vars"] = [xformexpr(v) for v in st["vars"]]
                st["values"] = [xformexpr(v) for v in st["values"]]
            elif t == "AstStatCompoundAssign":
                st["var"] = xformexpr(st["var"])
                st["value"] = xformexpr(st["value"])
            elif t == "AstStatExpr":
                st["expr"] = xformexpr(st["expr"])
            elif t == "AstStatReturn":
                st["list"] = [xformexpr(v) for v in st.get("list") or []]
            elif t == "AstStatIf":
                st["condition"] = xformexpr(st["condition"])
                xformblock(st["thenbody"]["body"])
                eb = st.get("elsebody")
                while eb is not None:
                    if eb["type"] == "AstStatIf":
                        eb["condition"] = xformexpr(eb["condition"])
                        xformblock(eb["thenbody"]["body"])
                        eb = eb.get("elsebody")
                    else:
                        xformblock(eb["body"])
                        eb = None
            elif t in ("AstStatWhile", "AstStatRepeat"):
                st["condition"] = xformexpr(st["condition"])
                xformblock(st["body"]["body"])
            elif t == "AstStatFor":
                st["from"] = xformexpr(st["from"])
                st["to"] = xformexpr(st["to"])
                if st.get("step") is not None:
                    st["step"] = xformexpr(st["step"])
                xformblock(st["body"]["body"])
            elif t == "AstStatForIn":
                st["values"] = [xformexpr(v) for v in st["values"]]
                xformblock(st["body"]["body"])
            elif t == "AstStatBlock":
                xformblock(st["body"])
            newstats.append(st)
        stats[:] = newstats

    xformblock(root["body"])

    if inlinedefs:
        def doinlineexpr(e: dict[str, Any]) -> dict[str, Any]:
            t = e.get("type")
            if t == "AstExprCall" and not e.get("self"):
                e["args"] = [doinlineexpr(a) for a in e.get("args") or []]
                fnref = e.get("func") or {}
                if fnref.get("type") == "AstExprLocal":
                    uid = fnref["local"].get("_uid")
                    if uid in inlinedefs:
                        targetfn = inlinedefs[uid]
                        tbody = (targetfn.get("body") or {}).get("body") or []
                        params = targetfn.get("args") or []
                        cargs = e.get("args") or []
                        issingleret = (
                            not targetfn.get("vararg")
                            and len(tbody) == 1
                            and tbody[0].get("type") == "AstStatReturn"
                            and len(tbody[0].get("list") or []) == 1
                        )
                        if issingleret:
                            retexpr = tbody[0]["list"][0]
                            safedirect = len(cargs) <= len(params)
                            if safedirect:
                                for i, p in enumerate(params):
                                    aval = cargs[i] if i < len(cargs) else enil()
                                    refs = countuidrefs(retexpr, p["_uid"])
                                    if (refs > 1 or refs == 0) and not isatomicliteralorlocal(aval):
                                        safedirect = False
                                        break
                            if safedirect:
                                pmap = {
                                    p["_uid"]: (
                                        egrp(cargs[i])
                                        if i < len(cargs) and not isatomicliteralorlocal(cargs[i])
                                        else (cargs[i] if i < len(cargs) else enil())
                                    )
                                    for i, p in enumerate(params)
                                }
                                return egrp(substparamexpr(retexpr, pmap))
                        freshfn = clonefnfreshuids(targetfn)
                        freshfn["skipcff"] = True
                        return ecall(egrp(freshfn), cargs)
                e["func"] = doinlineexpr(e["func"])
                return e
            if t == "AstExprFunction":
                if not e.get("skipcfftree"):
                    doinlineblock(e["body"]["body"])
                return e
            if t in ("AstExprGroup", "AstExprUnary", "AstExprTypeAssertion"):
                e["expr"] = doinlineexpr(e["expr"])
            elif t == "AstExprBinary":
                e["left"] = doinlineexpr(e["left"])
                e["right"] = doinlineexpr(e["right"])
            elif t == "AstExprIndexName":
                e["expr"] = doinlineexpr(e["expr"])
            elif t == "AstExprIndexExpr":
                e["expr"] = doinlineexpr(e["expr"])
                e["index"] = doinlineexpr(e["index"])
            elif t == "AstExprTable":
                for it in e.get("items") or []:
                    if it["kind"].lower() == "general" and "key" in it:
                        it["key"] = doinlineexpr(it["key"])
                    it["value"] = doinlineexpr(it["value"])
            elif t == "AstExprIfElse":
                e["condition"] = doinlineexpr(e["condition"])
                e["trueExpr"] = doinlineexpr(e["trueExpr"])
                e["falseExpr"] = doinlineexpr(e["falseExpr"])
            elif t == "AstExprInterpString":
                e["expressions"] = [doinlineexpr(x) for x in e.get("expressions") or []]
            return e

        def doinlineblock(stats: list[dict[str, Any]]) -> None:
            for st in stats:
                t = st.get("type")
                if t == "AstStatLocal":
                    st["values"] = [doinlineexpr(v) for v in st.get("values") or []]
                elif t == "AstStatAssign":
                    st["vars"] = [doinlineexpr(v) for v in st["vars"]]
                    st["values"] = [doinlineexpr(v) for v in st["values"]]
                elif t == "AstStatCompoundAssign":
                    st["var"] = doinlineexpr(st["var"])
                    st["value"] = doinlineexpr(st["value"])
                elif t == "AstStatExpr":
                    st["expr"] = doinlineexpr(st["expr"])
                elif t == "AstStatReturn":
                    st["list"] = [doinlineexpr(v) for v in st.get("list") or []]
                elif t in ("AstStatLocalFunction", "AstStatFunction"):
                    if not st["func"].get("skipcfftree"):
                        doinlineblock(st["func"]["body"]["body"])
                elif t == "AstStatIf":
                    st["condition"] = doinlineexpr(st["condition"])
                    doinlineblock(st["thenbody"]["body"])
                    eb = st.get("elsebody")
                    while eb is not None:
                        if eb["type"] == "AstStatIf":
                            eb["condition"] = doinlineexpr(eb["condition"])
                            doinlineblock(eb["thenbody"]["body"])
                            eb = eb.get("elsebody")
                        else:
                            doinlineblock(eb["body"])
                            eb = None
                elif t in ("AstStatWhile", "AstStatRepeat"):
                    st["condition"] = doinlineexpr(st["condition"])
                    doinlineblock(st["body"]["body"])
                elif t == "AstStatFor":
                    st["from"] = doinlineexpr(st["from"])
                    st["to"] = doinlineexpr(st["to"])
                    if st.get("step") is not None:
                        st["step"] = doinlineexpr(st["step"])
                    doinlineblock(st["body"]["body"])
                elif t == "AstStatForIn":
                    st["values"] = [doinlineexpr(v) for v in st["values"]]
                    doinlineblock(st["body"]["body"])
                elif t == "AstStatBlock":
                    doinlineblock(st["body"])

        doinlineblock(root["body"])

        def pruneinlinedecls(stats: list[dict[str, Any]]) -> None:
            kept: list[dict[str, Any]] = []
            for st in stats:
                t = st.get("type")
                if t == "AstStatLocalFunction" and st["name"]["_uid"] in inlinedefs:
                    if countuidrefs(root, st["name"]["_uid"]) == 0:
                        continue
                elif t == "AstStatLocal" and len(st.get("vars") or []) == 1 and st["vars"][0]["_uid"] in inlinedefs:
                    if countuidrefs(root, st["vars"][0]["_uid"]) == 0:
                        continue
                if t in ("AstStatLocalFunction", "AstStatFunction"):
                    pruneinlinedecls(st["func"]["body"]["body"])
                elif t == "AstStatIf":
                    pruneinlinedecls(st["thenbody"]["body"])
                    eb = st.get("elsebody")
                    while eb is not None:
                        if eb["type"] == "AstStatIf":
                            pruneinlinedecls(eb["thenbody"]["body"])
                            eb = eb.get("elsebody")
                        else:
                            pruneinlinedecls(eb["body"])
                            eb = None
                elif t in ("AstStatWhile", "AstStatRepeat", "AstStatFor", "AstStatForIn", "AstStatBlock"):
                    pruneinlinedecls(st["body"]["body"] if t != "AstStatBlock" else st["body"])
                kept.append(st)
            stats[:] = kept

        pruneinlinedecls(root["body"])

    if indextonummap:
        def patchindextonum(nd: Any) -> Any:
            if isinstance(nd, dict):
                t = nd.get("type")
                if t == "AstExprIndexName" and nd.get("index") in indextonummap and not nd.get("_skip_index_to_num"):
                    return eidx(patchindextonum(nd["expr"]), enum(indextonummap[nd["index"]]))
                if t == "AstExprCall" and nd.get("self"):
                    fnnd = nd.get("func") or {}
                    if fnnd.get("type") == "AstExprIndexName" and fnnd.get("index") in indextonummap:
                        basend = patchindextonum(fnnd["expr"])
                        nid = indextonummap[fnnd["index"]]
                        argsnd = [patchindextonum(a) for a in nd.get("args") or []]
                        if ispurerepeatable(basend):
                            return ecall(eidx(basend, enum(nid)), [copy.deepcopy(basend)] + argsnd, selfcall=False)
                if t == "AstExprIndexExpr":
                    idxnd = nd.get("index") or {}
                    if idxnd.get("type") == "AstExprConstantString":
                        kv = idxnd["value"]
                        ks = kv.decode("latin1") if isinstance(kv, (bytes, bytearray)) else str(kv)
                        if ks in indextonummap:
                            nd["expr"] = patchindextonum(nd["expr"])
                            nd["index"] = enum(indextonummap[ks])
                            return nd
                if t == "AstExprTable":
                    for it in nd.get("items") or []:
                        k = it["kind"].lower()
                        it["value"] = patchindextonum(it["value"])
                        if k == "record" and "key" in it:
                            kv = it["key"]["value"] if isinstance(it["key"], dict) else str(it["key"])
                            ks = kv.decode("latin1") if isinstance(kv, (bytes, bytearray)) else str(kv)
                            if ks in indextonummap:
                                it["kind"] = "general"
                                it["key"] = enum(indextonummap[ks])
                        elif k == "general" and "key" in it:
                            it["key"] = patchindextonum(it["key"])
                    return nd
                for k, v in list(nd.items()):
                    if isinstance(v, dict):
                        nd[k] = patchindextonum(v)
                    elif isinstance(v, list):
                        nd[k] = [patchindextonum(x) for x in v]
                return nd
            if isinstance(nd, list):
                return [patchindextonum(x) for x in nd]
            return nd

        patchindextonum(root["body"])

    if compressstmts:
        root["body"] = compressstmts + root["body"]

    return prechecks, hasforcedencstr, hasforcedcff


def asconstnum(e: dict[str, Any]) -> float | None:
    if e.get("type") == "AstExprConstantNumber":
        return float(e["value"])
    if e.get("type") == "AstExprUnary" and e.get("op") == "Minus":
        inner = e.get("expr") or {}
        if inner.get("type") == "AstExprConstantNumber":
            return -float(inner["value"])
    return None


def asconstbytes(e: dict[str, Any]) -> bytes | None:
    if e.get("type") == "AstExprConstantString":
        v = e["value"]
        return v if isinstance(v, (bytes, bytearray)) else str(v).encode("utf-8")
    return None


def isconsttruthy(e: dict[str, Any]) -> bool | None:
    t = e.get("type")
    if t == "AstExprConstantNil":
        return False
    if t == "AstExprConstantBool":
        return bool(e["value"])
    if t in ("AstExprConstantNumber", "AstExprConstantString"):
        return True
    return None


def passconstantfold(root: dict[str, Any]) -> None:
    def foldnumnode(v: float) -> dict[str, Any]:
        if v < 0:
            return {"type": "AstExprUnary", "op": "Minus", "expr": enum(-v)}
        return enum(int(v) if v.is_integer() and abs(v) < 2**53 else v)

    def walkexpr(e: dict[str, Any]) -> dict[str, Any]:
        if e.get("_no_fold") or e.get("skipnumobf") or e.get("skipstrenc"):
            return e
        t = e.get("type")
        if t == "AstExprGroup":
            inner = walkexpr(e["expr"])
            if inner.get("type") in (
                "AstExprConstantNil", "AstExprConstantBool",
                "AstExprConstantNumber", "AstExprConstantString",
            ):
                return inner
            e["expr"] = inner
            return e
        if t == "AstExprUnary":
            inner = walkexpr(e["expr"])
            e["expr"] = inner
            op = e.get("op")
            if op == "Not":
                tr = isconsttruthy(inner)
                if tr is not None:
                    return ebool(not tr)
            elif op == "Len":
                sb = asconstbytes(inner)
                if sb is not None:
                    return enum(len(sb))
            elif op == "Minus":
                nv = asconstnum(inner)
                if nv is not None and math.isfinite(nv):
                    return foldnumnode(-nv)
            return e
        if t == "AstExprBinary":
            l = walkexpr(e["left"])
            r = walkexpr(e["right"])
            e["left"], e["right"] = l, r
            op = e.get("op")
            if op == "Concat":
                lb, rb = asconstbytes(l), asconstbytes(r)
                if lb is not None and rb is not None and len(lb) + len(rb) <= 4096:
                    return estr(lb + rb)
            elif op == "And":
                tl = isconsttruthy(l)
                if tl is not None:
                    return r if tl else l
            elif op == "Or":
                tl = isconsttruthy(l)
                if tl is not None:
                    return l if tl else r
            else:
                ln, rn = asconstnum(l), asconstnum(r)
                if ln is not None and rn is not None and math.isfinite(ln) and math.isfinite(rn):
                    try:
                        res: float | None = None
                        if op == "Add": res = ln + rn
                        elif op == "Sub": res = ln - rn
                        elif op == "Mul": res = ln * rn
                        elif op == "Div" and rn != 0: res = ln / rn
                        elif op == "FloorDiv" and rn != 0: res = math.floor(ln / rn)
                        elif op == "Mod" and rn != 0: res = ln - math.floor(ln / rn) * rn
                        elif op == "Pow" and abs(rn) <= 64 and not (ln < 0 and not rn.is_integer()):
                            res = math.pow(ln, rn)
                        if res is not None and math.isfinite(res) and abs(res) < 1e15:
                            return foldnumnode(res)
                    except (OverflowError, ValueError, ZeroDivisionError):
                        pass
                    if op == "CompareEq": return ebool(ln == rn)
                    if op == "CompareNe": return ebool(ln != rn)
                    if op == "CompareLt": return ebool(ln < rn)
                    if op == "CompareLe": return ebool(ln <= rn)
                    if op == "CompareGt": return ebool(ln > rn)
                    if op == "CompareGe": return ebool(ln >= rn)
                lb, rb = asconstbytes(l), asconstbytes(r)
                if lb is not None and rb is not None:
                    if op == "CompareEq": return ebool(lb == rb)
                    if op == "CompareNe": return ebool(lb != rb)
                    if op == "CompareLt": return ebool(lb < rb)
                    if op == "CompareLe": return ebool(lb <= rb)
                    if op == "CompareGt": return ebool(lb > rb)
                    if op == "CompareGe": return ebool(lb >= rb)
            return e
        if t == "AstExprIndexName":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprIndexExpr":
            e["expr"] = walkexpr(e["expr"])
            e["index"] = walkexpr(e["index"])
        elif t == "AstExprCall":
            e["func"] = walkexpr(e["func"])
            e["args"] = [walkexpr(a) for a in e.get("args") or []]
        elif t == "AstExprTable":
            for it in e.get("items") or []:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = walkexpr(it["key"])
                it["value"] = walkexpr(it["value"])
        elif t == "AstExprFunction":
            if not e.get("skipnumobf"):
                walkblock(e["body"]["body"])
        elif t == "AstExprIfElse":
            e["condition"] = walkexpr(e["condition"])
            e["trueExpr"] = walkexpr(e["trueExpr"])
            e["falseExpr"] = walkexpr(e["falseExpr"])
            tc = isconsttruthy(e["condition"])
            if tc is not None:
                return e["trueExpr"] if tc else e["falseExpr"]
        elif t == "AstExprTypeAssertion":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprInterpString":
            e["expressions"] = [walkexpr(x) for x in e.get("expressions") or []]
        return e

    def walkblock(stats: list[dict[str, Any]]) -> None:
        for st in stats:
            if st.get("skipnumobf"):
                continue
            t = st.get("type")
            if t == "AstStatLocal":
                st["values"] = [walkexpr(v) for v in st.get("values") or []]
            elif t == "AstStatAssign":
                st["vars"] = [walkexpr(v) for v in st["vars"]]
                st["values"] = [walkexpr(v) for v in st["values"]]
            elif t == "AstStatCompoundAssign":
                st["var"] = walkexpr(st["var"])
                st["value"] = walkexpr(st["value"])
            elif t == "AstStatExpr":
                st["expr"] = walkexpr(st["expr"])
            elif t == "AstStatReturn":
                st["list"] = [walkexpr(v) for v in st.get("list") or []]
            elif t in ("AstStatLocalFunction", "AstStatFunction"):
                if not st["func"].get("skipnumobf"):
                    walkblock(st["func"]["body"]["body"])
            elif t == "AstStatIf":
                st["condition"] = walkexpr(st["condition"])
                walkblock(st["thenbody"]["body"])
                eb = st.get("elsebody")
                while eb is not None:
                    if eb["type"] == "AstStatIf":
                        eb["condition"] = walkexpr(eb["condition"])
                        walkblock(eb["thenbody"]["body"])
                        eb = eb.get("elsebody")
                    else:
                        walkblock(eb["body"])
                        eb = None
            elif t in ("AstStatWhile", "AstStatRepeat"):
                st["condition"] = walkexpr(st["condition"])
                walkblock(st["body"]["body"])
            elif t == "AstStatFor":
                st["from"] = walkexpr(st["from"])
                st["to"] = walkexpr(st["to"])
                if st.get("step") is not None:
                    st["step"] = walkexpr(st["step"])
                walkblock(st["body"]["body"])
            elif t == "AstStatForIn":
                st["values"] = [walkexpr(v) for v in st["values"]]
                walkblock(st["body"]["body"])
            elif t == "AstStatBlock":
                walkblock(st["body"])

    walkblock(root["body"])


def passdce(root: dict[str, Any]) -> None:
    def walkexpr(e: Any) -> None:
        if isinstance(e, dict):
            if e.get("type") == "AstExprFunction":
                if not e.get("skipcfftree"):
                    walkblock(e["body"]["body"])
                return
            for v in e.values():
                if isinstance(v, (dict, list)):
                    walkexpr(v)
        elif isinstance(e, list):
            for it in e:
                if isinstance(it, (dict, list)):
                    walkexpr(it)

    def walkblock(stats: list[dict[str, Any]]) -> None:
        out: list[dict[str, Any]] = []
        for st in stats:
            t = st.get("type")
            if t == "AstStatIf" and not st.get("skipcfftree"):
                walkexpr(st["condition"])
                walkblock(st["thenbody"]["body"])
                eb = st.get("elsebody")
                if eb is not None:
                    if eb["type"] == "AstStatIf":
                        tmp = [eb]
                        walkblock(tmp)
                        st["elsebody"] = {"type": "AstStatBlock", "body": tmp} if tmp else None
                    else:
                        walkblock(eb["body"])
                tc = isconsttruthy(st["condition"])
                if tc is True:
                    tb = st["thenbody"]["body"]
                    if tb:
                        out.append({"type": "AstStatBlock", "body": tb})
                        if tb[-1].get("type") in ("AstStatReturn", "AstStatBreak", "AstStatContinue"):
                            break
                    continue
                if tc is False:
                    eb2 = st.get("elsebody")
                    if eb2 is not None:
                        if eb2["type"] == "AstStatBlock" and eb2["body"]:
                            out.append(eb2)
                        elif eb2["type"] == "AstStatIf":
                            out.append(eb2)
                    continue
                out.append(st)
                continue
            if t == "AstStatWhile" and not st.get("skipcfftree"):
                walkexpr(st["condition"])
                tc = isconsttruthy(st["condition"])
                if tc is False:
                    continue
                walkblock(st["body"]["body"])
                out.append(st)
                continue
            if t == "AstStatBlock" and not st.get("skipcfftree"):
                walkblock(st["body"])
                if st["body"]:
                    out.append(st)
                continue
            if t in ("AstStatLocalFunction", "AstStatFunction"):
                if not st["func"].get("skipcfftree"):
                    walkblock(st["func"]["body"]["body"])
                out.append(st)
                continue
            if t in ("AstStatRepeat", "AstStatFor", "AstStatForIn"):
                walkexpr(st)
                walkblock(st["body"]["body"])
                out.append(st)
                continue
            walkexpr(st)
            out.append(st)
            if t in ("AstStatReturn", "AstStatBreak", "AstStatContinue"):
                break
        stats[:] = out

    walkblock(root["body"])


def buildb85helper(ug: uidgen, alphabet: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    lsb = ug.makelocal("mv_sb")
    lsc = ug.makelocal("mv_sc")
    ltc = ug.makelocal("mv_tc")
    lb85 = ug.makelocal("mv_b85")
    pe = ug.makelocal("e")
    lab = ug.makelocal("ab")
    lmp = ug.makelocal("mp")
    li = ug.makelocal("i")
    ln = ug.makelocal("n")
    lout = ug.makelocal("out")
    lp = ug.makelocal("p")
    lrem = ug.makelocal("rem")
    ltake = ug.makelocal("take")
    lv = ug.makelocal("v")
    lj = ug.makelocal("j")
    ld = ug.makelocal("d")
    lb0 = ug.makelocal("b0")
    lb1 = ug.makelocal("b1")
    lb2 = ug.makelocal("b2")
    lb3 = ug.makelocal("b3")

    def appendbyte(expr: dict[str, Any]) -> dict[str, Any]:
        return sassign(
            [eidx(eloc(lout), ebin("Add", eun("Len", eloc(lout)), enum(1, True), skipnum=True))],
            [expr],
        )

    b85fn = efn([pe], [
        slocal([lab, lmp], [estr(alphabet.encode("ascii"), True), etable([])]),
        sfor(li, enum(1, True), enum(85, True), [
            sassign(
                [eidx(eloc(lmp), ecall(eloc(lsb), [eloc(lab), eloc(li)]))],
                [ebin("Sub", eloc(li), enum(1, True), skipnum=True)],
            ),
        ]),
        slocal([ln, lout, lp], [eun("Len", eloc(pe)), etable([]), enum(1, True)]),
        swhile(ebin("CompareLe", eloc(lp), eloc(ln)), [
            slocal([lrem], [ebin("Add", ebin("Sub", eloc(ln), eloc(lp)), enum(1, True), skipnum=True)]),
            slocal([ltake], [eloc(lrem)]),
            sif(ebin("CompareGe", eloc(lrem), enum(5, True)), [
                sassign([eloc(ltake)], [enum(5, True)]),
            ], skipinv=True),
            sif(ebin("CompareLt", eloc(ltake), enum(2, True)), [
                sbreak(),
            ], skipinv=True),
            slocal([lv], [enum(0, True)]),
            sfor(lj, enum(0, True), enum(4, True), [
                slocal([ld], [enum(84, True)]),
                sif(ebin("CompareLt", eloc(lj), eloc(ltake)), [
                    sassign(
                        [eloc(ld)],
                        [eidx(eloc(lmp), ecall(eloc(lsb), [eloc(pe), ebin("Add", eloc(lp), eloc(lj), skipnum=True)]))],
                    ),
                ], skipinv=True),
                sif(eun("Not", eloc(ld)), [sreturn([estr(b"", True)])], skipinv=True),
                sassign([eloc(lv)], [ebin("Add", ebin("Mul", eloc(lv), enum(85, True), skipnum=True), eloc(ld), skipnum=True)]),
            ]),
            slocal([lb3], [ebin("Mod", eloc(lv), enum(256, True), skipnum=True)]),
            sassign([eloc(lv)], [ebin("Div", ebin("Sub", eloc(lv), eloc(lb3), skipnum=True), enum(256, True), skipnum=True)]),
            slocal([lb2], [ebin("Mod", eloc(lv), enum(256, True), skipnum=True)]),
            sassign([eloc(lv)], [ebin("Div", ebin("Sub", eloc(lv), eloc(lb2), skipnum=True), enum(256, True), skipnum=True)]),
            slocal([lb1], [ebin("Mod", eloc(lv), enum(256, True), skipnum=True)]),
            sassign([eloc(lv)], [ebin("Div", ebin("Sub", eloc(lv), eloc(lb1), skipnum=True), enum(256, True), skipnum=True)]),
            slocal([lb0], [ebin("Mod", eloc(lv), enum(256, True), skipnum=True)]),
            sif(
                ebin("CompareEq", eloc(ltake), enum(5, True)),
                [appendbyte(ecall(eloc(lsc), [eloc(lb0), eloc(lb1), eloc(lb2), eloc(lb3)]))],
                sif(
                    ebin("CompareEq", eloc(ltake), enum(4, True)),
                    [appendbyte(ecall(eloc(lsc), [eloc(lb0), eloc(lb1), eloc(lb2)]))],
                    sif(
                        ebin("CompareEq", eloc(ltake), enum(3, True)),
                        [appendbyte(ecall(eloc(lsc), [eloc(lb0), eloc(lb1)]))],
                        [appendbyte(ecall(eloc(lsc), [eloc(lb0)]))],
                        skipinv=True,
                    ),
                    skipinv=True,
                ),
                skipinv=True,
            ),
            sassign([eloc(lp)], [ebin("Add", eloc(lp), eloc(ltake), skipnum=True)]),
        ]),
        sreturn([ecall(eloc(ltc), [eloc(lout)])]),
    ], skipcff=True, skiploopoff=True, skipstrenc=True, skiphide=True, skipnumobf=True, skipinv=True)

    st1 = slocal(
        [lsb, lsc, ltc],
        [
            egrp(eidxname(eglob("string", True), "byte", True)),
            egrp(eidxname(eglob("string", True), "char", True)),
            egrp(eidxname(eglob("table", True), "concat", True)),
        ],
        skiphide=True, skipstrenc=True,
    )
    st2 = slocal([lb85], [egrp(b85fn)], skiphide=True, skipstrenc=True, skipcff=True, skiploopoff=True, skipnumobf=True, skipinv=True)
    return [st1, st2], lb85


def buildb64helper(ug: uidgen, rng: obfrng | None = None, alphabet: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    alpha = alphabet or (shuffled_b85_alphabet(rng) if rng is not None else B85_BASE_ALPHABET)
    return buildb85helper(ug, alpha)


def passconstantpool(root: dict[str, Any], ug: uidgen, rng: obfrng) -> None:
    poolloc = ug.makelocal("mv_pool")
    getterloc = ug.makelocal("mv_get")
    idxloc = ug.makelocal("mv_idx")
    offset = rng.randnonzero(-32768, 32767)
    usedkeys: set[int] = set()
    entries: list[tuple[int, dict[str, Any]]] = []
    dedup: dict[tuple[str, Any], int] = {}

    def allocconst(keytag: tuple[str, Any], exprnode: dict[str, Any]) -> dict[str, Any]:
        if keytag in dedup:
            tblkey = dedup[keytag]
        else:
            while True:
                k = rng.randint(-32768, 32767)
                if k not in usedkeys:
                    usedkeys.add(k)
                    tblkey = k
                    break
            dedup[keytag] = tblkey
            entries.append((tblkey, exprnode))
        return ecall(eloc(getterloc), [enum(tblkey - offset)])

    def transformexpr(e: dict[str, Any]) -> dict[str, Any]:
        t = e["type"]
        if t == "AstExprConstantString" and not e.get("skipstrenc"):
            val = e["value"]
            if len(val) > 0:
                return allocconst(("str", val), estr(val))
            return e
        if t == "AstExprConstantNumber" and not e.get("skipnumobf"):
            v = e["value"]
            if isinstance(v, (int, float)) and not math.isnan(v) and not math.isinf(v) and v != 0:
                return allocconst(("num", float(v)), enum(v))
            return e
        if t == "AstExprConstantBool":
            return allocconst(("bool", e["value"]), ebool(e["value"]))
        if t == "AstExprGroup":
            e["expr"] = transformexpr(e["expr"])
        elif t == "AstExprUnary":
            e["expr"] = transformexpr(e["expr"])
        elif t == "AstExprBinary":
            e["left"] = transformexpr(e["left"])
            e["right"] = transformexpr(e["right"])
        elif t == "AstExprIndexName":
            e["expr"] = transformexpr(e["expr"])
        elif t == "AstExprIndexExpr":
            e["expr"] = transformexpr(e["expr"])
            e["index"] = transformexpr(e["index"])
        elif t == "AstExprCall":
            e["func"] = transformexpr(e["func"])
            e["args"] = [transformexpr(a) for a in e["args"]]
        elif t == "AstExprTable":
            for it in e["items"]:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = transformexpr(it["key"])
                it["value"] = transformexpr(it["value"])
        elif t == "AstExprFunction":
            if not e.get("_skip_const_pool"):
                transformblock(e["body"]["body"])
        elif t == "AstExprIfElse":
            e["condition"] = transformexpr(e["condition"])
            e["trueExpr"] = transformexpr(e["trueExpr"])
            e["falseExpr"] = transformexpr(e["falseExpr"])
        elif t == "AstExprTypeAssertion":
            e["expr"] = transformexpr(e["expr"])
        return e

    def transformstat(st: dict[str, Any]) -> None:
        t = st["type"]
        if t == "AstStatLocal":
            st["values"] = [transformexpr(v) for v in st["values"]]
        elif t == "AstStatAssign":
            for lv in st["vars"]:
                if lv["type"] == "AstExprIndexExpr":
                    lv["expr"] = transformexpr(lv["expr"])
                    lv["index"] = transformexpr(lv["index"])
                elif lv["type"] == "AstExprIndexName":
                    lv["expr"] = transformexpr(lv["expr"])
            st["values"] = [transformexpr(v) for v in st["values"]]
        elif t == "AstStatCompoundAssign":
            st["value"] = transformexpr(st["value"])
        elif t == "AstStatExpr":
            st["expr"] = transformexpr(st["expr"])
        elif t == "AstStatReturn":
            st["list"] = [transformexpr(v) for v in st["list"]]
        elif t == "AstStatIf":
            st["condition"] = transformexpr(st["condition"])
            transformblock(st["thenbody"]["body"])
            eb = st.get("elsebody")
            if eb:
                if eb["type"] == "AstStatIf":
                    transformstat(eb)
                else:
                    transformblock(eb["body"])
        elif t in ("AstStatWhile", "AstStatRepeat"):
            st["condition"] = transformexpr(st["condition"])
            transformblock(st["body"]["body"])
        elif t == "AstStatFor":
            st["from"] = transformexpr(st["from"])
            st["to"] = transformexpr(st["to"])
            if st.get("step") is not None:
                st["step"] = transformexpr(st["step"])
            transformblock(st["body"]["body"])
        elif t == "AstStatForIn":
            st["values"] = [transformexpr(v) for v in st["values"]]
            transformblock(st["body"]["body"])
        elif t in ("AstStatLocalFunction", "AstStatFunction"):
            transformblock(st["func"]["body"]["body"])
        elif t == "AstStatBlock":
            transformblock(st["body"])

    def transformblock(stats: list[dict[str, Any]]) -> None:
        for s in stats:
            transformstat(s)

    oldbody = root["body"]
    transformblock(oldbody)
    if not entries:
        return

    rng.shuffle(entries)
    tblitems = [{"kind": "general", "key": enum(k), "value": v} for k, v in entries]
    getterfn = efn([idxloc], [
        sreturn([eidx(eloc(poolloc), ebin("Add", eloc(idxloc), enum(offset)))])
    ], skipcff=True)
    outerfn = efn([poolloc], [slocalfn(getterloc, getterfn)] + oldbody, vararg=True, skipcff=True)
    root["body"] = [sreturn([ecall(egrp(outerfn), [etable(tblitems), evararg()])])]


def ispurerepeatable(e: dict[str, Any]) -> bool:
    t = e["type"]
    if t in ("AstExprLocal", "AstExprGlobal"):
        return True
    if t == "AstExprIndexExpr":
        return ispurerepeatable(e["expr"]) and e["index"]["type"] in ("AstExprConstantString", "AstExprConstantNumber", "AstExprLocal")
    if t == "AstExprIndexName":
        return ispurerepeatable(e["expr"])
    return False


sandboxenvbuiltins = (
    "assert", "error", "ipairs", "next", "pairs", "pcall", "print", "rawequal",
    "rawget", "rawlen", "rawset", "select", "setmetatable", "getmetatable",
    "tonumber", "tostring", "type", "typeof", "unpack", "xpcall", "newproxy",
    "loadstring", "require", "tick", "time", "wait", "warn", "delay", "spawn",
    "bit32", "buffer", "coroutine", "debug", "math", "os", "string", "table",
    "task", "utf8", "vector", "game", "workspace", "script", "shared", "Enum",
    "Instance", "Vector2", "Vector3", "CFrame", "Color3", "UDim", "UDim2",
    "Rect", "BrickColor", "NumberRange", "NumberSequence", "ColorSequence",
    "TweenInfo", "RaycastParams", "OverlapParams", "_VERSION", "_G",
)


def buildenvwrapperexpr(referencedglobals: set[str]) -> dict[str, Any]:
    names = sorted(set(sandboxenvbuiltins) | referencedglobals)
    names = [nm for nm in names if nm and nm.isidentifier() and nm not in {
        "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
        "if", "in", "local", "nil", "not", "or", "repeat", "return", "then",
        "true", "until", "while",
    }]
    items = [
        {"kind": "general", "key": estr(nm, skipenc=True), "value": eglob(nm, skiphide=True)}
        for nm in names
    ]
    gfallback = ebin("Or", eglob("_G", skiphide=True), etable([]))
    mt = etable([{"kind": "record", "key": {"value": "__index"}, "value": gfallback}])
    return egrp(ecall(eglob("setmetatable", skiphide=True), [etable(items), mt]))


def passhideglobals(root: dict[str, Any], ug: uidgen, envwrapper: bool = False) -> None:
    envloc = ug.makelocal("mv_env")
    refglobals: set[str] = set()
    if envwrapper:
        def collectglobs(nd: Any) -> None:
            if isinstance(nd, dict):
                if nd.get("type") == "AstExprGlobal" and not nd.get("skiphide"):
                    refglobals.add(nd["global"])
                    return
                for v in nd.values():
                    if isinstance(v, (dict, list)):
                        collectglobs(v)
            elif isinstance(nd, list):
                for it in nd:
                    collectglobs(it)
        collectglobs(root["body"])
    changed = False

    def xformexpr(e: dict[str, Any]) -> dict[str, Any]:
        nonlocal changed
        if e.get("skiphide"):
            return e
        t = e["type"]
        if t == "AstExprGlobal":
            changed = True
            return eidx(eloc(envloc), estr(e["global"]))
        if t == "AstExprIndexName":
            base = xformexpr(e["expr"])
            changed = True
            return eidx(base, estr(e["index"]))
        if t == "AstExprCall":
            if e.get("self") and e["func"]["type"] == "AstExprIndexName" and not e["func"].get("skiphide"):
                rawbase = e["func"]["expr"]
                method = e["func"]["index"]
                args = [xformexpr(a) for a in e["args"]]
                if ispurerepeatable(rawbase):
                    b1 = xformexpr(rawbase)
                    b2 = copy.deepcopy(b1)
                    changed = True
                    return ecall(eidx(b1, estr(method)), [b2] + args, selfcall=False)
                rloc = ug.makelocal("mv_r")
                basex = xformexpr(rawbase)
                helperfn = efn(
                    [rloc],
                    [sreturn([ecall(
                        eidx(eloc(rloc), estr(method)),
                        [eloc(rloc), {"type": "AstExprVarargs"}],
                        selfcall=False,
                    )])],
                    vararg=True,
                    skipcff=True,
                    skipcfftree=True,
                )
                changed = True
                return ecall(egrp(helperfn), [basex] + args, selfcall=False)
            e["func"] = xformexpr(e["func"])
            e["args"] = [xformexpr(a) for a in e["args"]]
            return e
        if t == "AstExprGroup":
            e["expr"] = xformexpr(e["expr"])
        elif t == "AstExprUnary":
            e["expr"] = xformexpr(e["expr"])
        elif t == "AstExprBinary":
            e["left"] = xformexpr(e["left"])
            e["right"] = xformexpr(e["right"])
        elif t == "AstExprIndexExpr":
            e["expr"] = xformexpr(e["expr"])
            e["index"] = xformexpr(e["index"])
        elif t == "AstExprTable":
            for it in e["items"]:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = xformexpr(it["key"])
                it["value"] = xformexpr(it["value"])
        elif t == "AstExprFunction":
            if not e.get("skiphide"):
                xformblock(e["body"]["body"])
        elif t == "AstExprIfElse":
            e["condition"] = xformexpr(e["condition"])
            e["trueExpr"] = xformexpr(e["trueExpr"])
            e["falseExpr"] = xformexpr(e["falseExpr"])
        elif t == "AstExprTypeAssertion":
            e["expr"] = xformexpr(e["expr"])
        elif t == "AstExprInterpString":
            e["expressions"] = [xformexpr(x) for x in e.get("expressions") or []]
        elif t == "AstExprConstantString" and "_rt_key_expr" in e:
            e["_rt_key_expr"] = xformexpr(e["_rt_key_expr"])
        return e

    def xformlval(e: dict[str, Any]) -> dict[str, Any]:
        nonlocal changed
        if e.get("skiphide"):
            return e
        t = e["type"]
        if t == "AstExprGlobal":
            changed = True
            return eidx(eloc(envloc), estr(e["global"]))
        if t == "AstExprIndexName":
            changed = True
            return eidx(xformexpr(e["expr"]), estr(e["index"]))
        if t == "AstExprIndexExpr":
            e["expr"] = xformexpr(e["expr"])
            e["index"] = xformexpr(e["index"])
        return e

    def xformstat(st: dict[str, Any]) -> None:
        if st.get("skiphide"):
            return
        t = st["type"]
        if t == "AstStatLocal":
            st["values"] = [xformexpr(v) for v in st["values"]]
        elif t == "AstStatAssign":
            st["vars"] = [xformlval(v) for v in st["vars"]]
            st["values"] = [xformexpr(v) for v in st["values"]]
        elif t == "AstStatCompoundAssign":
            st["var"] = xformlval(st["var"])
            st["value"] = xformexpr(st["value"])
        elif t == "AstStatExpr":
            st["expr"] = xformexpr(st["expr"])
        elif t == "AstStatReturn":
            st["list"] = [xformexpr(v) for v in st["list"]]
        elif t == "AstStatIf":
            st["condition"] = xformexpr(st["condition"])
            xformblock(st["thenbody"]["body"])
            eb = st.get("elsebody")
            if eb:
                if eb["type"] == "AstStatIf":
                    xformstat(eb)
                else:
                    xformblock(eb["body"])
        elif t in ("AstStatWhile", "AstStatRepeat"):
            st["condition"] = xformexpr(st["condition"])
            xformblock(st["body"]["body"])
        elif t == "AstStatFor":
            st["from"] = xformexpr(st["from"])
            st["to"] = xformexpr(st["to"])
            if st.get("step") is not None:
                st["step"] = xformexpr(st["step"])
            xformblock(st["body"]["body"])
        elif t == "AstStatForIn":
            st["values"] = [xformexpr(v) for v in st["values"]]
            xformblock(st["body"]["body"])
        elif t == "AstStatLocalFunction":
            if not st["func"].get("skiphide"):
                xformblock(st["func"]["body"]["body"])
        elif t == "AstStatFunction":
            if st.get("skiphide") or st["func"].get("skiphide"):
                return
            fn = st["func"]
            selfloc = fn.get("self")
            if selfloc and st["name"].get("type") == "AstExprIndexName":
                selfloc["_explicit_self"] = True
                fn["args"] = [selfloc] + list(fn.get("args") or [])
                fn["self"] = None
                st["name"] = xformlval(eidxname(st["name"]["expr"], st["name"]["index"]))
                changed = True
            elif not selfloc:
                st["name"] = xformlval(st["name"])
            else:
                st["name"]["expr"] = xformexpr(st["name"]["expr"])
            xformblock(fn["body"]["body"])
        elif t == "AstStatBlock":
            xformblock(st["body"])

    def xformblock(stats: list[dict[str, Any]]) -> None:
        for s in stats:
            xformstat(s)

    xformblock(root["body"])
    if changed:
        envinit = buildenvwrapperexpr(refglobals) if envwrapper else egrp(ecall(eglob("getfenv", True), []))
        envdecl = slocal([envloc], [envinit], skiphide=True, skipstrenc=True)
        root["body"].insert(0, envdecl)


def passencryptstrings(
    root: dict[str, Any],
    ug: uidgen,
    rng: obfrng,
    cfg: obfuscationconfig,
    onlyforced: bool = False,
    emitunusedb64: bool = True,
) -> None:
    lch = ug.makelocal("mv_ch")
    lby = ug.makelocal("mv_by")
    lbx = ug.makelocal("mv_bx")
    ldec = ug.makelocal("mv_dec")
    pq = ug.makelocal("q")
    pg = ug.makelocal("g")
    la = ug.makelocal("a")
    ly = ug.makelocal("y")

    b85alpha = shuffled_b85_alphabet(rng)
    b64stats, lb64 = buildb85helper(ug, b85alpha)
    usedxor = False
    usedb64 = False

    def encryptstrnode(e: dict[str, Any]) -> dict[str, Any]:
        nonlocal usedxor, usedb64
        raw: bytes = e["value"] if isinstance(e["value"], (bytes, bytearray)) else str(e["value"]).encode("utf-8")
        if len(raw) == 0 or e.get("skipstrenc"):
            return e
        if onlyforced and not e.get("_force_str_enc"):
            return e
        usedxor = True
        if "_rt_key_bytes" in e and "_rt_key_expr" in e:
            key = e["_rt_key_bytes"]
            rtexpr = walkexpr(e["_rt_key_expr"])
            ct = xorrepeat(raw, key)
            rtstr = ecall(eglob("tostring"), [rtexpr])
            if len(raw) >= cfg.b64threshold:
                usedb64 = True
                return ecall(eloc(ldec), [
                    ecall(eloc(lb64), [estr(b85encode_custom(ct, b85alpha), True)], strsugar=True),
                    rtstr,
                ])
            return ecall(eloc(ldec), [estr(ct, True), rtstr])
        klen = xorkeylength(len(raw))
        key = rng.randbytes(klen)
        ct = xorrepeat(raw, key)
        if len(raw) >= cfg.b64threshold:
            usedb64 = True
            return ecall(eloc(ldec), [
                ecall(eloc(lb64), [estr(b85encode_custom(ct, b85alpha), True)], strsugar=True),
                ecall(eloc(lb64), [estr(b85encode_custom(key, b85alpha), True)], strsugar=True),
            ])
        return ecall(eloc(ldec), [estr(ct, True), estr(key, True)])

    def walkexpr(e: dict[str, Any]) -> dict[str, Any]:
        if e.get("skipstrenc"):
            return e
        t = e["type"]
        if t == "AstExprConstantString":
            return encryptstrnode(e)
        if t == "AstExprGroup":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprUnary":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprBinary":
            e["left"] = walkexpr(e["left"])
            e["right"] = walkexpr(e["right"])
        elif t == "AstExprIndexName":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprIndexExpr":
            e["expr"] = walkexpr(e["expr"])
            e["index"] = walkexpr(e["index"])
        elif t == "AstExprCall":
            e["func"] = walkexpr(e["func"])
            e["args"] = [walkexpr(a) for a in e["args"]]
            if e.get("_str_sugar") and e["args"] and e["args"][0]["type"] != "AstExprConstantString":
                e["_str_sugar"] = False
        elif t == "AstExprTable":
            for it in e["items"]:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = walkexpr(it["key"])
                it["value"] = walkexpr(it["value"])
        elif t == "AstExprFunction":
            if not e.get("skipstrenc"):
                walkblock(e["body"]["body"])
        elif t == "AstExprIfElse":
            e["condition"] = walkexpr(e["condition"])
            e["trueExpr"] = walkexpr(e["trueExpr"])
            e["falseExpr"] = walkexpr(e["falseExpr"])
        elif t == "AstExprTypeAssertion":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprInterpString":
            e["expressions"] = [walkexpr(x) for x in e.get("expressions") or []]
        return e

    def walkstat(st: dict[str, Any]) -> None:
        if st.get("skipstrenc"):
            return
        t = st["type"]
        if t == "AstStatLocal":
            st["values"] = [walkexpr(v) for v in st["values"]]
        elif t == "AstStatAssign":
            st["vars"] = [walkexpr(v) for v in st["vars"]]
            st["values"] = [walkexpr(v) for v in st["values"]]
        elif t == "AstStatCompoundAssign":
            st["var"] = walkexpr(st["var"])
            st["value"] = walkexpr(st["value"])
        elif t == "AstStatExpr":
            st["expr"] = walkexpr(st["expr"])
        elif t == "AstStatReturn":
            st["list"] = [walkexpr(v) for v in st["list"]]
        elif t == "AstStatIf":
            st["condition"] = walkexpr(st["condition"])
            walkblock(st["thenbody"]["body"])
            eb = st.get("elsebody")
            if eb:
                if eb["type"] == "AstStatIf":
                    walkstat(eb)
                else:
                    walkblock(eb["body"])
        elif t in ("AstStatWhile", "AstStatRepeat"):
            st["condition"] = walkexpr(st["condition"])
            walkblock(st["body"]["body"])
        elif t == "AstStatFor":
            st["from"] = walkexpr(st["from"])
            st["to"] = walkexpr(st["to"])
            if st.get("step") is not None:
                st["step"] = walkexpr(st["step"])
            walkblock(st["body"]["body"])
        elif t == "AstStatForIn":
            st["values"] = [walkexpr(v) for v in st["values"]]
            walkblock(st["body"]["body"])
        elif t == "AstStatLocalFunction":
            if not st["func"].get("skipstrenc"):
                walkblock(st["func"]["body"]["body"])
        elif t == "AstStatFunction":
            if not st.get("skipstrenc"):
                st["name"] = walkexpr(st["name"])
            if not st["func"].get("skipstrenc"):
                walkblock(st["func"]["body"]["body"])
        elif t == "AstStatBlock":
            walkblock(st["body"])

    def walkblock(stats: list[dict[str, Any]]) -> None:
        for s in stats:
            walkstat(s)

    insertat = 0
    if root["body"] and root["body"][0].get("skiphide") and len(root["body"][0].get("vars", [])) == 1:
        insertat = 1

    walkblock(root["body"])
    if not usedxor:
        return

    decfn = efn([pq, pg], [
        slocal([la], [estr(b"", True)]),
        sfor(ly, enum(0), ebin("Sub", eun("Len", eloc(pq)), enum(1)), [
            sassign([eloc(la)], [
                ebin("Concat", eloc(la), ecall(eloc(lch), [
                    ecall(eloc(lbx), [
                        ecall(eloc(lby), [eloc(pq), ebin("Add", eloc(ly), enum(1))]),
                        ecall(eloc(lby), [eloc(pg), ebin("Add", ebin("Mod", eloc(ly), eun("Len", eloc(pg))), enum(1))]),
                    ])
                ]))
            ])
        ]),
        sreturn([eloc(la)]),
    ], skipstrenc=True, skiphide=True, isxordec=True)

    helpers = [
        slocal([lch, lby, lbx], [
            egrp(eidxname(eglob("string", True), "char", True)),
            egrp(eidxname(eglob("string", True), "byte", True)),
            egrp(eidxname(eglob("bit32", True), "bxor", True)),
        ], skipstrenc=True, skiphide=True),
        slocal([ldec], [decfn], skipstrenc=True, skiphide=True),
    ]
    if usedb64 or (emitunusedb64 and cfg.alwaysemitb64helper):
        helpers.extend(b64stats)
    root["body"][insertat:insertat] = helpers


def replacelocalrefs(node: Any, targetuid: int, replacementfn) -> Any:
    if isinstance(node, dict):
        t = node.get("type")
        if t == "AstExprLocal" and node["local"].get("_uid") == targetuid:
            return replacementfn()
        for k, v in list(node.items()):
            if k in ("local", "var", "vars", "args", "name") and t in ("AstStatLocal", "AstStatFor", "AstStatForIn", "AstExprFunction", "AstStatLocalFunction"):
                continue
            if isinstance(v, dict):
                node[k] = replacelocalrefs(v, targetuid, replacementfn)
            elif isinstance(v, list):
                node[k] = [replacelocalrefs(it, targetuid, replacementfn) for it in v]
    elif isinstance(node, list):
        return [replacelocalrefs(it, targetuid, replacementfn) for it in node]
    return node


def passloopoffset(root: dict[str, Any], rng: obfrng) -> None:
    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("skiploopoff"):
                return
            t = node.get("type")
            if t == "AstStatFor":
                walk(node["body"])
                step = node.get("step")
                stepisone = (step is None) or (step.get("type") == "AstExprConstantNumber" and step.get("value") == 1)
                if stepisone:
                    k = rng.randint(1, 255)
                    frm = node["from"]
                    to = node["to"]
                    if frm["type"] == "AstExprConstantNumber" and isinstance(frm["value"], (int, float)) and float(frm["value"]).is_integer():
                        node["from"] = enum(int(frm["value"]) + k)
                    else:
                        node["from"] = ebin("Add", egrp(frm), enum(k))
                    node["to"] = ebin("Add", egrp(to), enum(k))
                    uid = node["var"]["_uid"]
                    varref = node["var"]
                    replacelocalrefs(
                        node["body"]["body"],
                        uid,
                        lambda: egrp(ebin("Sub", eloc(varref), enum(k))),
                    )
                return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    walk(it)

    walk(root)


def passinvertbranches(root: dict[str, Any], rng: obfrng, prob: float = 0.5) -> None:
    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("skipinv"):
                return
            if node.get("type") == "AstStatIf":
                walk(node["thenbody"])
                eb = node.get("elsebody")
                if eb is not None:
                    walk(eb)
                if eb is None or eb.get("type") == "AstStatBlock":
                    if rng.random() < prob:
                        node["condition"] = eun("Not", node["condition"], forceparen=True)
                        oldthen = node["thenbody"]
                        node["thenbody"] = eb if eb is not None else sblock([])
                        node["elsebody"] = oldthen
                return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    walk(it)

    walk(root)


def collectcaptureduids(stats: list[dict[str, Any]]) -> set[int]:
    outerdefs: set[int] = set()
    captured: set[int] = set()

    def scandefs(nd: Any) -> None:
        if isinstance(nd, dict):
            t = nd.get("type")
            if t == "AstExprFunction":
                return
            if t == "AstStatLocal":
                for v in nd["vars"]: outerdefs.add(v["_uid"])
            elif t == "AstStatFor":
                outerdefs.add(nd["var"]["_uid"])
            elif t == "AstStatForIn":
                for v in nd["vars"]: outerdefs.add(v["_uid"])
            elif t == "AstStatLocalFunction":
                outerdefs.add(nd["name"]["_uid"])
                return
            for v in nd.values():
                if isinstance(v, (dict, list)): scandefs(v)
        elif isinstance(nd, list):
            for it in nd: scandefs(it)

    def scanrefsinfn(nd: Any) -> None:
        if isinstance(nd, dict):
            if nd.get("type") == "AstExprLocal":
                u = nd["local"].get("_uid")
                if u in outerdefs:
                    captured.add(u)
            for v in nd.values():
                if isinstance(v, (dict, list)): scanrefsinfn(v)
        elif isinstance(nd, list):
            for it in nd: scanrefsinfn(it)

    def findfns(nd: Any) -> None:
        if isinstance(nd, dict):
            if nd.get("type") == "AstExprFunction":
                scanrefsinfn(nd["body"])
                return
            for v in nd.values():
                if isinstance(v, (dict, list)): findfns(v)
        elif isinstance(nd, list):
            for it in nd: findfns(it)

    scandefs(stats)
    findfns(stats)
    return captured


def hascontrolflow(stats: list[dict[str, Any]]) -> bool:
    for s in stats:
        if s["type"] in ("AstStatIf", "AstStatWhile", "AstStatRepeat", "AstStatFor", "AstStatForIn"):
            return True
    return len(stats) >= 4


class cffbuilder:
    def __init__(
        self,
        ug: uidgen,
        rng: obfrng,
        cfg: obfuscationconfig,
        bxorloc: dict[str, Any],
        getmtloc: dict[str, Any] | None,
        pairsloc: dict[str, Any] | None,
        typeloc: dict[str, Any] | None,
        usedglobals: set[str],
    ):
        self.ug = ug
        self.rng = rng
        self.cfg = cfg
        self.bxorloc = bxorloc
        self.getmtloc = getmtloc
        self.pairsloc = pairsloc
        self.typeloc = typeloc
        self.usedglobals = usedglobals

        self.usedstates: set[int] = set()
        self.usedcacheids: set[int] = set()
        self.blocks: dict[int, list[dict[str, Any]]] = {}

        self.fnloc = ug.makelocal("mv_cf_fn")
        self.cacheloc = ug.makelocal("mv_cf_cache")
        self.stateloc = ug.makelocal("mv_cf_st")
        self.cffmode = rng.randint(0, 2)
        self.k1 = rng.randint(0, 65535)
        self.k2 = rng.randint(0, 65535)
        self.k3 = rng.randint(0, 32767)
        perm = [0, 1, 2]
        rng.shuffle(perm)
        self.pk, self.pa, self.pb = perm[0], perm[1], perm[2]

        self.hoisted: list[dict[str, Any]] = []
        self.hoisteduids: set[int] = set()
        self.tableloc: dict[str, Any] | None = None
        self.uidtoslot: dict[int, int] = {}
        self.boxeduids: set[int] = set()
        self.uidtoloc: dict[int, dict[str, Any]] = {}

    def newstate(self) -> int:
        while True:
            s = self.rng.randint(1, 65535)
            if s not in self.usedstates:
                self.usedstates.add(s)
                return s

    def addblock(self, stmts: list[dict[str, Any]] | None = None) -> int:
        sid = self.newstate()
        self.blocks[sid] = stmts if stmts is not None else []
        return sid

    def stateexpr(self, target: int, forcedirect: bool = False) -> dict[str, Any]:
        if self.cfg.cffmanglenext and not forcedirect and self.rng.random() < self.cfg.cffcacheprob:
            while True:
                cid = self.rng.randint(-32768, 32767)
                if cid not in self.usedcacheids:
                    self.usedcacheids.add(cid)
                    break
            if self.cffmode == 0:
                total = target + self.k3
                r = self.rng.randint(0, total)
                aarg = (total - r) ^ self.k1
                barg = r ^ self.k2
            elif self.cffmode == 1:
                r = self.rng.randint(0, target)
                aarg = (target - r) ^ self.k1
                barg = r + self.k2
            else:
                r = self.rng.randint(0, 65535)
                aarg = target + r + self.k1 + self.k3
                barg = r + self.k2
            args = [None, None, None]
            args[self.pk] = enum(cid, skipobf=True)
            args[self.pa] = enum(aarg, skipobf=True)
            args[self.pb] = enum(barg, skipobf=True)
            return ebin(
                "Or",
                eidx(eloc(self.cacheloc), enum(cid, skipobf=True)),
                ecall(eloc(self.fnloc), args, skipnum=True),
                skipnum=True,
            )
        return enum(target)

    def setstate(self, target: int, withcontinue: bool = False) -> list[dict[str, Any]]:
        out = [sassign([eloc(self.stateloc)], [self.stateexpr(target)])]
        if withcontinue:
            out.append(scontinue())
        return out

    def reglocal(self, loc: dict[str, Any]) -> None:
        uid = loc["_uid"]
        if uid not in self.hoisteduids:
            self.hoisteduids.add(uid)
            self.hoisted.append(loc)
            self.uidtoloc[uid] = loc

    def alloctemp(self, prefix: str = "t") -> dict[str, Any]:
        loc = self.ug.makelocal(f"mv_{prefix}")
        self.reglocal(loc)
        return loc

    def lvalfor(self, loc: dict[str, Any]) -> dict[str, Any]:
        uid = loc["_uid"]
        if uid in self.boxeduids:
            return eidx(eloc(loc), enum(1, skipobf=True))
        if self.tableloc is not None and uid in self.uidtoslot:
            return eidx(eloc(self.tableloc), enum(self.uidtoslot[uid], skipobf=True))
        return eloc(loc)

    def rewriterefs(self, node: Any, insideclosure: bool = False) -> Any:
        if isinstance(node, dict):
            t = node.get("type")
            if t == "AstExprLocal":
                u = node["local"].get("_uid")
                if u in self.boxeduids:
                    return eidx(eloc(self.uidtoloc[u]), enum(1, skipobf=True))
                if self.tableloc is not None and u in self.uidtoslot:
                    return eidx(eloc(self.tableloc), enum(self.uidtoslot[u], skipobf=True))
                return node
            if t == "AstExprFunction" and not insideclosure and self.boxeduids:
                usedb: list[int] = []
                seenb: set[int] = set()
                def findb(nd: Any) -> None:
                    if isinstance(nd, dict):
                        if nd.get("type") == "AstExprLocal":
                            u = nd["local"].get("_uid")
                            if u in self.boxeduids and u not in seenb:
                                seenb.add(u); usedb.append(u)
                            return
                        for v in nd.values():
                            if isinstance(v, (dict, list)): findb(v)
                    elif isinstance(nd, list):
                        for it in nd: findb(it)
                findb(node["body"])
                node["body"] = self.rewriterefs(node["body"], insideclosure=True)
                if usedb:
                    params = []
                    args = []
                    submap: dict[int, dict[str, Any]] = {}
                    for u in usedb:
                        p = self.ug.makelocal("mv_cap")
                        params.append(p)
                        args.append(eloc(self.uidtoloc[u]))
                        submap[u] = p
                    def rebindbox(nd: Any) -> None:
                        if isinstance(nd, dict):
                            if nd.get("type") == "AstExprLocal":
                                u = nd["local"].get("_uid")
                                if u in submap:
                                    nd["local"] = submap[u]
                                return
                            for v in nd.values():
                                if isinstance(v, (dict, list)): rebindbox(v)
                        elif isinstance(nd, list):
                            for it in nd: rebindbox(it)
                    rebindbox(node["body"])
                    wrapper = efn(params, [sreturn([node])], skipcff=True)
                    return ecall(egrp(wrapper), args)
                return node
            for k, v in list(node.items()):
                if k in ("local", "var", "vars", "args", "name") and t in (
                    "AstStatLocal", "AstStatFor", "AstStatForIn", "AstExprFunction", "AstStatLocalFunction"
                ):
                    continue
                if isinstance(v, dict):
                    node[k] = self.rewriterefs(v, insideclosure)
                elif isinstance(v, list):
                    node[k] = [self.rewriterefs(it, insideclosure) for it in v]
        elif isinstance(node, list):
            return [self.rewriterefs(it, insideclosure) for it in node]
        return node

    def mergetailassign(self, stmts: list[dict[str, Any]], target: int) -> list[dict[str, Any]]:
        stexpr = self.stateexpr(target)
        if stmts and stmts[-1]["type"] == "AstStatAssign":
            last = stmts[-1]
            if len(last["vars"]) == len(last["values"]):
                rhslast = last["values"][-1]
                if rhslast["type"] not in ("AstExprCall", "AstExprVarargs") and len(last["vars"]) <= 3:
                    lhsok = all(v["type"] == "AstExprLocal" or (
                        v["type"] == "AstExprIndexExpr" and self.tableloc is not None
                        and v["expr"]["type"] == "AstExprLocal" and v["expr"]["local"]["_uid"] == self.tableloc["_uid"]
                    ) for v in last["vars"])
                    if lhsok:
                        pairs = list(zip(last["vars"], last["values"]))
                        pairs.append((eloc(self.stateloc), stexpr))
                        self.rng.shuffle(pairs)
                        stmts[-1] = sassign([p[0] for p in pairs], [p[1] for p in pairs])
                        return stmts
        stmts.append(sassign([eloc(self.stateloc)], [stexpr]))
        return stmts

    def lowerseq(self, stats: list[dict[str, Any]], nextstate: int, breaks: int | None, conts: int | None) -> int:
        if not stats:
            return nextstate
        curnext = nextstate
        freshforinit: int | None = None
        i = len(stats) - 1
        while i >= 0:
            st = stats[i]
            t = st["type"]
            prevforinit = freshforinit
            freshforinit = None
            if t == "AstStatBlock":
                curnext = self.lowerseq(st["body"], curnext, breaks, conts)
            elif t == "AstStatReturn":
                st["list"] = self.rewriterefs(st["list"])
                curnext = self.addblock([st])
            elif t == "AstStatBreak":
                if breaks is None:
                    curnext = self.addblock([st])
                else:
                    curnext = self.addblock(self.setstate(breaks, withcontinue=True))
            elif t == "AstStatContinue":
                if conts is None:
                    curnext = self.addblock([st])
                else:
                    curnext = self.addblock(self.setstate(conts, withcontinue=True))
            elif t == "AstStatIf":
                curnext = self.lowerif(st, curnext, breaks, conts)
            elif t == "AstStatWhile":
                cond = self.rewriterefs(st["condition"])
                if cond.get("type") == "AstExprConstantBool" and cond.get("value") is True:
                    heads = self.newstate()
                    bodystats = st["body"]["body"]
                    bodys = self.lowerseq(bodystats, heads, curnext, heads)
                    firstt = bodystats[0]["type"] if bodystats else ""
                    if (
                        bodys != heads
                        and bodys in self.blocks
                        and firstt not in ("AstStatWhile", "AstStatRepeat", "AstStatFor", "AstStatForIn")
                    ):
                        self.blocks[heads] = self.blocks.pop(bodys)
                    else:
                        self.blocks[heads] = self.setstate(bodys, True)
                    curnext = heads
                else:
                    conds = self.newstate()
                    bodys = self.lowerseq(st["body"]["body"], conds, curnext, conds)
                    self.blocks[conds] = [
                        sif(cond, self.setstate(bodys, True), self.setstate(curnext, True), skipinv=True)
                    ]
                    curnext = conds
            elif t == "AstStatRepeat":
                conds = self.newstate()
                bodys = self.lowerseq(st["body"]["body"], conds, curnext, conds)
                cond = self.rewriterefs(st["condition"])
                self.blocks[conds] = [
                    sif(cond, self.setstate(curnext, True), self.setstate(bodys, True), skipinv=True)
                ]
                curnext = bodys
            elif t == "AstStatFor":
                curnext = self.lowerfornum(st, curnext)
                freshforinit = curnext
            elif t == "AstStatForIn":
                curnext = self.lowerforin(st, curnext)
            elif t == "AstStatLocal":
                vals = [self.rewriterefs(v) for v in st["values"]]
                for v in st["vars"]:
                    self.reglocal(v)
                outstats: list[dict[str, Any]] = []
                if any(v["_uid"] in self.boxeduids for v in st["vars"]):
                    tmps = [self.alloctemp("bx") for unused in st["vars"]]
                    if vals:
                        outstats.append(sassign([self.lvalfor(tv) for tv in tmps], vals))
                    else:
                        outstats.append(sassign([self.lvalfor(tv) for tv in tmps], [enil() for unused in tmps]))
                    for v, tv in zip(st["vars"], tmps):
                        if v["_uid"] in self.boxeduids:
                            outstats.append(sassign([eloc(v)], [etable([{"kind": "list", "value": self.lvalfor(tv)}])]))
                        else:
                            outstats.append(sassign([self.lvalfor(v)], [self.lvalfor(tv)]))
                else:
                    lvals = [self.lvalfor(v) for v in st["vars"]]
                    if vals:
                        outstats.append(sassign(lvals, vals))
                    else:
                        outstats.append(sassign(lvals, [enil() for unused in lvals]))
                if prevforinit is not None and prevforinit == curnext and len(outstats) == 1:
                    self.blocks[curnext] = outstats + self.blocks[curnext]
                else:
                    curnext = self.addblock(self.mergetailassign(outstats, curnext))
            elif t == "AstStatLocalFunction":
                self.reglocal(st["name"])
                self.rewriterefs(st["func"]["body"])
                if st["name"]["_uid"] in self.boxeduids:
                    sinit = sassign([eloc(st["name"])], [etable([])])
                    sset = sassign([eidx(eloc(st["name"]), enum(1, True))], [st["func"]])
                    curnext = self.addblock(self.mergetailassign([sinit, sset], curnext))
                else:
                    sset = sassign([self.lvalfor(st["name"])], [st["func"]])
                    curnext = self.addblock(self.mergetailassign([sset], curnext))
            elif t == "AstStatFunction":
                self.rewriterefs(st["name"])
                self.rewriterefs(st["func"]["body"])
                curnext = self.addblock(self.mergetailassign([st], curnext))
            elif t in ("AstStatAssign", "AstStatCompoundAssign", "AstStatExpr"):
                self.rewriterefs(st)
                curnext = self.addblock(self.mergetailassign([st], curnext))
            else:
                pass
            i -= 1
        return curnext

    def lowerif(self, st: dict[str, Any], afters: int, breaks: int | None, conts: int | None) -> int:
        branches: list[tuple[dict[str, Any], int]] = []
        cur: dict[str, Any] | None = st
        elses = afters
        while cur is not None and cur["type"] == "AstStatIf":
            cond = self.rewriterefs(cur["condition"])
            ts = self.lowerseq(cur["thenbody"]["body"], afters, breaks, conts)
            branches.append((cond, ts))
            eb = cur.get("elsebody")
            if eb is None:
                cur = None
            elif eb["type"] == "AstStatIf":
                cur = eb
            else:
                elses = self.lowerseq(eb["body"], afters, breaks, conts)
                cur = None

        node = None
        if elses != afters:
            node = sblock(self.setstate(elses, True))
        for cond, ts in reversed(branches):
            node = sif(cond, self.setstate(ts, True), node, skipinv=True)
        stmts = [node]
        if elses == afters:
            stmts.extend(self.setstate(afters, False))
        return self.addblock(stmts)

    def lowerfornum(self, st: dict[str, Any], afters: int) -> int:
        varloc = st["var"]
        self.reglocal(varloc)
        idxl = self.alloctemp("fi")
        liml = self.alloctemp("fl")
        stpl = self.alloctemp("fs")

        frm = self.rewriterefs(st["from"])
        to = self.rewriterefs(st["to"])
        stp = self.rewriterefs(st["step"]) if st.get("step") is not None else enum(1, skipobf=True)

        checks = self.newstate()
        incs = self.newstate()
        bodys = self.lowerseq(st["body"]["body"], incs, afters, incs)

        if varloc["_uid"] in self.boxeduids:
            boxs = self.addblock(
                self.mergetailassign(
                    [sassign([eloc(varloc)], [etable([{"kind": "list", "value": self.lvalfor(idxl)}])])],
                    bodys,
                )
            )
            bodyentry = boxs
        else:
            bodyentry = bodys

        incstmts = [
            sassign([self.lvalfor(idxl)], [ebin("Add", self.lvalfor(idxl), self.lvalfor(stpl))]),
        ]
        if varloc["_uid"] not in self.boxeduids:
            incstmts.append(sassign([self.lvalfor(varloc)], [self.lvalfor(idxl)]))
        incstmts.append(
            sif(ebin("CompareNe", self.lvalfor(idxl), self.lvalfor(idxl)),
                 self.setstate(afters), self.setstate(checks), skipinv=True)
        )
        self.blocks[incs] = incstmts

        condpos = egrp(ebin("And", ebin("CompareGe", self.lvalfor(stpl), enum(0, True)),
                               ebin("CompareGt", self.lvalfor(idxl), self.lvalfor(liml))))
        condneg = egrp(ebin("And",
                               egrp(ebin("Or", ebin("CompareLt", self.lvalfor(stpl), enum(0, True)),
                                           ebin("CompareNe", self.lvalfor(stpl), self.lvalfor(stpl)))),
                               ebin("CompareLt", self.lvalfor(idxl), self.lvalfor(liml))))
        self.blocks[checks] = [
            sif(ebin("Or", condpos, condneg),
                 self.setstate(afters), self.setstate(bodyentry), skipinv=True)
        ]

        nanstmts = []
        if varloc["_uid"] not in self.boxeduids:
            nanstmts.append(sassign([self.lvalfor(varloc)], [self.lvalfor(idxl)]))
        nanstmts.append(
            sif(ebin("CompareNe", self.lvalfor(liml), self.lvalfor(liml)),
                 self.setstate(afters), self.setstate(checks), skipinv=True)
        )
        nans = self.addblock(nanstmts)

        pairs = [
            (self.lvalfor(idxl), frm),
            (self.lvalfor(liml), to),
            (self.lvalfor(stpl), stp),
            (eloc(self.stateloc), self.stateexpr(nans)),
        ]
        self.rng.shuffle(pairs)
        return self.addblock([sassign([p[0] for p in pairs], [p[1] for p in pairs])])

    def lowerforin(self, st: dict[str, Any], afters: int) -> int:
        self.usedglobals.update(("getmetatable", "pairs", "type"))
        iterfn = self.alloctemp("gf")
        iterst = self.alloctemp("gs")
        iterctl = self.alloctemp("gc")
        mttmp = self.alloctemp("gm")
        loopvars = st["vars"]
        for v in loopvars:
            self.reglocal(v)

        vals = [self.rewriterefs(v) for v in st["values"]]
        steps = self.newstate()
        forbody = st["body"]["body"]
        if forbody and all(s.get("type") in ("AstStatAssign", "AstStatCompoundAssign", "AstStatExpr") for s in forbody):
            for s in forbody:
                self.rewriterefs(s)
            bodys = self.addblock(self.mergetailassign(list(forbody), steps))
        else:
            bodys = self.lowerseq(forbody, steps, afters, steps)

        if any(v["_uid"] in self.boxeduids for v in loopvars):
            tmps = [self.alloctemp("gv") for unused in loopvars]
            calllhs = [self.lvalfor(tv) for tv in tmps]
            firstref = self.lvalfor(tmps[0])
            boxstmts = []
            for v, tv in zip(loopvars, tmps):
                if v["_uid"] in self.boxeduids:
                    boxstmts.append(sassign([eloc(v)], [etable([{"kind": "list", "value": self.lvalfor(tv)}])]))
                else:
                    boxstmts.append(sassign([self.lvalfor(v)], [self.lvalfor(tv)]))
            bodyentry = self.addblock(self.mergetailassign(boxstmts, bodys))
        else:
            calllhs = [self.lvalfor(v) for v in loopvars]
            firstref = self.lvalfor(loopvars[0])
            bodyentry = bodys

        self.blocks[steps] = [
            sassign(calllhs, [ecall(self.lvalfor(iterfn), [self.lvalfor(iterst), self.lvalfor(iterctl)])]),
            sassign([self.lvalfor(iterctl)], [copy.deepcopy(firstref)]),
            sif(ebin("CompareEq", copy.deepcopy(firstref), enil()),
                 self.setstate(afters, True), self.setstate(bodyentry, True), skipinv=True),
        ]

        useiters = self.addblock([
            sassign([self.lvalfor(iterfn), self.lvalfor(iterst), self.lvalfor(iterctl)],
                     [ecall(eidxname(self.lvalfor(mttmp), "__iter", True), [self.lvalfor(iterfn)])]),
            *self.setstate(steps),
        ])
        usepairss = self.addblock([
            sassign([self.lvalfor(iterfn), self.lvalfor(iterst), self.lvalfor(iterctl)],
                     [ecall(eloc(self.pairsloc), [self.lvalfor(iterfn)])]),
            *self.setstate(steps),
        ])
        condmt = ebin(
            "And",
            ebin("CompareNe", self.lvalfor(mttmp), enil()),
            ebin("CompareNe", eidxname(self.lvalfor(mttmp), "__iter", True), enil()),
        )
        condtbl = ebin(
            "CompareEq",
            ecall(eloc(self.typeloc), [self.lvalfor(iterfn)]),
            estr(b"table", True),
        )
        if self.cfg.encryptstrings and self.rng.random() < 0.583:
            checktbls = self.addblock([
                sif(condtbl, self.setstate(usepairss, True), self.setstate(steps, True), skipinv=True),
                *self.setstate(steps),
            ])
            checkmts = self.addblock([
                sassign([self.lvalfor(mttmp)], [ecall(eloc(self.getmtloc), [self.lvalfor(iterfn)])]),
                sif(condmt, self.setstate(useiters, True), self.setstate(checktbls, True), skipinv=True),
            ])
        else:
            checkmts = self.addblock([
                sassign([self.lvalfor(mttmp)], [ecall(eloc(self.getmtloc), [self.lvalfor(iterfn)])]),
                sif(condmt, self.setstate(useiters, True),
                     sif(condtbl, self.setstate(usepairss, True), None, skipinv=True), skipinv=True),
                *self.setstate(steps),
            ])
        inits = self.addblock([
            sassign([self.lvalfor(iterfn), self.lvalfor(iterst), self.lvalfor(iterctl)], vals),
            sif(ebin("CompareNe", ecall(eloc(self.typeloc), [self.lvalfor(iterfn)]), estr(b"function", True)),
                 self.setstate(checkmts, True), None, skipinv=True),
            *self.setstate(steps),
        ])
        return inits

    def buildbst(self, sortedids: list[int]) -> list[dict[str, Any]]:
        n = len(sortedids)
        if n == 1:
            return self.blocks[sortedids[0]]
        mid = (n - 1) // 2
        leftids = sortedids[: mid + 1]
        rightids = sortedids[mid + 1 :]
        pivotlo = leftids[-1]
        pivothi = rightids[0]
        r = self.rng.random()
        if r < 0.26:
            cond = ebin("CompareLe", eloc(self.stateloc), enum(pivotlo))
            tb, eb = self.buildbst(leftids), self.buildbst(rightids)
        elif r < 0.65:
            cond = ebin("CompareGt", eloc(self.stateloc), enum(pivotlo))
            tb, eb = self.buildbst(rightids), self.buildbst(leftids)
        elif r < 0.85:
            cond = ebin("CompareLt", eloc(self.stateloc), enum(pivothi))
            tb, eb = self.buildbst(leftids), self.buildbst(rightids)
        else:
            cond = ebin("CompareGe", eloc(self.stateloc), enum(pivothi))
            tb, eb = self.buildbst(rightids), self.buildbst(leftids)

        elsenode: Any = eb[0] if (len(eb) == 1 and eb[0]["type"] == "AstStatIf") else sblock(eb)
        return [sif(cond, tb, elsenode, skipinv=True)]

    def flatten(self, body: list[dict[str, Any]], exitbridge: bool = False) -> list[dict[str, Any]]:
        if self.cffmode in (0, 1):
            self.usedglobals.add("bxor")
        captured = collectcaptureduids(body)
        loopdefs: set[int] = set()
        def findloopdefs(nd: Any, inloop: bool) -> None:
            if isinstance(nd, dict):
                t = nd.get("type")
                if t == "AstExprFunction": return
                nl = inloop or t in ("AstStatFor", "AstStatForIn", "AstStatWhile", "AstStatRepeat")
                if nl:
                    if t == "AstStatLocal":
                        for v in nd["vars"]: loopdefs.add(v["_uid"])
                    elif t == "AstStatFor": loopdefs.add(nd["var"]["_uid"])
                    elif t == "AstStatForIn":
                        for v in nd["vars"]: loopdefs.add(v["_uid"])
                    elif t == "AstStatLocalFunction": loopdefs.add(nd["name"]["_uid"])
                for v in nd.values():
                    if isinstance(v, (dict, list)): findloopdefs(v, nl)
            elif isinstance(nd, list):
                for it in nd: findloopdefs(it, inloop)
        findloopdefs(body, False)
        self.boxeduids = captured & loopdefs

        alldefs: list[dict[str, Any]] = []
        seend: set[int] = set()
        def collectall(nd: Any) -> None:
            if isinstance(nd, dict):
                t = nd.get("type")
                if t == "AstExprFunction": return
                for key in ("vars",):
                    if t in ("AstStatLocal", "AstStatForIn"):
                        for v in nd[key]:
                            if v["_uid"] not in seend:
                                seend.add(v["_uid"]); alldefs.append(v)
                if t == "AstStatFor" and nd["var"]["_uid"] not in seend:
                    seend.add(nd["var"]["_uid"]); alldefs.append(nd["var"])
                if t == "AstStatLocalFunction" and nd["name"]["_uid"] not in seend:
                    seend.add(nd["name"]["_uid"]); alldefs.append(nd["name"])
                for v in nd.values():
                    if isinstance(v, (dict, list)): collectall(v)
            elif isinstance(nd, list):
                for it in nd: collectall(it)
        collectall(body)
        for v in alldefs:
            self.uidtoloc[v["_uid"]] = v

        usetable = (len(alldefs) > 100) or (len(alldefs) <= self.cfg.cfftablelocalsthreshold and not captured and self.rng.random() < 0.5)
        if usetable:
            self.tableloc = self.ug.makelocal("mv_st_tbl")
            slot = 1
            for v in alldefs:
                if v["_uid"] not in self.boxeduids:
                    self.uidtoslot[v["_uid"]] = slot
                    self.uidtoloc[v["_uid"]] = v
                    slot += 1
            origalloc = self.alloctemp
            def tblalloc(prefix: str = "t") -> dict[str, Any]:
                nonlocal slot
                loc = self.ug.makelocal(f"mv_{prefix}")
                self.uidtoslot[loc["_uid"]] = slot
                self.uidtoloc[loc["_uid"]] = loc
                slot += 1
                return loc
            self.alloctemp = tblalloc

        exits = self.newstate()
        tails = self.addblock(self.setstate(exits, withcontinue=True)) if exitbridge else exits
        entrys = self.lowerseq(body, tails, None, None)

        declvars = [self.fnloc, self.cacheloc, self.stateloc]
        if self.tableloc is not None:
            declvars.append(self.tableloc)
            for v in self.hoisted:
                if v["_uid"] in self.boxeduids:
                    declvars.append(v)
        else:
            declvars.extend(self.hoisted)
        self.rng.shuffle(declvars)

        p0, p1, p2 = self.ug.makelocal("p0"), self.ug.makelocal("p1"), self.ug.makelocal("p2")
        params = [p0, p1, p2]
        if self.cffmode == 0:
            memoexpr = ebin(
                "Sub",
                egrp(ebin(
                    "Add",
                    ecall(eloc(self.bxorloc), [eloc(params[self.pa]), enum(self.k1, True)], skipnum=True),
                    ecall(eloc(self.bxorloc), [eloc(params[self.pb]), enum(self.k2, True)], skipnum=True),
                    skipnum=True,
                )),
                enum(self.k3, True),
                skipnum=True,
            )
        elif self.cffmode == 1:
            memoexpr = ebin(
                "Add",
                ecall(eloc(self.bxorloc), [eloc(params[self.pa]), enum(self.k1, True)], skipnum=True),
                egrp(ebin("Sub", eloc(params[self.pb]), enum(self.k2, True), skipnum=True)),
                skipnum=True,
            )
        else:
            memoexpr = ebin(
                "Sub",
                egrp(ebin(
                    "Sub",
                    egrp(ebin("Sub", eloc(params[self.pa]), enum(self.k1, True), skipnum=True)),
                    egrp(ebin("Sub", eloc(params[self.pb]), enum(self.k2, True), skipnum=True)),
                    skipnum=True,
                )),
                enum(self.k3, True),
                skipnum=True,
            )

        memofn = efn(params, [
            sassign(
                [eidx(eloc(self.cacheloc), eloc(params[self.pk]))],
                [memoexpr],
            ),
            sreturn([eidx(eloc(self.cacheloc), eloc(params[self.pk]))]),
        ], skipcff=True, skipnumobf=True, skipinv=True)

        fcpair = [(eloc(self.fnloc), memofn), (eloc(self.cacheloc), etable([]))]
        self.rng.shuffle(fcpair)

        def makedecoycond() -> dict[str, Any]:
            c1 = self.rng.randint(1, 0x7FFF)
            c2 = self.rng.randint(1, 0x7FFF)
            if self.cffmode == 2:
                c3 = (c1 + c2) + self.rng.randint(1, 0xFF)
                return ebin(
                    "CompareEq",
                    ebin("Add", enum(c1, True), enum(c2, True), skipnum=True),
                    enum(c3, True),
                    skipnum=True,
                )
            c3 = (c1 ^ c2) ^ self.rng.randint(1, 0xFF)
            return ebin(
                "CompareEq",
                ecall(eloc(self.bxorloc), [enum(c1, True), enum(c2, True)], skipnum=True),
                enum(c3, True),
                skipnum=True,
            )

        fakep = float(getattr(self.cfg, "cfffakebranchprob", 0.0) or 0.0)
        if fakep > 0.0 and len(self.blocks) >= 2:
            realstates = list(self.blocks.keys())
            for reals in realstates:
                if self.rng.random() < fakep:
                    decoys = self.newstate()
                    targeta = self.rng.choice(realstates)
                    targetb = self.rng.choice(realstates)
                    self.blocks[decoys] = [
                        sif(
                            makedecoycond(),
                            [sassign([eloc(self.stateloc)], [self.stateexpr(targeta)])],
                            [sassign([eloc(self.stateloc)], [self.stateexpr(targetb)])],
                        )
                    ]
                    blk = self.blocks[reals]
                    if blk and blk[-1].get("type") == "AstStatAssign":
                        varlist = blk[-1].get("vars") or []
                        if len(varlist) == 1 and varlist[0].get("type") == "AstExprLocal" and varlist[0]["local"].get("_uid") == self.stateloc["_uid"]:
                            blk.append(sif(
                                makedecoycond(),
                                [sassign([eloc(self.stateloc)], [self.stateexpr(decoys)])],
                            ))

        dispatchstats = self.buildbst(sorted(self.blocks.keys()))
        loopkind = self.rng.randint(0, 2)
        if loopkind == 0:
            loopst = swhile(ebin("CompareNe", eloc(self.stateloc), enum(exits)), dispatchstats)
        elif loopkind == 1:
            loopst = srepeat(dispatchstats, ebin("CompareEq", eloc(self.stateloc), enum(exits)))
        else:
            guard = sif(ebin("CompareEq", eloc(self.stateloc), enum(exits)), [sbreak()], skipinv=True)
            loopst = swhile(ebool(True), [guard] + dispatchstats)

        out: list[dict[str, Any]] = [slocal(declvars)]
        if self.tableloc is not None:
            out.append(sassign([eloc(self.tableloc)], [etable([])]))
        out.append(sassign([fcpair[0][0], fcpair[1][0]], [fcpair[0][1], fcpair[1][1]]))
        out.append(sassign([eloc(self.stateloc)], [self.stateexpr(entrys)]))
        out.append(loopst)
        return out


def passflattencff(
    root: dict[str, Any],
    ug: uidgen,
    rng: obfrng,
    cfg: obfuscationconfig,
    onlymarked: bool = False,
    extrapreamblelocals: list[dict[str, Any]] | None = None,
    flattenmarkedtoo: bool = False,
    force4stdlib: bool = False,
) -> None:
    bxorloc = ug.makelocal("mv_bxor")
    getmtloc = ug.makelocal("mv_getmt")
    pairsloc = ug.makelocal("mv_pairs")
    typeloc = ug.makelocal("mv_type")
    usedglobals: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            t = node.get("type")
            if t == "AstExprFunction":
                if node.get("skipcfftree"):
                    return
                walk(node["body"])
                if node.get("skipcff"):
                    return
                if onlymarked:
                    should = node.get("_want_cff", False)
                else:
                    should = (flattenmarkedtoo and node.get("_want_cff", False)) or hascontrolflow(node["body"]["body"])
                if should and node["body"]["body"]:
                    effcfg = cfg
                    if "_cff_fake_prob" in node:
                        effcfg = copy.copy(cfg)
                        effcfg.cfffakebranchprob = float(node["_cff_fake_prob"])
                    b = cffbuilder(ug, rng, effcfg, bxorloc, getmtloc, pairsloc, typeloc, usedglobals)
                    node["body"]["body"] = b.flatten(node["body"]["body"], exitbridge=bool(node.get("_cff_exit_bridge")))
                return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    walk(it)

    walk(root)
    if not onlymarked and cfg.flattentoplevel:
        splitidx = 0
        for idx, st in enumerate(root["body"]):
            if st.get("vmruntimestat"):
                splitidx = idx + 1
        prefix = root["body"][:splitidx]
        tail = root["body"][splitidx:]
        if hascontrolflow(tail):
            b = cffbuilder(ug, rng, cfg, bxorloc, getmtloc, pairsloc, typeloc, usedglobals)
            root["body"] = prefix + b.flatten(tail)

    if usedglobals or extrapreamblelocals or force4stdlib:
        items: list[tuple[dict[str, Any], dict[str, Any]]] = []
        if "bxor" in usedglobals or force4stdlib:
            items.append((bxorloc, eidxname(eglob("bit32", True), "bxor", True, nospacedot=True)))
        if "getmetatable" in usedglobals or extrapreamblelocals or force4stdlib:
            items.append((getmtloc, eglob("getmetatable", True)))
        if "pairs" in usedglobals or extrapreamblelocals or force4stdlib:
            items.append((pairsloc, eglob("pairs", True)))
        if "type" in usedglobals or extrapreamblelocals or force4stdlib:
            items.append((typeloc, eglob("type", True)))
        rng.shuffle(items)
        lvars = [p[0] for p in items] + list(extrapreamblelocals or [])
        lvals = [p[1] for p in items]
        root["body"].insert(0, slocal(lvars, lvals, skiphide=True, skipstrenc=True, nosemi=True, iscffstdlib=True))


def passhoisttoplocals(
    root: dict[str, Any],
    rng: obfrng,
    extrastdlibslots: int = 0,
    onlystdlibslots: bool = False,
    ug: uidgen | None = None,
    doublehoist: bool = False,
    maxlocals: int = 180,
) -> None:
    body = root["body"]
    if not body:
        return
    hasstdlib = bool(body[0].get("iscffstdlib"))
    start = 1 if hasstdlib else 0

    if onlystdlibslots:
        if not (hasstdlib and extrastdlibslots > 0 and len(body[0].get("vars") or []) == 4):
            return
        seenuids = {v["_uid"] for v in body[0]["vars"]}
        taken: list[dict[str, Any]] = []
        newtails: list[dict[str, Any]] = []
        explicitslots = any(st.get("_stdlib_slot") for st in body[start:])
        for st in body[start:]:
            t = st["type"]
            eligible = st.get("_stdlib_slot") if explicitslots else True
            if eligible and len(taken) < extrastdlibslots and t == "AstStatLocal":
                vs = st.get("vars") or []
                vals = st.get("values") or []
                if len(vs) <= (extrastdlibslots - len(taken)) and all(v["_uid"] not in seenuids for v in vs):
                    for v in vs:
                        seenuids.add(v["_uid"])
                        taken.append(v)
                    if vals:
                        asn = sassign([eloc(v) for v in vs], vals)
                        if st.get("skipnumobf"):
                            asn["skipnumobf"] = True
                        newtails.append(asn)
                    continue
            elif eligible and len(taken) < extrastdlibslots and t == "AstStatLocalFunction":
                nm = st["name"]
                if nm["_uid"] not in seenuids:
                    seenuids.add(nm["_uid"])
                    taken.append(nm)
                    asn = sassign([eloc(nm)], [st["func"]])
                    if st.get("skipnumobf"):
                        asn["skipnumobf"] = True
                    newtails.append(asn)
                    continue
            newtails.append(st)
        if taken:
            body[0]["vars"].extend(taken)
            root["body"] = [body[0]] + newtails
        return

    hoisted: list[dict[str, Any]] = []
    seenuids: set[int] = set()
    if hasstdlib:
        for v in body[0].get("vars") or []:
            seenuids.add(v["_uid"])

    newtail: list[dict[str, Any]] = []
    for st in body[start:]:
        t = st["type"]
        if st.get("_no_hoist"):
            newtail.append(st)
            continue
        if t == "AstStatLocal":
            vs = st.get("vars") or []
            vals = st.get("values") or []
            for v in vs:
                u = v["_uid"]
                if u not in seenuids:
                    seenuids.add(u)
                    hoisted.append(v)
            if vals:
                asn = sassign([eloc(v) for v in vs], vals)
                if st.get("skipnumobf"):
                    asn["skipnumobf"] = True
                newtail.append(asn)
        elif t == "AstStatLocalFunction":
            nm = st["name"]
            u = nm["_uid"]
            if u not in seenuids:
                seenuids.add(u)
                hoisted.append(nm)
            asn = sassign([eloc(nm)], [st["func"]])
            if st.get("skipnumobf"):
                asn["skipnumobf"] = True
            newtail.append(asn)
        else:
            newtail.append(st)

    if not hoisted or len(seenuids) > maxlocals:
        return

    if hasstdlib and extrastdlibslots > 0 and len(body[0]["vars"]) == 4:
        rng.shuffle(hoisted)
        take = min(extrastdlibslots, len(hoisted))
        body[0]["vars"].extend(hoisted[:take])
        hoisted = hoisted[take:]
    if doublehoist and ug is not None and hoisted and (len(seenuids) + len(hoisted)) <= maxlocals:
        dups = [ug.makelocal(f"mv_hd_{idx}") for idx in range(len(hoisted))]
        hoisted.extend(dups)
    rng.shuffle(hoisted)

    prefix = [body[0]] if hasstdlib else []
    if hoisted:
        prefix.append(slocal(hoisted, []))
    root["body"] = prefix + newtail


def obfuscatenumberexpr(val: int | float, rng: obfrng) -> dict[str, Any]:
    fv = float(val)
    if math.isnan(fv) or math.isinf(fv) or fv == 0.0:
        return enum(val)
    isint = isinstance(val, int) or (fv.is_integer() and abs(fv) < 1e14)
    iv = int(round(fv)) if isint else None

    for unused in range(12):
        choice = rng.randint(0, 3)
        k = rng.randnonzero(-32768, 32767)
        if choice == 0:
            if isint and iv is not None:
                a = iv - k
                if a + k == iv:
                    return ebin("Add", signednum(a), signednum(k), skipnum=True)
            else:
                a = fv - k
                sa = formatluanumber(a)
                if float(sa) + k == fv:
                    return ebin("Add", enum(a, True, raw=sa), signednum(k), skipnum=True)
        elif choice == 1:
            if isint and iv is not None:
                a = iv + k
                if a - k == iv:
                    return ebin("Sub", signednum(a), signednum(k), skipnum=True)
            else:
                a = fv + k
                sa = formatluanumber(a)
                if float(sa) - k == fv:
                    return ebin("Sub", enum(a, True, raw=sa), signednum(k), skipnum=True)
        elif choice == 2:
            if isint and iv is not None and abs(iv * k) < (1 << 52):
                p = iv * k
                if p / k == fv:
                    return ebin("Div", signednum(p), signednum(k), skipnum=True)
        else:
            q = fv / k
            sq = f"{q:.17g}"
            if "." in sq or "e" in sq:
                if float(sq) * k == fv:
                    return ebin("Mul", enum(q, True, raw=sq), signednum(k), skipnum=True)
    if isint and iv is not None:
        k = rng.randnonzero(-32768, 32767)
        return ebin("Add", signednum(iv - k), signednum(k), skipnum=True)
    return enum(val)


def signednum(v: int) -> dict[str, Any]:
    if v < 0:
        return eun("Minus", enum(-v, skipobf=True))
    return enum(v, skipobf=True)


def passobfuscatenumbers(root: dict[str, Any], rng: obfrng) -> None:
    def walkexpr(e: dict[str, Any]) -> dict[str, Any]:
        if e.get("skipnumobf"):
            return e
        t = e["type"]
        if t == "AstExprConstantNumber":
            return obfuscatenumberexpr(e["value"], rng)
        if t == "AstExprUnary" and e["op"] == "Minus" and e["expr"]["type"] == "AstExprConstantNumber" and not e["expr"].get("skipnumobf"):
            return obfuscatenumberexpr(-e["expr"]["value"], rng)
        if t == "AstExprGroup":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprUnary":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprBinary":
            e["left"] = walkexpr(e["left"])
            e["right"] = walkexpr(e["right"])
        elif t == "AstExprIndexName":
            e["expr"] = walkexpr(e["expr"])
        elif t == "AstExprIndexExpr":
            e["expr"] = walkexpr(e["expr"])
            e["index"] = walkexpr(e["index"])
        elif t == "AstExprCall":
            e["func"] = walkexpr(e["func"])
            e["args"] = [walkexpr(a) for a in e["args"]]
        elif t == "AstExprTable":
            for it in e["items"]:
                if it["kind"].lower() == "general" and "key" in it:
                    it["key"] = walkexpr(it["key"])
                it["value"] = walkexpr(it["value"])
        elif t == "AstExprFunction":
            if not e.get("skipnumobf"):
                walkblock(e["body"]["body"])
        elif t == "AstExprIfElse":
            e["condition"] = walkexpr(e["condition"])
            e["trueExpr"] = walkexpr(e["trueExpr"])
            e["falseExpr"] = walkexpr(e["falseExpr"])
        elif t == "AstExprTypeAssertion":
            e["expr"] = walkexpr(e["expr"])
        return e

    def walkstat(st: dict[str, Any]) -> None:
        if st.get("skipnumobf"):
            return
        t = st["type"]
        if t == "AstStatLocal":
            st["values"] = [walkexpr(v) for v in st["values"]]
        elif t == "AstStatAssign":
            st["vars"] = [walkexpr(v) for v in st["vars"]]
            st["values"] = [walkexpr(v) for v in st["values"]]
        elif t == "AstStatCompoundAssign":
            st["var"] = walkexpr(st["var"])
            st["value"] = walkexpr(st["value"])
        elif t == "AstStatExpr":
            st["expr"] = walkexpr(st["expr"])
        elif t == "AstStatReturn":
            st["list"] = [walkexpr(v) for v in st["list"]]
        elif t == "AstStatIf":
            st["condition"] = walkexpr(st["condition"])
            walkblock(st["thenbody"]["body"])
            eb = st.get("elsebody")
            if eb:
                if eb["type"] == "AstStatIf":
                    walkstat(eb)
                else:
                    walkblock(eb["body"])
        elif t in ("AstStatWhile", "AstStatRepeat"):
            st["condition"] = walkexpr(st["condition"])
            walkblock(st["body"]["body"])
        elif t == "AstStatFor":
            st["from"] = walkexpr(st["from"])
            st["to"] = walkexpr(st["to"])
            if st.get("step") is not None:
                st["step"] = walkexpr(st["step"])
            walkblock(st["body"]["body"])
        elif t == "AstStatForIn":
            st["values"] = [walkexpr(v) for v in st["values"]]
            walkblock(st["body"]["body"])
        elif t in ("AstStatLocalFunction", "AstStatFunction"):
            if not st["func"].get("skipnumobf"):
                walkblock(st["func"]["body"]["body"])
        elif t == "AstStatBlock":
            walkblock(st["body"])

    def walkblock(stats: list[dict[str, Any]]) -> None:
        for s in stats:
            walkstat(s)

    walkblock(root["body"])


def buildrenamemap(root: dict[str, Any], rng: obfrng) -> dict[int, str]:
    uids: list[int] = []
    seen: set[int] = set()
    protecteduids: set[int] = set()

    def markprotected(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "AstLocal":
                u = node.get("_uid")
                if u is not None:
                    protecteduids.add(u)
                return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    markprotected(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    markprotected(it)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("_skip_rename"):
                for p in node.get("args") or []:
                    markprotected(p)
                if node.get("self"):
                    markprotected(node["self"])
                def collectinnerdecls(nd: Any) -> None:
                    if isinstance(nd, dict):
                        nt = nd.get("type")
                        if nt == "AstStatLocal":
                            for lv in nd.get("vars") or []:
                                markprotected(lv)
                        elif nt == "AstStatLocalFunction":
                            markprotected(nd.get("name"))
                        elif nt == "AstStatFor":
                            markprotected(nd.get("var"))
                        elif nt == "AstStatForIn":
                            for lv in nd.get("vars") or []:
                                markprotected(lv)
                        elif nt == "AstExprFunction":
                            for p2 in nd.get("args") or []:
                                markprotected(p2)
                        for vv in nd.values():
                            if isinstance(vv, (dict, list)):
                                collectinnerdecls(vv)
                    elif isinstance(nd, list):
                        for it in nd:
                            if isinstance(it, (dict, list)):
                                collectinnerdecls(it)
                collectinnerdecls(node.get("body"))
                return
            if node.get("type") == "AstLocal":
                u = node.get("_uid")
                if u is not None and u not in seen and (node.get("name") != "self" or node.get("_explicit_self")):
                    seen.add(u)
                    uids.append(u)
                return
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    walk(it)

    walk(root)
    finaluids = [u for u in uids if u not in protecteduids]
    pool = generateidentpool(len(finaluids), rng)
    return dict(zip(finaluids, pool))


_LURAPH_OUTER_GLOBALS = (
    "bit32", "string", "table", "getmetatable", "setmetatable",
    "pairs", "ipairs", "type", "select", "getfenv",
    "error", "tostring", "vector", "math", "coroutine",
    "pcall", "xpcall", "tonumber", "next",
)


def wrap_luraph_vm(root: dict[str, Any], ug: uidgen, rng: obfrng) -> None:
    body = root.get("body") or []
    if not body:
        return

    assigned_globals: set[str] = set()
    used_safe_globals: set[str] = set()
    payload_bytes: bytes | None = None

    def collect_lval_globals(expr: Any) -> None:
        if not isinstance(expr, dict):
            return
        et = expr.get("type")
        if et == "AstExprGlobal":
            gn = expr.get("global", expr.get("name"))
            if isinstance(gn, str):
                assigned_globals.add(gn)
        elif et == "AstExprIndexName":
            scan_expr(expr.get("expr"))
        elif et == "AstExprIndexExpr":
            scan_expr(expr.get("expr"))
            scan_expr(expr.get("index"))

    def scan_expr(node: Any) -> None:
        nonlocal payload_bytes
        if isinstance(node, dict):
            nt = node.get("type")
            if nt == "AstExprGlobal":
                gn = node.get("global", node.get("name"))
                if gn in _LURAPH_OUTER_GLOBALS:
                    used_safe_globals.add(gn)
                return
            if nt == "AstExprConstantString" and node.get("_is_vm_payload") and payload_bytes is None:
                val = node.get("value")
                payload_bytes = bytes(val) if isinstance(val, (bytes, bytearray)) else str(val).encode("latin1")
                return
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    scan_expr(v)
        elif isinstance(node, list):
            for it in node:
                if isinstance(it, (dict, list)):
                    scan_expr(it)

    def scan_stat(st: Any) -> None:
        if not isinstance(st, dict):
            return
        nt = st.get("type")
        if nt == "AstStatAssign":
            for v in st.get("vars") or []:
                collect_lval_globals(v)
            for v in st.get("values") or []:
                scan_expr(v)
            return
        if nt == "AstStatCompoundAssign":
            collect_lval_globals(st.get("var"))
            scan_expr(st.get("value"))
            return
        if nt == "AstStatFunction":
            nm = st.get("name")
            if isinstance(nm, dict) and nm.get("type") == "AstExprGlobal":
                gn = nm.get("global", nm.get("name"))
                if isinstance(gn, str):
                    assigned_globals.add(gn)
            elif isinstance(nm, dict):
                collect_lval_globals(nm)
            scan_expr(st.get("func"))
            return
        for v in st.values():
            if isinstance(v, (dict, list)):
                if isinstance(v, dict) and str(v.get("type", "")).startswith("AstStat"):
                    scan_stat(v)
                else:
                    scan_expr(v)

    for st in body:
        scan_stat(st)

    lift_globals = sorted(used_safe_globals - assigned_globals)
    specs: list[tuple[str, str, dict[str, Any]]] = [
        ("global", gname, eglob(gname, skiphide=True)) for gname in lift_globals
    ]
    if payload_bytes is not None:
        specs.append(("payload", "__PAYLOAD__", estr(payload_bytes, skipenc=True)))

    if not specs:
        return

    rng.shuffle(specs)
    global_params: dict[str, dict[str, Any]] = {}
    payload_loc: dict[str, Any] | None = None
    outer_params: list[dict[str, Any]] = []
    outer_args: list[dict[str, Any]] = []
    for idx, (kind, key, argexpr) in enumerate(specs):
        ploc = ug.makelocal(f"lp_{idx}")
        outer_params.append(ploc)
        outer_args.append(argexpr)
        if kind == "global":
            global_params[key] = ploc
        else:
            payload_loc = ploc

    def replace_expr(node: Any) -> Any:
        if isinstance(node, dict):
            nt = node.get("type")
            if nt == "AstExprGlobal":
                gn = node.get("global", node.get("name"))
                if gn in global_params:
                    return eloc(global_params[gn])
                return node
            if nt == "AstExprConstantString" and node.get("_is_vm_payload") and payload_loc is not None:
                return eloc(payload_loc)
            if nt == "AstExprCall":
                node["func"] = replace_expr(node["func"])
                node["args"] = [replace_expr(a) for a in node.get("args") or []]
                if node.get("_str_sugar") and (not node["args"] or node["args"][0].get("type") != "AstExprConstantString"):
                    node["_str_sugar"] = False
                return node
            if nt == "AstExprIndexName":
                node["expr"] = replace_expr(node["expr"])
                return node
            if nt == "AstExprIndexExpr":
                node["expr"] = replace_expr(node["expr"])
                node["index"] = replace_expr(node["index"])
                return node
            for k, v in list(node.items()):
                if isinstance(v, dict):
                    if str(v.get("type", "")).startswith("AstStat"):
                        replace_stat(v)
                    else:
                        node[k] = replace_expr(v)
                elif isinstance(v, list):
                    if k == "body":
                        for st in v:
                            replace_stat(st)
                    else:
                        node[k] = [replace_expr(it) if isinstance(it, dict) else it for it in v]
            return node
        return node

    def replace_lval(expr: Any) -> Any:
        if not isinstance(expr, dict):
            return expr
        et = expr.get("type")
        if et == "AstExprIndexName":
            expr["expr"] = replace_expr(expr["expr"])
        elif et == "AstExprIndexExpr":
            expr["expr"] = replace_expr(expr["expr"])
            expr["index"] = replace_expr(expr["index"])
        return expr

    def replace_stat(st: Any) -> None:
        if not isinstance(st, dict):
            return
        nt = st.get("type")
        if nt == "AstStatAssign":
            st["vars"] = [replace_lval(v) for v in st.get("vars") or []]
            st["values"] = [replace_expr(v) for v in st.get("values") or []]
            return
        if nt == "AstStatCompoundAssign":
            st["var"] = replace_lval(st.get("var"))
            st["value"] = replace_expr(st.get("value"))
            return
        if nt == "AstStatFunction":
            st["name"] = replace_lval(st.get("name"))
            st["func"] = replace_expr(st.get("func"))
            return
        if nt == "AstStatIf":
            st["condition"] = replace_expr(st["condition"])
            for s in st["thenbody"]["body"]:
                replace_stat(s)
            eb = st.get("elsebody")
            if isinstance(eb, dict):
                if eb.get("type") == "AstStatIf":
                    replace_stat(eb)
                else:
                    for s in eb.get("body") or []:
                        replace_stat(s)
            return
        if nt in ("AstStatWhile", "AstStatRepeat"):
            st["condition"] = replace_expr(st["condition"])
            for s in st["body"]["body"]:
                replace_stat(s)
            return
        if nt == "AstStatFor":
            st["from"] = replace_expr(st["from"])
            st["to"] = replace_expr(st["to"])
            if st.get("step") is not None:
                st["step"] = replace_expr(st["step"])
            for s in st["body"]["body"]:
                replace_stat(s)
            return
        if nt == "AstStatForIn":
            st["values"] = [replace_expr(v) for v in st.get("values") or []]
            for s in st["body"]["body"]:
                replace_stat(s)
            return
        if nt == "AstStatBlock":
            for s in st.get("body") or []:
                replace_stat(s)
            return
        for k, v in list(st.items()):
            if isinstance(v, dict):
                st[k] = replace_expr(v)
            elif isinstance(v, list):
                st[k] = [replace_expr(it) if isinstance(it, dict) else it for it in v]

    for st in body:
        replace_stat(st)

    outer_args.append(evararg())
    outer_fn = efn(outer_params, body, vararg=True)
    outer_call = ecall(egrp(outer_fn), outer_args, selfcall=False)
    root["body"] = [sreturn([outer_call])]


def runastpipeline(
    root: dict[str, Any],
    ug: uidgen,
    rng: obfrng,
    cfg: obfuscationconfig,
    vmmode: bool = False,
    selectivevm: bool = False,
    vmextrapreamble: list[dict[str, Any]] | None = None,
    macrosalreadyapplied: bool = False,
    forcedencstr: bool = False,
    forcedcff: bool = False,
) -> str:
    hasforcedencstr = forcedencstr
    hasforcedcff = forcedcff
    if not vmmode and cfg.enablemacros and not macrosalreadyapplied:
        unused, hasforcedencstr, hasforcedcff = passapplyastmacros(root, ug, collectprechecks=False)
    if not vmmode and not macrosalreadyapplied:
        if cfg.foldconstants:
            passconstantfold(root)
        if cfg.deadcodeelimination:
            passdce(root)

    if cfg.constantpool and not vmmode and not selectivevm:
        passconstantpool(root, ug, rng)
    if cfg.hideglobals:
        passhideglobals(root, ug, envwrapper=cfg.envwrapper)
    if cfg.encryptstrings:
        passencryptstrings(root, ug, rng, cfg, onlyforced=False, emitunusedb64=not vmmode)
    elif hasforcedencstr:
        passencryptstrings(root, ug, rng, cfg, onlyforced=True, emitunusedb64=not vmmode)
    if cfg.loopoffset:
        passloopoffset(root, rng)
    if cfg.invertbranches:
        passinvertbranches(root, rng, cfg.invertbranchprob)

    didcff = False
    if selectivevm:
        if cfg.flattencff:
            passflattencff(
                root, ug, rng, cfg,
                onlymarked=False,
                flattenmarkedtoo=cfg.vmflatteninternals,
                extrapreamblelocals=vmextrapreamble,
                force4stdlib=True,
            )
            didcff = True
        elif cfg.vmflatteninternals or hasforcedcff:
            def markxordecs(nd: Any) -> None:
                if isinstance(nd, dict):
                    if nd.get("isxordec"):
                        nd["_want_cff"] = True
                    for v in nd.values():
                        if isinstance(v, (dict, list)): markxordecs(v)
                elif isinstance(nd, list):
                    for it in nd: markxordecs(it)
            markxordecs(root)
            passflattencff(root, ug, rng, cfg, onlymarked=True, extrapreamblelocals=vmextrapreamble, force4stdlib=True)
            didcff = True
    elif vmmode and cfg.vmflatteninternals:
        def markxordec(nd: Any) -> None:
            if isinstance(nd, dict):
                if nd.get("isxordec"):
                    nd["_want_cff"] = True
                for v in nd.values():
                    if isinstance(v, (dict, list)): markxordec(v)
            elif isinstance(nd, list):
                for it in nd: markxordec(it)
        markxordec(root)
        passflattencff(root, ug, rng, cfg, onlymarked=True, extrapreamblelocals=vmextrapreamble, force4stdlib=True)
        didcff = True
    elif cfg.flattencff:
        passflattencff(root, ug, rng, cfg, onlymarked=False)
        didcff = True
    elif hasforcedcff:
        passflattencff(root, ug, rng, cfg, onlymarked=True)
        didcff = True
    elif vmextrapreamble:
        root["body"].insert(0, slocal(vmextrapreamble, []))

    if didcff:
        shouldhoist = cfg.hoisttoplocals if cfg.hoisttoplocals is not None else not (
            vmmode and not cfg.vmencryptedloader and not cfg.hideglobals and not cfg.encryptstrings
        )
        if shouldhoist:
            passhoisttoplocals(
                root, rng,
                extrastdlibslots=2 if (vmmode or selectivevm) else 0,
                ug=ug,
                doublehoist=bool(vmmode and cfg.vmencryptedloader),
                maxlocals=160 if (vmmode or selectivevm) else 180,
            )
        elif vmmode or selectivevm:
            passhoisttoplocals(root, rng, extrastdlibslots=2, onlystdlibslots=True)

    if cfg.obfuscatenumbers:
        passobfuscatenumbers(root, rng)

    if vmmode or selectivevm:
        wrap_luraph_vm(root, ug, rng)

    rmap = buildrenamemap(root, rng) if cfg.renameidentifiers else {}
    emitter = luauemitter(renamemap=rmap, bit32spacequirk=False)
    code = emitter.emitroot(root)
    if getattr(cfg, "lua51compat", False) and not vmmode:
        b32shim = (
            "local bit32=bit32 or (function() local b={} "
            "local function norm(n) return n%4294967296 end "
            "function b.band(x,y) x,y=norm(x),norm(y) local r,m=0,1 while x>0 and y>0 do local a,c=x%2,y%2 if a==1 and c==1 then r=r+m end x=(x-a)/2 y=(y-c)/2 m=m*2 end return r end "
            "function b.bor(x,y) x,y=norm(x),norm(y) local r,m=0,1 while x>0 or y>0 do local a,c=x%2,y%2 if a==1 or c==1 then r=r+m end x=(x-a)/2 y=(y-c)/2 m=m*2 end return r end "
            "function b.bxor(x,y) x,y=norm(x),norm(y) local r,m=0,1 while x>0 or y>0 do local a,c=x%2,y%2 if a~=c then r=r+m end x=(x-a)/2 y=(y-c)/2 m=m*2 end return r end "
            "function b.lshift(x,n) return norm(norm(x)*2^n) end "
            "function b.rshift(x,n) return math.floor(norm(x)/2^n) end "
            "function b.bnot(x) return 4294967295-norm(x) end "
            "return b end)();\n"
        )
        code = b32shim + code
    if cfg.compressbundle:
        return wrapcompressedbundle(code, cfg.effectiveheader(), rng=rng)
    hdr = cfg.effectiveheader()
    return f"{hdr}\n{code}" if hdr else code


def wrapcompressedbundle(code: str, header: str, rng: obfrng | None = None) -> str:
    active_rng = rng or obfrng()
    b85alpha = shuffled_b85_alphabet(active_rng)
    b85payload = b85encode_custom(lzsscompress(code.encode("utf-8")), b85alpha)
    v = generateidentpool(27, active_rng)
    vsb, vsc, vu, vs, vt, vl, vr, va, vls, vb, vz = v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10]
    vd, vx, vn, vi, vk, vv, vp, vw, vo, vf, vq = v[11], v[12], v[13], v[14], v[15], v[16], v[17], v[18], v[19], v[20], v[21]
    vab, vmp, vrm, vtk, vld = v[22], v[23], v[24], v[25], v[26]
    b85lit = repr(b85alpha)
    stub = (
        f"return(function({vsb},{vsc},{vu},{vs},{vt},{vl},{vr},{va},{vls},{vd},...) "
        f"local {vb}=function({vx})local {vab},{vmp}={b85lit},{{}}for {vi}=1,85 do {vmp}[{vsb}({vab},{vi})]={vi}-1 end "
        f"local {vn},{vo},{vp}=#{vx},{{}},1 while {vp}<={vn} do local {vrm}={vn}-{vp}+1 local {vtk}={vrm}>=5 and 5 or {vrm} "
        f"if {vtk}<2 then break end local {vv}=0 for {vk}=0,4 do local {vld}={vk}<{vtk} and {vmp}[{vsb}({vx},{vp}+{vk})] or 84 "
        f"if not {vld} then error('runtime error',0)end {vv}={vv}*85+{vld} end "
        f"local {vw}={vv}%256 {vv}=({vv}-{vw})/256 local {vf}={vv}%256 {vv}=({vv}-{vf})/256 local {vq}={vv}%256 {vv}=({vv}-{vq})/256 local {vi}={vv}%256 "
        f"if {vtk}==5 then {vo}[#{vo}+1]={vsc}({vi},{vq},{vf},{vw})elseif {vtk}==4 then {vo}[#{vo}+1]={vsc}({vi},{vq},{vf})elseif {vtk}==3 then {vo}[#{vo}+1]={vsc}({vi},{vq})else {vo}[#{vo}+1]={vsc}({vi})end "
        f"{vp}={vp}+{vtk} end return {vt}({vo})end;"
        f"local {vz}=function({vx})local {vp},{vw},{vo}=1,'',{{}}while {vp}<=#{vx} do local {vf}={vu}('B',{vx},{vp}){vp}={vp}+1 "
        f"for {vk}=1,8 do if {vp}>#{vx} then break end local {vq} "
        f"if {va}({vf},1)==1 then {vq}={vs}({vx},{vp},{vp}){vp}={vp}+1 elseif {vp}+1<=#{vx} then local {vi}={vu}('>I2',{vx},{vp}){vp}={vp}+2 "
        f"local {vn}=#{vw}-{vr}({vi},5)if {vn}<1 or {vn}>#{vw} then error('runtime error',0)end {vq}={vs}({vw},{vn},{vn}+{va}({vi},31)+2)end {vf}={vr}({vf},1)"
        f"if {vq} then {vo}[#{vo}+1]={vq} {vw}={vs}({vw}..{vq},-2048)end end end return {vt}({vo})end;"
        f"return {vls}({vz}({vb}({vd})))(...)end)(string.byte,string.char,string.unpack,string.sub,table.concat,bit32.lshift,bit32.rshift,bit32.band,loadstring,{repr(b85payload)},...)"
    )
    return f"{header}\n{stub}" if header else stub
