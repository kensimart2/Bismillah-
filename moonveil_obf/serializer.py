import math
from typing import Any

specialesc = {
    7: r"\a",
    8: r"\b",
    9: r"\t",
    10: r"\n",
    11: r"\v",
    12: r"\f",
    13: r"\r",
    34: r"\"",
    39: r"\'",
    92: r"\\",
}


def formatluastring(data: bytes) -> str:
    quote = '"' if 39 in data else "'"
    parts: list[str] = [quote]
    prevesc = False
    for b in data:
        if b in specialesc:
            parts.append(specialesc[b])
            prevesc = True
        elif b == 96 or b < 32 or b >= 127:
            parts.append(f"\\{b}")
            prevesc = True
        elif prevesc and 48 <= b <= 57:
            parts.append(f"\\{b}")
            prevesc = True
        else:
            parts.append(chr(b))
            prevesc = False
    parts.append(quote)
    return "".join(parts)


def formatluanumber(val: float | int) -> str:
    if isinstance(val, int) and not isinstance(val, bool):
        return str(val)
    fv = float(val)
    if math.isnan(fv):
        return "(0/0)"
    if math.isinf(fv):
        return "(1/0)" if fv > 0 else "(-1/0)"
    if fv == 0.0:
        return "0"
    if fv.is_integer() and abs(fv) < 1e15:
        return str(int(fv))
    s = f"{fv:.17g}"
    return s


binsym = {
    "Or": "or", "And": "and",
    "CompareLt": "<", "CompareGt": ">", "CompareLe": "<=", "CompareGe": ">=",
    "CompareNe": "~=", "CompareEq": "==",
    "Concat": "..",
    "Add": "+", "Sub": "-",
    "Mul": "*", "Div": "/", "FloorDiv": "//", "Mod": "%",
    "Pow": "^",
}

binprec = {
    "Or": 1, "And": 2,
    "CompareLt": 3, "CompareGt": 3, "CompareLe": 3, "CompareGe": 3,
    "CompareNe": 3, "CompareEq": 3,
    "Concat": 4,
    "Add": 5, "Sub": 5,
    "Mul": 6, "Div": 6, "FloorDiv": 6, "Mod": 6,
    "Pow": 8,
}

rightassoc = {"Concat", "Pow"}
unaryprec = 7

unarysym = {"Not": "not", "Minus": "-", "Len": "#"}


def iswordchar(c: str) -> bool:
    return c.isalnum() or c == "_"


def jointokens(a: str, b: str) -> str:
    if not a:
        return b
    if not b:
        return a
    lc, fc = a[-1], b[0]
    if iswordchar(lc) and iswordchar(fc):
        return a + " " + b
    if lc == "-" and fc == "-":
        return a + " " + b
    if lc == "." and (fc == "." or fc.isdigit()):
        return a + " " + b
    if lc == "[" and fc in ("[", "="):
        return a + " " + b
    if lc == "]" and fc == "]":
        return a + " " + b
    if lc == "=" and fc == "=":
        return a + " " + b
    if lc in ("<", ">", "~") and fc == "=":
        return a + " " + b
    if lc == "/" and fc == "/":
        return a + " " + b
    if lc in ("+", "-", "*", "/", "%", "^", ".") and fc == "=":
        return a + " " + b
    return a + b


def strtobytes(val: Any) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    return str(val).encode("latin1")


class luauemitter:

    def __init__(self, renamemap: dict[int, str] | None = None, bit32spacequirk: bool = True):
        self.renamemap: dict[Any, str] = renamemap or {}
        self.bit32spacequirk = bit32spacequirk

    def localname(self, loc: dict[str, Any]) -> str:
        key = loc.get("_uid")
        if key is not None and key in self.renamemap:
            return self.renamemap[key]
        lk = (loc.get("name"), loc.get("location"))
        if lk in self.renamemap:
            return self.renamemap[lk]
        return loc["name"]

    def emitroot(self, root: dict[str, Any]) -> str:
        return self.emitblock(root["body"])

    def emitblock(self, stats: list[dict[str, Any]]) -> str:
        if not stats:
            return ""
        out = ""
        prevkind = None
        for st in stats:
            s = self.emitstat(st)
            if not s:
                continue
            curkind = st["type"]
            if out:
                needsemi = False
                if s[0] == "(":
                    needsemi = True
                elif prevkind in ("AstStatAssign", "AstStatCompoundAssign") and curkind in (
                    "AstStatAssign", "AstStatCompoundAssign", "AstStatExpr"
                ):
                    needsemi = True
                elif prevkind == "AstStatLocal" and not st.get("nosemi") and curkind == "AstStatAssign":
                    needsemi = True
                elif prevkind == "AstStatExpr" and curkind in (
                    "AstStatAssign", "AstStatCompoundAssign", "AstStatExpr"
                ):
                    needsemi = True
                if needsemi:
                    out += ";" + s
                else:
                    out = jointokens(out, s)
            else:
                out = s
            prevkind = curkind
        return out

    def emitstat(self, st: dict[str, Any]) -> str:
        t = st["type"]
        if t == "AstStatBlock":
            body = self.emitblock(st["body"])
            return jointokens(jointokens("do", body), "end")
        if t == "AstStatLocal":
            vs = ",".join(self.localname(v) for v in st["vars"])
            vals = st.get("values") or []
            if vals:
                es = ",".join(self.emitexpr(e) for e in vals)
                return f"local {vs}={es}"
            return f"local {vs}"
        if t == "AstStatAssign":
            vs = ",".join(self.emitexpr(v) for v in st["vars"])
            es = ",".join(self.emitexpr(e) for e in st["values"])
            return f"{vs}={es}"
        if t == "AstStatCompoundAssign":
            v = self.emitexpr(st["var"])
            op = binsym[st["op"]]
            e = self.emitexpr(st["value"])
            return f"{v}{op}={e}"
        if t == "AstStatExpr":
            return self.emitexpr(st["expr"])
        if t == "AstStatReturn":
            lst = st.get("list") or []
            if not lst:
                return "return"
            es = ",".join(self.emitexpr(e) for e in lst)
            return jointokens("return", es)
        if t == "AstStatBreak":
            return "break"
        if t == "AstStatContinue":
            return "continue"
        if t == "AstStatIf":
            return self.emitif(st, iselseif=False)
        if t == "AstStatWhile":
            cond = self.emitexpr(st["condition"])
            body = self.emitblock(st["body"]["body"])
            r = jointokens("while", cond)
            r = jointokens(r, "do")
            r = jointokens(r, body)
            return jointokens(r, "end")
        if t == "AstStatRepeat":
            body = self.emitblock(st["body"]["body"])
            cond = self.emitexpr(st["condition"])
            r = jointokens("repeat", body)
            r = jointokens(r, "until")
            return jointokens(r, cond)
        if t == "AstStatFor":
            v = self.localname(st["var"])
            frm = self.emitexpr(st["from"])
            to = self.emitexpr(st["to"])
            hdr = f"for {v}={frm},{to}"
            if st.get("step") is not None:
                hdr += "," + self.emitexpr(st["step"])
            body = self.emitblock(st["body"]["body"])
            r = jointokens(hdr, "do")
            r = jointokens(r, body)
            return jointokens(r, "end")
        if t == "AstStatForIn":
            vs = ",".join(self.localname(v) for v in st["vars"])
            vals = ",".join(self.emitexpr(e) for e in st["values"])
            hdr = f"for {vs} in"
            hdr = jointokens(hdr, vals)
            body = self.emitblock(st["body"]["body"])
            r = jointokens(hdr, "do")
            r = jointokens(r, body)
            return jointokens(r, "end")
        if t == "AstStatLocalFunction":
            nm = self.localname(st["name"])
            return f"local function {nm}{self.emitfunctail(st['func'])}"
        if t == "AstStatFunction":
            nm = self.emitexpr(st["name"])
            fn = st["func"]
            if fn.get("self"):
                base = self.emitexpr(st["name"]["expr"])
                idx = st["name"]["index"]
                return f"function {base}:{idx}{self.emitfunctail(fn)}"
            if st["name"]["type"] == "AstExprIndexExpr":
                return f"{nm}=function{self.emitfunctail(fn)}"
            return f"function {nm}{self.emitfunctail(fn)}"
        if t in ("AstStatTypeAlias", "AstStatDeclareFunction", "AstStatDeclareGlobal", "AstStatDeclareExternType", "AstStatTypeFunction"):
            return ""
        if t == "AstStatRaw":
            return st["code"]
        raise NotImplementedError(f"Unsupported statement type: {t}")

    def emitif(self, st: dict[str, Any], iselseif: bool) -> str:
        kw = "elseif" if iselseif else "if"
        cond = self.emitexpr(st["condition"])
        tb = self.emitblock(st["thenbody"]["body"])
        r = jointokens(kw, cond)
        r = jointokens(r, "then")
        r = jointokens(r, tb)
        eb = st.get("elsebody")
        if eb is not None:
            if eb["type"] == "AstStatIf":
                return jointokens(r, self.emitif(eb, iselseif=True))
            else:
                ebs = self.emitblock(eb["body"])
                r = jointokens(r, "else")
                r = jointokens(r, ebs)
        return jointokens(r, "end")

    def emitfunctail(self, fn: dict[str, Any]) -> str:
        args = [self.localname(a) for a in fn.get("args") or []]
        if fn.get("vararg"):
            args.append("...")
        body = self.emitblock(fn["body"]["body"])
        r = f"({','.join(args)})"
        r = jointokens(r, body)
        return jointokens(r, "end")

    def needscallparens(self, e: dict[str, Any]) -> bool:
        return e["type"] not in (
            "AstExprLocal", "AstExprGlobal", "AstExprIndexName",
            "AstExprIndexExpr", "AstExprCall", "AstExprGroup",
        )

    def emitexpr(self, e: dict[str, Any], parentprec: int = 0, isright: bool = False) -> str:
        t = e["type"]
        if t == "AstExprConstantNil":
            return "nil"
        if t == "AstExprConstantBool":
            return "true" if e["value"] else "false"
        if t == "AstExprConstantNumber":
            if "_raw_num" in e:
                return e["_raw_num"]
            return formatluanumber(e["value"])
        if t == "AstExprConstantString":
            return formatluastring(strtobytes(e["value"]))
        if t == "AstExprLocal":
            return self.localname(e["local"])
        if t == "AstExprGlobal":
            return e.get("global", e.get("name"))
        if t == "AstExprVarargs":
            return "..."
        if t == "AstExprGroup":
            return f"({self.emitexpr(e['expr'])})"
        if t == "AstExprTypeAssertion":
            return self.emitexpr(e["expr"], parentprec, isright)
        if t == "AstExprUnary":
            op = e["op"]
            sym = unarysym[op]
            sub = e["expr"]
            subs = self.emitexpr(sub, unaryprec if op != "Minus" else unaryprec, isright=True)
            if sub["type"] == "AstExprBinary" and binprec[sub["op"]] < unaryprec:
                subs = f"({subs})"
            elif sub["type"] == "AstExprIfElse":
                subs = f"({subs})"
            if e.get("_force_paren"):
                s = f"{sym}({self.emitexpr(sub)})"
            else:
                s = jointokens(sym, subs)
            if parentprec > unaryprec:
                return f"({s})"
            return s
        if t == "AstExprBinary":
            op = e["op"]
            prec = binprec[op]
            sym = binsym[op]
            lefts = self.emitexpr(e["left"], prec, isright=False)
            rights = self.emitexpr(e["right"], prec, isright=True)
            if e["left"]["type"] == "AstExprBinary":
                lp = binprec[e["left"]["op"]]
                if lp < prec or (lp == prec and op in rightassoc):
                    lefts = f"({lefts})"
            elif e["left"]["type"] == "AstExprIfElse":
                lefts = f"({lefts})"
            if e["right"]["type"] == "AstExprBinary":
                rp = binprec[e["right"]["op"]]
                if rp < prec or (rp == prec and op not in rightassoc):
                    rights = f"({rights})"
            elif e["right"]["type"] == "AstExprIfElse":
                rights = f"({rights})"
            if op == "Pow" and e["left"]["type"] == "AstExprUnary":
                lefts = f"({lefts})"
            s = jointokens(jointokens(lefts, sym), rights)
            needp = parentprec > prec or (parentprec == prec and (
                (isright and op not in rightassoc) or (not isright and op in rightassoc)
            ))
            return f"({s})" if needp else s
        if t == "AstExprIndexName":
            base = self.emitexpr(e["expr"])
            if self.needscallparens(e["expr"]):
                base = f"({base})"
            opch = e.get("op", ".")
            if self.bit32spacequirk and opch == "." and base and base[-1].isdigit() and not e.get("_no_space_dot"):
                return f"{base} .{e['index']}"
            return f"{base}{opch}{e['index']}"
        if t == "AstExprIndexExpr":
            base = self.emitexpr(e["expr"])
            if self.needscallparens(e["expr"]):
                base = f"({base})"
            idx = self.emitexpr(e["index"])
            return f"{base}[{idx}]"
        if t == "AstExprCall":
            args = e.get("args") or []
            if e.get("self"):
                fnnode = e["func"]
                base = self.emitexpr(fnnode["expr"])
                if self.needscallparens(fnnode["expr"]):
                    base = f"({base})"
                callee = f"{base}:{fnnode['index']}"
            else:
                callee = self.emitexpr(e["func"])
                if self.needscallparens(e["func"]):
                    callee = f"({callee})"
            if e.get("_str_sugar") and len(args) == 1 and args[0]["type"] == "AstExprConstantString":
                return f"{callee}{self.emitexpr(args[0])}"
            argss = ",".join(self.emitexpr(a) for a in args)
            return f"{callee}({argss})"
        if t == "AstExprTable":
            parts = []
            for it in e.get("items") or []:
                k = it["kind"].lower()
                if k == "list" or "key" not in it:
                    parts.append(self.emitexpr(it["value"]))
                elif k == "record":
                    kn = it["key"]["value"] if isinstance(it["key"], dict) else str(it["key"])
                    if isinstance(kn, (bytes, bytearray)):
                        kn = kn.decode("latin1")
                    parts.append(f"{kn}={self.emitexpr(it['value'])}")
                else:
                    parts.append(f"[{self.emitexpr(it['key'])}]={self.emitexpr(it['value'])}")
            return "{" + ",".join(parts) + "}"
        if t == "AstExprFunction":
            s = f"function{self.emitfunctail(e)}"
            if parentprec > 0:
                return f"({s})"
            return s
        if t == "AstExprIfElse":
            cond = self.emitexpr(e["condition"])
            te = self.emitexpr(e["trueExpr"])
            fe = self.emitexpr(e["falseExpr"])
            r = jointokens("if", cond)
            r = jointokens(r, "then")
            r = jointokens(r, te)
            if e["falseExpr"]["type"] == "AstExprIfElse" and not e.get("_no_elseif"):
                sub = fe[2:] if fe.startswith("if") else " " + fe
                r = jointokens(r, "else" + fe)
            else:
                r = jointokens(r, "else")
                r = jointokens(r, fe)
            if parentprec > 0:
                return f"({r})"
            return r
        if t == "AstExprInterpString":
            strs = e.get("strings") or []
            exprs = e.get("expressions") or []
            chunks = []
            for i, sraw in enumerate(strs):
                if sraw:
                    chunks.append(formatluastring(strtobytes(sraw)))
                if i < len(exprs):
                    chunks.append(f"tostring({self.emitexpr(exprs[i])})")
            s = "..".join(chunks) if chunks else "''"
            return f"({s})" if parentprec > binprec["Concat"] else s
        if t == "AstExprRaw":
            return e["code"]
        raise NotImplementedError(f"Unsupported expression type: {t}")


class luauprettyprinter:

    def __init__(self, indentstr: str = "    ") -> None:
        self.ind = indentstr

    def locname(self, loc: dict[str, Any]) -> str:
        return loc["name"]

    def pad(self, depth: int) -> str:
        return self.ind * depth

    def needscallparens(self, e: dict[str, Any]) -> bool:
        return e["type"] not in (
            "AstExprLocal", "AstExprGlobal", "AstExprIndexName",
            "AstExprIndexExpr", "AstExprCall", "AstExprGroup",
        )

    def formatstring(self, raw: bytes) -> str:
        if all(32 <= b < 127 and b not in (92, 96) for b in raw):
            if 34 not in raw:
                return '"' + raw.decode("ascii") + '"'
            if 39 not in raw:
                return "'" + raw.decode("ascii") + "'"
        return formatluastring(raw)

    def emitroot(self, root: dict[str, Any]) -> str:
        lines = self.ppemitblock(root.get("body") or [], 0)
        return ("\n".join(lines) + "\n") if lines else ""

    def ppemitblock(self, stats: list[dict[str, Any]], depth: int) -> list[str]:
        out: list[str] = []
        for st in stats:
            out.extend(self.ppemitstat(st, depth))
        return out

    def emitfunctail(self, fn: dict[str, Any], depth: int, methodskipself: bool = False) -> str:
        args = list(fn.get("args") or [])
        if methodskipself and args and args[0].get("_explicit_self"):
            args = args[1:]
        params = [self.locname(a) for a in args]
        if fn.get("vararg"):
            params.append("...")
        body = (fn.get("body") or {}).get("body") or []
        sig = f"({', '.join(params)})"
        if not body:
            return f"{sig}\n{self.pad(depth)}end"
        inner = self.ppemitblock(body, depth + 1)
        return f"{sig}\n" + "\n".join(inner) + f"\n{self.pad(depth)}end"

    def ppemitstat(self, st: dict[str, Any], depth: int) -> list[str]:
        t = st["type"]
        p = self.pad(depth)
        if t == "AstStatLocal":
            vs = ", ".join(self.locname(v) for v in st["vars"])
            vals = st.get("values") or []
            if not vals:
                return [f"{p}local {vs}"]
            return [f"{p}local {vs} = {', '.join(self.emitexpr(v, depth) for v in vals)}"]
        if t == "AstStatAssign":
            vs = ", ".join(self.emitexpr(v, depth) for v in st["vars"])
            vals = ", ".join(self.emitexpr(v, depth) for v in st["values"])
            return [f"{p}{vs} = {vals}"]
        if t == "AstStatCompoundAssign":
            sym = binsym[st["op"]]
            return [f"{p}{self.emitexpr(st['var'], depth)} {sym}= {self.emitexpr(st['value'], depth)}"]
        if t == "AstStatExpr":
            return [f"{p}{self.emitexpr(st['expr'], depth)}"]
        if t == "AstStatReturn":
            lst = st.get("list") or []
            if not lst:
                return [f"{p}return"]
            return [f"{p}return {', '.join(self.emitexpr(v, depth) for v in lst)}"]
        if t == "AstStatBreak":
            return [f"{p}break"]
        if t == "AstStatContinue":
            return [f"{p}continue"]
        if t == "AstStatIf":
            lines = [f"{p}if {self.emitexpr(st['condition'], depth)} then"]
            lines.extend(self.ppemitblock(st["thenbody"]["body"], depth + 1))
            eb = st.get("elsebody")
            while eb is not None:
                if eb["type"] == "AstStatIf":
                    lines.append(f"{p}elseif {self.emitexpr(eb['condition'], depth)} then")
                    lines.extend(self.ppemitblock(eb["thenbody"]["body"], depth + 1))
                    eb = eb.get("elsebody")
                else:
                    lines.append(f"{p}else")
                    lines.extend(self.ppemitblock(eb["body"], depth + 1))
                    eb = None
            lines.append(f"{p}end")
            return lines
        if t == "AstStatWhile":
            lines = [f"{p}while {self.emitexpr(st['condition'], depth)} do"]
            lines.extend(self.ppemitblock(st["body"]["body"], depth + 1))
            lines.append(f"{p}end")
            return lines
        if t == "AstStatRepeat":
            lines = [f"{p}repeat"]
            lines.extend(self.ppemitblock(st["body"]["body"], depth + 1))
            lines.append(f"{p}until {self.emitexpr(st['condition'], depth)}")
            return lines
        if t == "AstStatFor":
            v = self.locname(st["var"])
            frm = self.emitexpr(st["from"], depth)
            to = self.emitexpr(st["to"], depth)
            hdr = f"{p}for {v} = {frm}, {to}"
            if st.get("step") is not None:
                hdr += f", {self.emitexpr(st['step'], depth)}"
            lines = [hdr + " do"]
            lines.extend(self.ppemitblock(st["body"]["body"], depth + 1))
            lines.append(f"{p}end")
            return lines
        if t == "AstStatForIn":
            vs = ", ".join(self.locname(v) for v in st["vars"])
            vals = ", ".join(self.emitexpr(v, depth) for v in st["values"])
            lines = [f"{p}for {vs} in {vals} do"]
            lines.extend(self.ppemitblock(st["body"]["body"], depth + 1))
            lines.append(f"{p}end")
            return lines
        if t == "AstStatLocalFunction":
            nm = self.locname(st["name"])
            return [f"{p}local function {nm}{self.emitfunctail(st['func'], depth)}"]
        if t == "AstStatFunction":
            fn = st["func"]
            nmnode = st["name"]
            if fn.get("self") and nmnode["type"] == "AstExprIndexName":
                nm = f"{self.emitexpr(nmnode['expr'], depth)}:{nmnode['index']}"
                return [f"{p}function {nm}{self.emitfunctail(fn, depth, methodskipself=True)}"]
            if nmnode["type"] in ("AstExprGlobal", "AstExprLocal", "AstExprIndexName"):
                nm = self.emitexpr(nmnode, depth)
                return [f"{p}function {nm}{self.emitfunctail(fn, depth)}"]
            return [f"{p}{self.emitexpr(nmnode, depth)} = function{self.emitfunctail(fn, depth)}"]
        if t == "AstStatBlock":
            lines = [f"{p}do"]
            lines.extend(self.ppemitblock(st["body"], depth + 1))
            lines.append(f"{p}end")
            return lines
        if t in ("AstStatTypeAlias", "AstStatTypeFunction", "AstStatDeclareGlobal", "AstStatDeclareFunction", "AstStatDeclareExternType"):
            return []
        if t == "AstStatRaw":
            return [f"{p}{st['code']}"]
        raise NotImplementedError(f"Unsupported statement type in pretty printer: {t}")

    def emitexpr(self, e: dict[str, Any], depth: int, parentprec: int = 0, isright: bool = False) -> str:
        t = e["type"]
        if t == "AstExprConstantNil":
            return "nil"
        if t == "AstExprConstantBool":
            return "true" if e["value"] else "false"
        if t == "AstExprConstantNumber":
            return formatluanumber(e["value"])
        if t == "AstExprConstantString":
            return self.formatstring(strtobytes(e["value"]))
        if t == "AstExprLocal":
            return self.locname(e["local"])
        if t == "AstExprGlobal":
            return e["global"]
        if t == "AstExprVarargs":
            return "..."
        if t == "AstExprTypeAssertion":
            return self.emitexpr(e["expr"], depth, parentprec, isright)
        if t == "AstExprGroup":
            return f"({self.emitexpr(e['expr'], depth)})"
        if t == "AstExprUnary":
            op = e["op"]
            inner = self.emitexpr(e["expr"], depth, unaryprec)
            if op == "Not":
                s = f"not {inner}"
            elif op == "Len":
                s = f"#{inner}"
            elif op == "Minus":
                s = f"- {inner}" if inner.startswith("-") else f"-{inner}"
            else:
                raise NotImplementedError(op)
            return f"({s})" if parentprec > unaryprec else s
        if t == "AstExprBinary":
            op = e["op"]
            prec = binprec[op]
            sym = binsym[op]
            if op in rightassoc:
                ls = self.emitexpr(e["left"], depth, prec + 1, False)
                rs = self.emitexpr(e["right"], depth, prec, True)
            else:
                ls = self.emitexpr(e["left"], depth, prec, False)
                rs = self.emitexpr(e["right"], depth, prec + 1, True)
            s = f"{ls} {sym} {rs}"
            needp = (prec < parentprec) or (prec == parentprec and (
                (isright and op not in rightassoc) or (not isright and op in rightassoc)
            ))
            return f"({s})" if needp else s
        if t == "AstExprIndexName":
            base = self.emitexpr(e["expr"], depth)
            if self.needscallparens(e["expr"]):
                base = f"({base})"
            return f"{base}{e.get('op', '.')}{e['index']}"
        if t == "AstExprIndexExpr":
            base = self.emitexpr(e["expr"], depth)
            if self.needscallparens(e["expr"]):
                base = f"({base})"
            return f"{base}[{self.emitexpr(e['index'], depth)}]"
        if t == "AstExprCall":
            args = e.get("args") or []
            if e.get("self"):
                fnnode = e["func"]
                base = self.emitexpr(fnnode["expr"], depth)
                if self.needscallparens(fnnode["expr"]):
                    base = f"({base})"
                callee = f"{base}:{fnnode['index']}"
            else:
                callee = self.emitexpr(e["func"], depth)
                if self.needscallparens(e["func"]):
                    callee = f"({callee})"
            return f"{callee}({', '.join(self.emitexpr(a, depth) for a in args)})"
        if t == "AstExprTable":
            items = e.get("items") or []
            if not items:
                return "{}"
            multiline = len(items) > 4 or any(it["value"]["type"] in ("AstExprFunction", "AstExprTable") for it in items)
            itemd = depth + 1 if multiline else depth
            parts = []
            for it in items:
                k = it["kind"].lower()
                if k == "list" or "key" not in it:
                    parts.append(self.emitexpr(it["value"], itemd))
                elif k == "record":
                    kn = it["key"]["value"] if isinstance(it["key"], dict) else str(it["key"])
                    if isinstance(kn, (bytes, bytearray)):
                        kn = kn.decode("latin1")
                    parts.append(f"{kn} = {self.emitexpr(it['value'], itemd)}")
                else:
                    parts.append(f"[{self.emitexpr(it['key'], itemd)}] = {self.emitexpr(it['value'], itemd)}")
            if multiline and (len(items) > 2 or any("\n" in p for p in parts)):
                ip = self.pad(depth + 1)
                return "{\n" + ",\n".join(f"{ip}{x}" for x in parts) + f",\n{self.pad(depth)}}}"
            return "{ " + ", ".join(parts) + " }"
        if t == "AstExprFunction":
            s = f"function{self.emitfunctail(e, depth)}"
            return f"({s})" if parentprec > 0 else s
        if t == "AstExprIfElse":
            s = f"if {self.emitexpr(e['condition'], depth)} then {self.emitexpr(e['trueExpr'], depth)} else {self.emitexpr(e['falseExpr'], depth)}"
            return f"({s})" if parentprec > 0 else s
        if t == "AstExprInterpString":
            strs = e.get("strings") or []
            exprs = e.get("expressions") or []
            chunks = []
            for i, sraw in enumerate(strs):
                if sraw:
                    chunks.append(self.formatstring(strtobytes(sraw)))
                if i < len(exprs):
                    chunks.append(f"tostring({self.emitexpr(exprs[i], depth)})")
            s = " .. ".join(chunks) if chunks else '""'
            return f"({s})" if parentprec > binprec["Concat"] else s
        if t == "AstExprRaw":
            return e["code"]
        raise NotImplementedError(f"Unsupported expression type in pretty printer: {t}")


def prettifyast(root: dict[str, Any], indentstr: str = "    ") -> str:
    return luauprettyprinter(indentstr=indentstr).emitroot(root)
