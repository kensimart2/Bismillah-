import os
import shutil
from dataclasses import dataclass, field
from typing import Any


def resolveluautool(preferred: str, binaryname: str) -> str:
    if preferred and os.path.isfile(preferred) and os.access(preferred, os.X_OK):
        return preferred
    pkgdir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.path.dirname(pkgdir), "bin", binaryname),
        os.path.join("/tmp/luau_bin", binaryname),
        os.path.join(os.path.expanduser("~"), "moonveil_recon", "bin", binaryname),
    ]
    for cand in candidates:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(binaryname)
    return found or preferred


validvmtypes = ("skid", "cat", "fox", "adder")


compatheader = "-- This script was generated using the MoonVeil Obfuscator v1.4.5 [https://moonveil.cc]"
cleanroomheader = "-- This script was generated using the MoonVeil Obfuscator v1.4.5 [https://moonveil.cc] (reconstructed obf by axom)"


@dataclass
class vmbuildparams:
    u8key: int | None = None
    varintkey: int | None = None
    u32key: int | None = None
    stringsalt: bytes | None = None
    chachasigma: tuple[int, int, int, int] | None = None
    chachanonce: bytes | None = None
    keychunks: tuple[bytes, bytes, bytes, bytes] | None = None
    probename: str | None = None
    tracetag: str | None = None
    upvallayout: tuple[int, int, int] | None = None
    consttags: dict[str, int] | None = None
    opmodes: dict[str, int] | None = None
    kmodes: dict[str, int] | None = None
    metakeys: dict[str, int] | None = None
    protokeys: dict[str, int] | None = None
    instkeys: dict[str, int] | None = None
    varargkeys: dict[str, int] | None = None
    opcodemap: dict[str, int] | None = None
    oplist: list[tuple[int, int, bool]] | None = None


@dataclass
class obfuscationconfig:
    compiletype: str = "cff"
    vmtype: str = "skid"
    envlock: str = "auto"

    vmvirtualize: bool = False
    vmselective: bool = False
    vmselectivebundle: bool = True
    vmmacronames: tuple[str, ...] = ("MV_VM", "VM_PROTECT")
    vmfunctions: list[str] = field(default_factory=list)
    vmencryptedloader: bool = False
    vmantitamperroblox: bool = False
    vmchecklineintegrity: bool = True
    vmdebuginfo: bool = False
    vmencryptstrings: bool = True
    vmmultiplexab: bool = True
    vmshuffleoperands: bool = True
    vmflatteninternals: bool = True
    vmcompileopt: int = 1

    enablemacros: bool = True
    foldconstants: bool = False
    deadcodeelimination: bool = False

    constantpool: bool = False
    hideglobals: bool = False
    encryptstrings: bool = False
    b64threshold: int = 48
    alwaysemitb64helper: bool = True
    loopoffset: bool = False
    invertbranches: bool = False
    invertbranchprob: float = 0.50
    flattencff: bool = False
    flattentoplevel: bool = False
    cffmanglenext: bool = True
    cffcacheprob: float = 0.85
    cffwhileprob: float = 0.50
    cfffakebranchprob: float = 0.0
    cfftablelocalsthreshold: int = 6
    hoisttoplocals: bool | None = None
    obfuscatenumbers: bool = False
    renameidentifiers: bool = True
    minify: bool = True

    compressbundle: bool = False
    envwrapper: bool = False
    lua51compat: bool = False

    header: str = ""
    compatheader: bool = False

    seed: int | None = None
    rngbackend: str | None = None
    vmparams: vmbuildparams = field(default_factory=vmbuildparams)

    luaucompilepath: str = "/tmp/luau_bin/luau-compile"
    luauastpath: str = "/tmp/luau_bin/luau-ast"

    def __post_init__(self) -> None:
        self.luaucompilepath = resolveluautool(self.luaucompilepath, "luau-compile")
        self.luauastpath = resolveluautool(self.luauastpath, "luau-ast")

    def effectiveheader(self) -> str:
        return compatheader if self.compatheader else self.header


    def effectiveenvlock(self) -> str:
        if self.envlock != "auto":
            return self.envlock
        return "rbx" if self.vmantitamperroblox else "auto"


def modeconfig(
    compiletype: str = "cff",
    envlock: str = "auto",
    vmtype: str = "skid",
    seed: int | None = None,
    compatheader: bool = False,
    cffmanglestrings: bool = True,
    cffmangleglobals: bool = True,
    cffdecompose: bool = True,
    cffmanglenext: bool = True,
    cffmanglecfpercent: float = 0.0,
    vmdebuginfo: bool = False,
    foldconstants: bool = False,
    deadcodeelimination: bool = False,
    compressbundle: bool = False,
    envwrapper: bool = False,
) -> obfuscationconfig:
    ct = compiletype.strip()
    vt = vmtype.strip().lower()
    if vt not in validvmtypes:
        raise ValueError(f"Unknown vm_type {vmtype!r}; choose from {', '.join(validvmtypes)}")
    vmmux = vt != "cat"
    vmshuf = vt != "cat"
    vmfake = 0.35 if vt == "adder" else (0.25 if vt == "fox" else 0.0)
    fakep = max(0.0, min(1.0, cffmanglecfpercent / 100.0 if cffmanglecfpercent > 1.0 else cffmanglecfpercent))
    if ct == "cff":
        return obfuscationconfig(
            compiletype="cff",
            vmtype=vt,
            vmmultiplexab=vmmux,
            vmshuffleoperands=vmshuf,
            constantpool=(vt == "adder"),
            hideglobals=cffmangleglobals,
            encryptstrings=cffmanglestrings,
            loopoffset=cffmanglestrings,
            invertbranches=cffdecompose,
            flattencff=cffdecompose,
            flattentoplevel=cffdecompose,
            cffmanglenext=cffmanglenext,
            cfffakebranchprob=fakep,
            obfuscatenumbers=cffdecompose,
            foldconstants=foldconstants,
            deadcodeelimination=deadcodeelimination,
            compressbundle=compressbundle,
            envwrapper=envwrapper,
            vmdebuginfo=vmdebuginfo,
            seed=seed,
            compatheader=compatheader,
        )
    if ct == "vm":
        return obfuscationconfig(
            compiletype="vm",
            vmtype=vt,
            vmvirtualize=True,
            vmencryptedloader=False,
            vmmultiplexab=vmmux,
            vmshuffleoperands=vmshuf,
            vmflatteninternals=True,
            cffmanglenext=cffmanglenext,
            cfffakebranchprob=vmfake if cffmanglecfpercent == 0.0 else fakep,
            vmdebuginfo=vmdebuginfo,
            hideglobals=cffmangleglobals,
            encryptstrings=cffmanglestrings,
            loopoffset=cffmanglestrings,
            invertbranches=cffmanglestrings,
            foldconstants=foldconstants,
            deadcodeelimination=deadcodeelimination,
            compressbundle=compressbundle,
            envwrapper=envwrapper,
            seed=seed,
            compatheader=compatheader,
        )
    if ct in ("safeEnv", "safe_env", "safeenv"):
        return obfuscationconfig(
            compiletype="safeEnv",
            vmtype=vt,
            envlock=envlock,
            vmvirtualize=True,
            vmencryptedloader=True,
            vmantitamperroblox=(envlock == "rbx"),
            vmmultiplexab=vmmux,
            vmshuffleoperands=vmshuf,
            vmflatteninternals=True,
            cffmanglenext=cffmanglenext,
            cfffakebranchprob=vmfake if cffmanglecfpercent == 0.0 else fakep,
            vmdebuginfo=vmdebuginfo,
            hideglobals=cffmangleglobals,
            encryptstrings=cffmanglestrings,
            loopoffset=cffmanglestrings,
            invertbranches=cffmanglestrings,
            foldconstants=foldconstants,
            deadcodeelimination=deadcodeelimination,
            compressbundle=compressbundle,
            envwrapper=envwrapper,
            seed=seed,
            compatheader=compatheader,
        )
    raise ValueError(f"Unknown compile_type {compiletype!r}; choose 'cff', 'vm', or 'safeEnv'")


allowedapioptionkeys = {
    "compileType", "vmType", "vmDebug", "safeEnvLock", "cff",
    "compress", "envWrapper", "lineIntegrity", "lua51Compat",
    "cffDecompose", "cffMangleNext", "cffMangleStrings", "cffMangleGlobals", "cffMangleCfPercent",
    "preset", "seed", "b64Threshold", "foldConstants", "dce", "optLevel",
    "vmFunctions", "vmMacroNames", "noVmBundle", "enableMacros", "compatHeader",
}
allowedapicffkeys = {"decompose", "mangleNext", "mangleStrings", "mangleGlobals", "mangleCfPercent"}


def apioptionstoconfig(options: dict[str, Any] | None = None, seed: int | None = None) -> obfuscationconfig:
    if options is None:
        options = {}
    if not isinstance(options, dict):
        raise ValueError("'options' must be a JSON object")
    unknown = set(options.keys()) - allowedapioptionkeys
    if unknown:
        raise ValueError(f"Unknown option field(s): {', '.join(sorted(unknown))}")

    effseed = seed if seed is not None else options.get("seed")
    if effseed is not None and (isinstance(effseed, bool) or not isinstance(effseed, int)):
        raise ValueError("'options.seed' must be an integer or null")

    compathdr = bool(options.get("compatHeader", False))
    presetname = options.get("preset")
    if presetname:
        if not isinstance(presetname, str):
            raise ValueError("'options.preset' must be a string")
        cfg = presetconfig(presetname, seed=effseed, compatheader=compathdr)
        if "vmType" in options:
            vt = str(options["vmType"]).strip().lower()
            if vt not in validvmtypes:
                raise ValueError(f"Invalid vmType {vt!r}; choose from {', '.join(validvmtypes)}")
            cfg.vmtype = vt
            cfg.vmmultiplexab = vt != "cat"
            cfg.vmshuffleoperands = vt != "cat"
            if vt == "fox" and cfg.cfffakebranchprob == 0.0:
                cfg.cfffakebranchprob = 0.25
            elif vt == "adder" and cfg.cfffakebranchprob < 0.35:
                cfg.cfffakebranchprob = 0.35
        if "safeEnvLock" in options:
            lk = str(options["safeEnvLock"]).strip()
            if lk not in ("auto", "luau", "rbx"):
                raise ValueError("Invalid safeEnvLock; choose 'luau', 'rbx', or 'auto'")
            cfg.envlock = lk
            cfg.vmantitamperroblox = lk == "rbx"
    else:
        ct = options.get("compileType", "cff")
        if ct not in ("cff", "vm", "safeEnv"):
            raise ValueError(f"Invalid compileType {ct!r}; choose 'cff', 'vm', or 'safeEnv'")
        vt = str(options.get("vmType", "skid")).strip().lower()
        if vt not in validvmtypes:
            raise ValueError(f"Invalid vmType {vt!r}; choose from {', '.join(validvmtypes)}")
        lk = str(options.get("safeEnvLock", "luau" if ct == "safeEnv" else "auto")).strip()
        if lk not in ("auto", "luau", "rbx"):
            raise ValueError("Invalid safeEnvLock; choose 'luau', 'rbx', or 'auto'")

        cffobj = options.get("cff")
        if cffobj is not None:
            if not isinstance(cffobj, dict):
                raise ValueError("'options.cff' must be a JSON object")
            badc = set(cffobj.keys()) - allowedapicffkeys
            if badc:
                raise ValueError(f"Unknown options.cff field(s): {', '.join(sorted(badc))}")
        else:
            cffobj = {}

        def flag(nestedk: str, flatk: str, default: bool) -> bool:
            if nestedk in cffobj:
                if not isinstance(cffobj[nestedk], bool):
                    raise ValueError(f"'options.cff.{nestedk}' must be a boolean")
                return cffobj[nestedk]
            if flatk in options:
                if not isinstance(options[flatk], bool):
                    raise ValueError(f"'options.{flatk}' must be a boolean")
                return options[flatk]
            return default

        hasanycff = bool(cffobj) or any(
            k in options for k in ("cffDecompose", "cffMangleNext", "cffMangleStrings", "cffMangleGlobals", "cffMangleCfPercent")
        )
        defbool = False if (ct == "cff" and hasanycff) else True
        decompose = flag("decompose", "cffDecompose", defbool)
        manglenext = flag("mangleNext", "cffMangleNext", True if not hasanycff else False)
        manglestr = flag("mangleStrings", "cffMangleStrings", defbool)
        mangleglob = flag("mangleGlobals", "cffMangleGlobals", defbool)

        pctraw = cffobj.get("mangleCfPercent", options.get("cffMangleCfPercent", 0.0))
        if isinstance(pctraw, bool) or not isinstance(pctraw, (int, float)) or not (0 <= pctraw <= 100):
            raise ValueError("'mangleCfPercent' must be a number between 0 and 100")

        cfg = modeconfig(
            compiletype=ct,
            envlock=lk,
            vmtype=vt,
            seed=effseed,
            compatheader=compathdr,
            cffmanglestrings=manglestr,
            cffmangleglobals=mangleglob,
            cffdecompose=decompose,
            cffmanglenext=manglenext,
            cffmanglecfpercent=float(pctraw),
        )

    if "vmDebug" in options:
        if not isinstance(options["vmDebug"], bool):
            raise ValueError("'options.vmDebug' must be a boolean")
        cfg.vmdebuginfo = options["vmDebug"]
    if "compress" in options:
        if not isinstance(options["compress"], bool):
            raise ValueError("'options.compress' must be a boolean")
        cfg.compressbundle = options["compress"]
    if "envWrapper" in options:
        if not isinstance(options["envWrapper"], bool):
            raise ValueError("'options.envWrapper' must be a boolean")
        cfg.envwrapper = options["envWrapper"]
    if "lineIntegrity" in options:
        if not isinstance(options["lineIntegrity"], bool):
            raise ValueError("'options.lineIntegrity' must be a boolean")
        cfg.vmchecklineintegrity = options["lineIntegrity"]
    if "lua51Compat" in options:
        if not isinstance(options["lua51Compat"], bool):
            raise ValueError("'options.lua51Compat' must be a boolean")
        cfg.lua51compat = options["lua51Compat"]
        if cfg.lua51compat:
            cfg.vmvirtualize = False
            cfg.vmselective = False
            cfg.compressbundle = False
            cfg.envwrapper = True
    if "foldConstants" in options:
        cfg.foldconstants = bool(options["foldConstants"])
    if "dce" in options:
        cfg.deadcodeelimination = bool(options["dce"])
    if "b64Threshold" in options:
        bt = options["b64Threshold"]
        if isinstance(bt, bool) or not isinstance(bt, int) or bt < 1:
            raise ValueError("'options.b64Threshold' must be a positive integer")
        cfg.b64threshold = bt
    if "optLevel" in options:
        ol = options["optLevel"]
        if isinstance(ol, bool) or ol not in (0, 1, 2):
            raise ValueError("'options.optLevel' must be 0, 1, or 2")
        cfg.vmcompileopt = ol
    if "vmFunctions" in options and options["vmFunctions"]:
        cfg.vmselective = True
        cfg.vmfunctions = [str(x) for x in options["vmFunctions"]]
    if "vmMacroNames" in options and options["vmMacroNames"]:
        cfg.vmmacronames = tuple(str(x) for x in options["vmMacroNames"])
    if options.get("noVmBundle"):
        cfg.vmselectivebundle = False
    if "enableMacros" in options:
        cfg.enablemacros = bool(options["enableMacros"])
    return cfg


def presetconfig(name: str, seed: int | None = None, compatheader: bool = False) -> obfuscationconfig:
    if name in ("cff", "vm", "safeEnv"):
        return modeconfig(name, seed=seed, compatheader=compatheader)
    presets = {
        "ast_lite": dict(
            compiletype="cff",
            hideglobals=True, encryptstrings=True, loopoffset=True, invertbranches=True,
        ),
        "ast_cff": dict(
            compiletype="cff",
            hideglobals=True, encryptstrings=True, loopoffset=True, invertbranches=True,
            flattencff=True, flattentoplevel=True, obfuscatenumbers=True,
        ),
        "ast_constpool": dict(
            compiletype="cff",
            constantpool=True, encryptstrings=True, loopoffset=True, invertbranches=True,
            obfuscatenumbers=True,
        ),
        "ast_heavy": dict(
            compiletype="cff",
            constantpool=True, hideglobals=True, encryptstrings=True, loopoffset=True,
            invertbranches=True, flattencff=True, obfuscatenumbers=True,
        ),
        "vm_direct": dict(
            compiletype="vm",
            vmvirtualize=True, vmencryptedloader=False, vmflatteninternals=True,
        ),
        "vm_direct_ast": dict(
            compiletype="vm",
            vmvirtualize=True, vmencryptedloader=False, vmflatteninternals=True,
            hideglobals=True, encryptstrings=True, loopoffset=True, invertbranches=True,
        ),
        "vm_encrypted": dict(
            compiletype="safeEnv", envlock="auto",
            vmvirtualize=True, vmencryptedloader=True, vmflatteninternals=True,
        ),
        "vm_encrypted_ast": dict(
            compiletype="safeEnv", envlock="auto",
            vmvirtualize=True, vmencryptedloader=True, vmflatteninternals=True,
            hideglobals=True, encryptstrings=True, loopoffset=True, invertbranches=True,
        ),
        "vm_encrypted_roblox": dict(
            compiletype="safeEnv", envlock="rbx",
            vmvirtualize=True, vmencryptedloader=True, vmantitamperroblox=True,
            vmflatteninternals=True, hideglobals=True, encryptstrings=True,
            loopoffset=True, invertbranches=True,
        ),
        "vm_selective": dict(
            compiletype="cff",
            vmselective=True, vmencryptedloader=False, vmflatteninternals=True,
            hideglobals=True, encryptstrings=True, loopoffset=True, invertbranches=True,
            flattencff=True, flattentoplevel=True,
        ),
        "vm_selective_encrypted": dict(
            compiletype="safeEnv", envlock="auto",
            vmselective=True, vmencryptedloader=True, vmflatteninternals=True,
            hideglobals=True, encryptstrings=True, loopoffset=True, invertbranches=True,
            flattencff=True, flattentoplevel=True,
        ),
    }
    if name not in presets:
        raise ValueError(f"Unknown preset {name!r}; choose from {sorted(['cff', 'vm', 'safeEnv', *presets])}")
    return obfuscationconfig(seed=seed, compatheader=compatheader, **presets[name])
