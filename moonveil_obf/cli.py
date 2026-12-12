import argparse
import json
import sys

from . import validvmtypes, minify, modeconfig, obfuscate, presetconfig, prettify

modes = ["cff", "vm", "safeEnv"]

presets = [
    "cff",
    "vm",
    "safeEnv",
    "ast_lite",
    "ast_cff",
    "ast_constpool",
    "ast_heavy",
    "vm_direct",
    "vm_direct_ast",
    "vm_encrypted",
    "vm_encrypted_ast",
    "vm_encrypted_roblox",
    "vm_selective",
    "vm_selective_encrypted",
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="moonveil_obf",
        description="Clean-room MoonVeil v1.4.5 reconstructed Luau obfuscator",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    pobf = sub.add_parser("obfuscate", help="Obfuscate a Luau script")
    pobf.add_argument("input", help="Input .luau/.lua path")
    pobf.add_argument("-o", "--output", required=True, help="Output .lua path")
    pobf.add_argument("--mode", default=None, choices=modes, help="Official top-level MoonVeil mode: cff, vm, or safeEnv")
    pobf.add_argument("--vm-type", dest="vmtype", default=None, choices=list(validvmtypes), help="VM profile: skid (exact v1.4.5), cat (compact/fast), fox (intense), adder (experimental)")
    pobf.add_argument("--env-lock", dest="envlock", default=None, choices=["auto", "luau", "rbx"], help="Safe Env Stage-1.5 lock (auto=0083bfaa dual Luau+Rbx, luau=Luau-only, rbx=Roblox-only)")
    pobf.add_argument("--b64-threshold", dest="b64threshold", type=int, default=None, help="STR_XOR Base64 wrapping threshold in bytes (default: 48; corpus bounds: 47..51)")
    pobf.add_argument("--preset", default="vm_direct", choices=presets, help="Preset profile (ignored when --mode is set)")
    pobf.add_argument("--vm-func", dest="vmfunc", action="append", default=[], help="Selectively virtualize named function (repeatable)")
    pobf.add_argument("--vm-macro", dest="vmmacro", default=None, help="Comma-separated selective VM macro names (default: MV_VM,VM_PROTECT)")
    pobf.add_argument("--no-vm-bundle", dest="novmbundle", action="store_true", help="Emit separate Base64 payloads per selective VM function instead of 1 unified bundle")
    pobf.add_argument("--no-macros", dest="nomacros", action="store_true", help="Disable MV_*/LPH_*/--!mv:* macro expansion")
    pobf.add_argument("--no-mangle-next", dest="nomanglenext", action="store_true", help="Disable memoized bxor CFF next-state mangling")
    pobf.add_argument("--fake-branches", dest="fakebranches", type=float, default=None, help="Opaque decoy branch probability in CFF (0-100%% or 0.0-1.0, matches cffMangleCfPercent)")
    pobf.add_argument("--fold-constants", dest="foldconstants", action="store_true", help="Enable AST constant folding pre-pass")
    pobf.add_argument("--dce", action="store_true", help="Enable AST dead-code elimination pre-pass")
    pobf.add_argument("--compress", action="store_true", help="Wrap emitted bundle behind LZSS+Base64 loadstring(...)() self-extractor")
    pobf.add_argument("--env-wrapper", dest="envwrapper", action="store_true", help="Resolve globals via sandboxed env table instead of getfenv() (for lute / strict Luau)")
    pobf.add_argument("--vm-debug-info", dest="vmdebuginfo", action="store_true", help="Compile bytecode with -g1 and record proto debug names")
    pobf.add_argument("--opt", type=int, default=None, choices=[0, 1, 2], help="luau-compile optimization level (-O0/-O1/-O2)")
    pobf.add_argument("--seed", type=int, default=None, help="Deterministic 64-bit integer seed (default: OS CSPRNG)")
    pobf.add_argument("--rng", default=None, choices=["csprng", "pcg32", "mt19937"], help="Override RNG backend")
    pobf.add_argument("--compat-header", dest="compatheader", action="store_true", help="Emit MoonVeil v1.4.5 format-compat header line")
    pobf.add_argument("--no-line-check", dest="nolinecheck", action="store_true", help="Disable Stage-1.5 debug.info/traceback line-integrity check for executor compatibility")
    pobf.add_argument("--manifest", help="Optional JSON path to write build manifest")

    ppre = sub.add_parser("prettify", help="Format a Luau script into readable indented code")
    ppre.add_argument("input", help="Input .luau/.lua path")
    ppre.add_argument("-o", "--output", help="Output path (defaults to stdout)")

    pmin = sub.add_parser("minify", help="Optimize (fold constants + DCE) and minify a Luau script")
    pmin.add_argument("input", help="Input .luau/.lua path")
    pmin.add_argument("-o", "--output", help="Output path (defaults to stdout)")
    pmin.add_argument("--no-optimize", dest="nooptimize", action="store_true", help="Skip constant folding & DCE")

    args = ap.parse_args(argv)

    def readtext(path: str) -> str:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
        except UnicodeDecodeError:
            with open(path, "r", encoding="latin1") as f:
                return f.read()

    if args.cmd == "prettify":
        out = prettify(readtext(args.input))
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out)
        else:
            sys.stdout.write(out)
        return 0

    if args.cmd == "minify":
        out = minify(readtext(args.input), optimize=not args.nooptimize)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(out)
        else:
            sys.stdout.write(out)
        return 0

    if args.cmd == "obfuscate":
        src = readtext(args.input)
        if args.mode is not None:
            cfg = modeconfig(
                args.mode,
                envlock=args.envlock or "auto",
                vmtype=args.vmtype or "skid",
                seed=args.seed,
                compatheader=args.compatheader,
            )
        else:
            cfg = presetconfig(args.preset, seed=args.seed, compatheader=args.compatheader)
            if args.vmtype is not None:
                cfg.vmtype = args.vmtype
                if args.vmtype == "cat":
                    cfg.vmmultiplexab = False
                    cfg.vmshuffleoperands = False
                elif args.vmtype in ("fox", "adder"):
                    cfg.vmmultiplexab = True
                    cfg.vmshuffleoperands = True
                    targetfake = 0.35 if args.vmtype == "adder" else 0.25
                    if cfg.cfffakebranchprob < targetfake:
                        cfg.cfffakebranchprob = targetfake
            if args.envlock is not None:
                cfg.envlock = args.envlock
                cfg.vmantitamperroblox = args.envlock == "rbx"
        if args.b64threshold is not None:
            cfg.b64threshold = max(1, args.b64threshold)
        if args.vmfunc:
            cfg.vmselective = True
            cfg.vmfunctions = list(args.vmfunc)
        if args.vmmacro is not None:
            cfg.vmmacronames = tuple(m.strip() for m in args.vmmacro.split(",") if m.strip())
        if args.novmbundle:
            cfg.vmselectivebundle = False
        if args.nomacros:
            cfg.enablemacros = False
        if args.nomanglenext:
            cfg.cffmanglenext = False
        if args.fakebranches is not None:
            p = args.fakebranches
            cfg.cfffakebranchprob = max(0.0, min(1.0, p / 100.0 if p > 1.0 else p))
        if args.foldconstants:
            cfg.foldconstants = True
        if args.dce:
            cfg.deadcodeelimination = True
        if args.compress:
            cfg.compressbundle = True
        if args.envwrapper:
            cfg.envwrapper = True
        if args.vmdebuginfo:
            cfg.vmdebuginfo = True
        if args.opt is not None:
            cfg.vmcompileopt = args.opt
        if args.nolinecheck:
            cfg.vmchecklineintegrity = False
        if args.rng is not None:
            cfg.rngbackend = args.rng

        out, manifest = obfuscate(src, config=cfg)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
        if args.manifest:
            with open(args.manifest, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2)
        print(
            f"Wrote {len(out.encode('utf-8'))} bytes to {args.output} "
            f"(mode={manifest['mode']}, compile_type={manifest.get('compile_type')}, vm_type={manifest.get('vm_type', cfg.vmtype)}, "
            f"rng={manifest.get('rng_backend')}, seed={manifest['seed']})"
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
