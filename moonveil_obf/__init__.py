from typing import Any

from .ast_passes import (
    hasvmmacros,
    parseluauast,
    passconstantfold,
    passdce,
    runastpipeline,
    wrapcompressedbundle,
)
from .config import (
    cleanroomheader,
    compatheader,
    validvmtypes,
    obfuscationconfig,
    vmbuildparams,
    apioptionstoconfig,
    modeconfig,
    presetconfig,
)
from .crypto import b64decode, b64encode, chacha20xor, sha256raw, xorkeylength, xorrepeat, xorsalted
from .lzss import lzsscompress, lzssdecompress
from .prng import obfrng, pcg32
from .renamer import generateidentpool, sanitizeident
from .serializer import luauemitter, formatluanumber, formatluastring, prettifyast
from .vm_compiler import (
    compileselectivevm,
    compilevm,
    deserializemoonveilbytecoderaw,
    reserializemoonveilbytecoderaw,
)


def prettify(source: str, indent: str = "    ", config: obfuscationconfig | None = None) -> str:
    cfg = config or obfuscationconfig()
    root, unused = parseluauast(source, cfg.luauastpath)
    return prettifyast(root, indentstr=indent)


def minify(source: str, optimize: bool = True, config: obfuscationconfig | None = None) -> str:
    cfg = config or obfuscationconfig()
    root, unused = parseluauast(source, cfg.luauastpath)
    if optimize:
        passconstantfold(root)
        passdce(root)
    return luauemitter(renamemap={}, bit32spacequirk=False).emitroot(root)


def obfuscate(
    source: str,
    config: obfuscationconfig | None = None,
    seed: int | None = None,
    preset: str | None = None,
    mode: str | None = None,
    envlock: str = "auto",
    vmtype: str = "skid",
) -> tuple[str, dict[str, Any]]:
    if config is None:
        if mode is not None:
            config = modeconfig(mode, envlock=envlock, vmtype=vmtype, seed=seed)
        else:
            config = presetconfig(preset or "vm_direct", seed=seed)
    elif seed is not None:
        config.seed = seed
    rng = obfrng(config.seed, backend=config.rngbackend)

    if config.vmselective or config.vmfunctions:
        out, manifest = compileselectivevm(source, rng, config)
        manifest["seed"] = rng.seed
        manifest["rng_backend"] = rng.backend
        manifest["passes"] = enabledpasses(config)
        return out, manifest

    if config.vmvirtualize:
        out, manifest = compilevm(source, rng, config)
        manifest["seed"] = rng.seed
        manifest["rng_backend"] = rng.backend
        manifest["passes"] = enabledpasses(config)
        return out, manifest

    root, ug = parseluauast(source, config.luauastpath)
    if config.enablemacros and hasvmmacros(source, root, config.vmmacronames):
        out, manifest = compileselectivevm(source, rng, config)
        manifest["seed"] = rng.seed
        manifest["rng_backend"] = rng.backend
        manifest["passes"] = enabledpasses(config)
        return out, manifest

    out = runastpipeline(root, ug, rng, config, vmmode=False)
    manifest = {
        "mode": "AST_ONLY",
        "compile_type": config.compiletype,
        "seed": rng.seed,
        "rng_backend": rng.backend,
        "passes": enabledpasses(config),
        "input_bytes": len(source.encode("utf-8")),
        "output_bytes": len(out.encode("utf-8")),
    }
    return out, manifest


def enabledpasses(cfg: obfuscationconfig) -> list[str]:
    p = []
    if cfg.foldconstants:
        p.append("CONST_FOLD")
    if cfg.deadcodeelimination:
        p.append("DCE")
    if cfg.vmselective or cfg.vmfunctions:
        p.append("VM_SELECTIVE_4UV" if cfg.vmencryptedloader else "VM_SELECTIVE")
    elif cfg.vmvirtualize:
        p.append("VM_LOADER_4UV" if cfg.vmencryptedloader else "VM_DIRECT")
    if cfg.constantpool and not cfg.vmvirtualize and not cfg.vmselective:
        p.append("CONST_POOL")
    if cfg.hideglobals:
        p.append("ENV_HIDE")
    if cfg.encryptstrings:
        p.append("STR_XOR")
    if cfg.loopoffset:
        p.append("LOOP_OFF")
    if cfg.invertbranches:
        p.append("IF_INV")
    if cfg.flattencff or ((cfg.vmvirtualize or cfg.vmselective) and cfg.vmflatteninternals):
        p.append("CFF")
    if cfg.obfuscatenumbers:
        p.append("NUM_OBF")
    if cfg.renameidentifiers:
        p.append("RENAME")
    if cfg.minify:
        p.append("MINIFY")
    if cfg.compressbundle:
        p.append("COMPRESS_BUNDLE")
    if cfg.envwrapper:
        p.append("ENV_WRAPPER")
    return p


__all__ = [
    "obfuscationconfig", "vmbuildparams", "validvmtypes",
    "modeconfig", "presetconfig", "apioptionstoconfig",
    "cleanroomheader", "compatheader",
    "obfrng", "pcg32", "obfuscate", "prettify", "minify",
    "compilevm", "compileselectivevm", "wrapcompressedbundle",
    "lzsscompress", "lzssdecompress",
    "b64encode", "b64decode", "chacha20xor", "sha256raw",
    "xorrepeat", "xorsalted", "xorkeylength",
    "formatluastring", "formatluanumber", "prettifyast",
    "generateidentpool", "sanitizeident",
    "deserializemoonveilbytecoderaw", "reserializemoonveilbytecoderaw",
]
