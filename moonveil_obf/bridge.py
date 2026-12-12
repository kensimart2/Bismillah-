import json
import os
import subprocess
import sys
import tempfile
import time
from typing import Any

from . import apioptionstoconfig, obfuscate
from .config import resolveluautool

TARGET_PROFILES: dict[str, dict[str, Any]] = {
    "roblox": {
        "id": "roblox",
        "label": "Roblox Executor OP (Default)",
        "aliases": ["rbx", "executor", "exec", "solara", "wave", "delta", "xeno", "default", "strong", "recommended"],
        "summary": "OP Roblox-locked 3-Stage ChaCha20 VM + Fox profile + Rolling PC/Constant encryption (Zero loadstring, Delta/Solara/Xeno safe)",
        "recommended": True,
        "options": {
            "preset": "vm_encrypted_roblox",
            "vmType": "fox",
            "safeEnvLock": "rbx",
            "foldConstants": True,
            "dce": True,
            "optLevel": 2,
            "compress": False,
            "envWrapper": False,
            "lineIntegrity": False,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "roblox_max": {
        "id": "roblox_max",
        "label": "Roblox Maximum (Adder VM + Line Lock)",
        "aliases": ["max", "extreme", "hardcore", "adder"],
        "summary": "Maximum protection: Adder VM (35% opaque branches) + Roblox lock + line integrity check",
        "recommended": False,
        "options": {
            "preset": "vm_encrypted_roblox",
            "vmType": "adder",
            "safeEnvLock": "rbx",
            "foldConstants": True,
            "dce": True,
            "optLevel": 2,
            "compress": False,
            "envWrapper": False,
            "lineIntegrity": True,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "studio": {
        "id": "studio",
        "label": "Roblox Studio (No Loadstring)",
        "aliases": ["rbx_studio", "localscript", "serverscript"],
        "summary": "Roblox-locked 3-Stage VM without outer loadstring() for Studio Script/LocalScript",
        "recommended": False,
        "options": {
            "preset": "vm_encrypted_roblox",
            "vmType": "fox",
            "safeEnvLock": "rbx",
            "foldConstants": True,
            "dce": True,
            "optLevel": 2,
            "compress": False,
            "envWrapper": False,
            "lineIntegrity": True,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "universal": {
        "id": "universal",
        "label": "Universal Luau + Roblox",
        "aliases": ["auto", "univ"],
        "summary": "3-Stage ChaCha20 VM + Fox CFF + Full AST (Dual Luau CLI & Roblox)",
        "recommended": False,
        "options": {
            "preset": "vm_encrypted_ast",
            "vmType": "fox",
            "safeEnvLock": "auto",
            "foldConstants": True,
            "dce": True,
            "optLevel": 2,
            "compress": False,
            "envWrapper": False,
            "lineIntegrity": True,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "lune": {
        "id": "lune",
        "label": "Strict Luau / Lune / Lute",
        "aliases": ["strict", "lute", "luau"],
        "summary": "Luau-locked 3-Stage VM using sandboxed env table instead of getfenv()",
        "recommended": False,
        "options": {
            "preset": "vm_encrypted_ast",
            "vmType": "fox",
            "safeEnvLock": "luau",
            "foldConstants": True,
            "dce": True,
            "optLevel": 2,
            "compress": False,
            "envWrapper": True,
            "lineIntegrity": True,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "selective": {
        "id": "selective",
        "label": "Selective VM (High FPS Loops)",
        "aliases": ["sel", "fps", "macro"],
        "summary": "Virtualizes MV_VM / VM_PROTECT functions; keeps remaining code in AST+CFF",
        "recommended": False,
        "options": {
            "preset": "vm_selective_encrypted",
            "vmType": "fox",
            "safeEnvLock": "rbx",
            "foldConstants": True,
            "dce": True,
            "optLevel": 2,
            "compress": False,
            "envWrapper": False,
            "lineIntegrity": False,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "cff": {
        "id": "cff",
        "label": "Fast AST + CFF (No VM Overhead)",
        "aliases": ["fast", "ast", "light", "lite"],
        "summary": "Pure AST pipeline: Control-Flow Flattening, Constant Pool, String XOR, Global Hide",
        "recommended": False,
        "options": {
            "preset": "ast_heavy",
            "vmType": "fox",
            "cffMangleCfPercent": 25,
            "foldConstants": True,
            "dce": True,
            "compress": False,
            "envWrapper": False,
            "lua51Compat": False,
            "compatHeader": False,
        },
    },
    "lua51": {
        "id": "lua51",
        "label": "Standard Lua 5.1 / LuaJIT / FiveM",
        "aliases": ["fivem", "luajit", "lua54", "generic"],
        "summary": "Pure AST+CFF with automatic bit32 polyfill and _G env wrapper (no Luau VM calls)",
        "recommended": False,
        "options": {
            "preset": "ast_heavy",
            "cffMangleCfPercent": 20,
            "foldConstants": True,
            "dce": True,
            "compress": False,
            "envWrapper": True,
            "lua51Compat": True,
            "compatHeader": False,
        },
    },
}


def resolve_target_id(name: str | None) -> str:
    if not name:
        return "roblox"
    low = name.strip().lower()
    if low in TARGET_PROFILES:
        return low
    for tid, prof in TARGET_PROFILES.items():
        if low in prof["aliases"]:
            return tid
    return "roblox"


def verify_syntax_with_luau_compile(code: str, compiler_path: str) -> tuple[bool, str]:
    with tempfile.NamedTemporaryFile("wb", suffix=".luau", delete=False) as tf:
        tf.write(code.encode("utf-8"))
        tmp = tf.name
    try:
        res = subprocess.run([compiler_path, "--binary", "-O1", tmp], capture_output=True)
        if res.returncode != 0:
            return False, res.stderr.decode("utf-8", "replace").strip()
        if not res.stdout or res.stdout[0] == 0:
            err = res.stdout[1:].decode("utf-8", "replace").strip() if res.stdout else "empty compiler output"
            return False, err
        return True, "Valid Luau bytecode"
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def run_in_luau_vm(code: str, timeout_sec: float = 4.0) -> dict[str, Any]:
    luau_bin = resolveluautool("/tmp/luau_bin/luau", "luau")
    if not os.path.isfile(luau_bin):
        return {"executed": False, "error": "luau runtime binary not found"}
    with tempfile.NamedTemporaryFile("wb", suffix=".luau", delete=False) as tf:
        tf.write(code.encode("utf-8"))
        tmp = tf.name
    try:
        t0 = time.perf_counter()
        res = subprocess.run([luau_bin, tmp], capture_output=True, text=True, timeout=timeout_sec)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "executed": True,
            "exitCode": res.returncode,
            "stdout": res.stdout[:4000],
            "stderr": res.stderr[:2000],
            "durationMs": ms,
        }
    except subprocess.TimeoutExpired:
        return {"executed": False, "error": f"Execution timed out after {timeout_sec}s"}
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def handle_obfuscate(payload: dict[str, Any]) -> dict[str, Any]:
    source = payload.get("source", "")
    if not isinstance(source, str) or not source.strip():
        return {"ok": False, "error": "Input script is empty."}

    target_raw = payload.get("target")
    target_id = resolve_target_id(target_raw) if target_raw else None
    merged_options: dict[str, Any] = {}
    if target_id and target_id in TARGET_PROFILES:
        merged_options.update(TARGET_PROFILES[target_id]["options"])

    overrides = payload.get("options")
    if isinstance(overrides, dict):
        for k, v in overrides.items():
            if v is not None:
                merged_options[k] = v

    if not merged_options:
        merged_options = dict(TARGET_PROFILES["roblox"]["options"])
        target_id = "roblox"

    t0 = time.perf_counter()
    cfg = apioptionstoconfig(merged_options)
    output, manifest = obfuscate(source, config=cfg)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    syntax_ok, syntax_msg = verify_syntax_with_luau_compile(output, cfg.luaucompilepath)

    exec_result = None
    if payload.get("runTest"):
        if cfg.effectiveenvlock() == "rbx":
            exec_result = {
                "executed": False,
                "skipped": True,
                "message": "Skipped local execution: target is Roblox-locked (safeEnvLock='rbx') and intentionally rejects non-Roblox environments.",
            }
        else:
            exec_result = run_in_luau_vm(output)

    return {
        "ok": True,
        "target": target_id or "custom",
        "output": output,
        "manifest": {
            **manifest,
            "input_bytes": len(source.encode("utf-8")),
            "output_bytes": len(output.encode("utf-8")),
            "elapsed_ms": elapsed_ms,
            "syntax_verified": syntax_ok,
            "syntax_message": syntax_msg,
            "line_integrity": cfg.vmchecklineintegrity,
            "compressed": cfg.compressbundle,
            "env_wrapper": cfg.envwrapper,
            "lua51_compat": cfg.lua51compat,
        },
        "execution": exec_result,
    }


def main() -> int:
    raw = sys.stdin.read()
    try:
        req = json.loads(raw) if raw.strip() else {}
        action = req.get("action", "obfuscate")
        if action == "profiles":
            res = {"ok": True, "profiles": list(TARGET_PROFILES.values())}
        elif action == "obfuscate":
            res = handle_obfuscate(req)
        else:
            res = {"ok": False, "error": f"Unknown action: {action}"}
    except Exception as exc:
        res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    sys.stdout.write(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
