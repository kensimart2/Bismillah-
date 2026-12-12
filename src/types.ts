export type TargetId =
  | 'universal'
  | 'roblox'
  | 'roblox_max'
  | 'studio'
  | 'lune'
  | 'selective'
  | 'cff'
  | 'lua51';

export interface ObfuscateOptions {
  preset?: string;
  compileType?: 'cff' | 'vm' | 'safeEnv';
  vmType?: 'skid' | 'cat' | 'fox' | 'adder';
  safeEnvLock?: 'auto' | 'rbx' | 'luau';
  compress?: boolean;
  envWrapper?: boolean;
  lineIntegrity?: boolean;
  lua51Compat?: boolean;
  foldConstants?: boolean;
  dce?: boolean;
  optLevel?: 0 | 1 | 2;
  cffMangleCfPercent?: number;
  compatHeader?: boolean;
}

export interface TargetProfile {
  id: TargetId;
  label: string;
  aliases: string[];
  summary: string;
  recommended: boolean;
  options: ObfuscateOptions;
}

export interface ObfuscateResponse {
  ok: boolean;
  target?: string;
  output?: string;
  error?: string;
  manifest?: {
    mode: string;
    compile_type?: string;
    vm_type?: string;
    env_lock?: string | null;
    passes?: string[];
    input_bytes: number;
    output_bytes: number;
    elapsed_ms: number;
    syntax_verified: boolean;
    syntax_message: string;
    line_integrity: boolean;
    compressed: boolean;
    env_wrapper: boolean;
    lua51_compat: boolean;
    active_opcodes?: number;
    mux_aliases?: number;
    selective_vm_count?: number;
  };
  execution?: {
    executed: boolean;
    skipped?: boolean;
    message?: string;
    exitCode?: number;
    stdout?: string;
    stderr?: string;
    durationMs?: number;
    error?: string;
  } | null;
}

export interface BotStatusSnapshot {
  status: 'disconnected' | 'connecting' | 'connected' | 'error';
  botTag: string | null;
  botId: string | null;
  guildCount: number;
  prefix: string;
  hasEnvToken: boolean;
  lastError: string | null;
  connectedAt: string | null;
}

export interface JobLogEntry {
  id: string;
  timestamp: string;
  source: 'discord' | 'workbench';
  actor: string;
  guild?: string;
  inputKind: 'codeblock' | 'file' | 'editor';
  filename?: string;
  target: string;
  vmType: string;
  ok: boolean;
  inputBytes: number;
  outputBytes: number;
  elapsedMs: number;
  error?: string;
}

export const SAMPLE_SCRIPTS = {
  demo: `-- Luau / Roblox UTF-8 Sample
local greeting = "Halo dari Roblox Executor! 🔥"
local function fib(n)
    local a, b = 0, 1
    for i = 1, n do
        a, b = b, a + b
    end
    return a
end

print(greeting)
print("fib(10) =", fib(10))`,

  roblox: `-- Roblox LocalScript / Executor Sample
local Players = game:GetService("Players")
local localPlayer = Players.LocalPlayer

local function getDisplayLabel(plr)
    return string.format("%s (@%s)", plr.DisplayName, plr.Name)
end

if localPlayer then
    print("Loaded for:", getDisplayLabel(localPlayer))
end`,

  selective: `-- Selective VM Sample (MV_VM / VM_PROTECT)
local function MV_VM(f) return f end

local score = 100
local function applyBonus(delta)
    MV_VM()
    score += delta
    return score
end

-- Fast non-VM helper stays AST+CFF
local function formatScore(val)
    return "Score=" .. tostring(val)
end

print(formatScore(applyBonus(25)))`,
};
