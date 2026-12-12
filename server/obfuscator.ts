import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';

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
  seed?: number | null;
}

export interface TargetProfile {
  id: string;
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
    seed?: number | null;
    rng_backend?: string;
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

const MAX_SOURCE_BYTES = 1_500_000;
const PYTHON_TIMEOUT_MS = 30_000;
const MAX_LOGS = 50;
const jobLogs: JobLogEntry[] = [];

export function addJobLog(entry: Omit<JobLogEntry, 'id' | 'timestamp'>): JobLogEntry {
  const item: JobLogEntry = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
  jobLogs.unshift(item);
  if (jobLogs.length > MAX_LOGS) {
    jobLogs.length = MAX_LOGS;
  }
  return item;
}

export function getJobLogs(): JobLogEntry[] {
  return [...jobLogs];
}

function invokeBridge(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-m', 'moonveil_obf.bridge'], {
      cwd: process.cwd(),
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        ...process.env,
        PYTHONUNBUFFERED: '1',
      },
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(new Error('Obfuscation timed out after 30 seconds.'));
      }
    }, PYTHON_TIMEOUT_MS);

    child.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk));

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const outStr = Buffer.concat(stdoutChunks).toString('utf-8').trim();
      const errStr = Buffer.concat(stderrChunks).toString('utf-8').trim();
      if (!outStr) {
        reject(new Error(errStr || `Obfuscator exited with code ${code}`));
        return;
      }
      try {
        resolve(JSON.parse(outStr) as Record<string, unknown>);
      } catch {
        reject(new Error(`Invalid obfuscator response: ${outStr.slice(0, 200)}`));
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

let cachedProfiles: TargetProfile[] | null = null;

export async function getTargetProfiles(): Promise<TargetProfile[]> {
  if (cachedProfiles) return cachedProfiles;
  const res = await invokeBridge({ action: 'profiles' });
  if (res.ok && Array.isArray(res.profiles)) {
    cachedProfiles = res.profiles as TargetProfile[];
    return cachedProfiles;
  }
  return [];
}

export async function runObfuscate(params: {
  source: string;
  target?: string;
  options?: ObfuscateOptions;
  runTest?: boolean;
}): Promise<ObfuscateResponse> {
  if (typeof params.source !== 'string' || !params.source.trim()) {
    return { ok: false, error: 'Source script cannot be empty.' };
  }
  const byteLen = Buffer.byteLength(params.source, 'utf-8');
  if (byteLen > MAX_SOURCE_BYTES) {
    return { ok: false, error: `Script exceeds 1.5 MB limit (${(byteLen / 1024 / 1024).toFixed(2)} MB).` };
  }

  const res = await invokeBridge({
    action: 'obfuscate',
    source: params.source,
    target: params.target,
    options: params.options || {},
    runTest: Boolean(params.runTest),
  });

  return res as unknown as ObfuscateResponse;
}

export function sanitizeOutputBasename(filename?: string): string {
  if (!filename) return 'script_obf';
  const base = path.basename(filename).replace(/\.[^.]+$/, '');
  const clean = base.replace(/[^A-Za-z0-9_-]/g, '_').replace(/^_+|_+$/g, '');
  return (clean || 'script').slice(0, 48) + '_obf';
}
