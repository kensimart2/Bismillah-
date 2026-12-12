import { useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCode2,
  Play,
  ShieldCheck,
  TriangleAlert,
  Upload,
} from 'lucide-react';
import {
  SAMPLE_SCRIPTS,
  type ObfuscateOptions,
  type ObfuscateResponse,
  type TargetId,
  type TargetProfile,
} from '../types';

interface WorkbenchViewProps {
  profiles: TargetProfile[];
  selectedTarget: TargetId;
  options: ObfuscateOptions;
  source: string;
  filename: string;
  runTest: boolean;
  isLoading: boolean;
  result: ObfuscateResponse | null;
  onSelectTarget: (targetId: TargetId) => void;
  onChangeOptions: (patch: Partial<ObfuscateOptions>) => void;
  onChangeSource: (value: string) => void;
  onChangeFilename: (name: string) => void;
  onToggleRunTest: (value: boolean) => void;
  onRunObfuscate: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function WorkbenchView({
  profiles,
  selectedTarget,
  options,
  source,
  filename,
  runTest,
  isLoading,
  result,
  onSelectTarget,
  onChangeOptions,
  onChangeSource,
  onChangeFilename,
  onToggleRunTest,
  onRunObfuscate,
}: WorkbenchViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [copied, setCopied] = useState(false);

  const activeProfile = profiles.find((p) => p.id === selectedTarget);
  const isLua51 = Boolean(options.lua51Compat);

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    onChangeFilename(file.name);
    onChangeSource(text);
  };

  const handleCopy = async () => {
    if (!result?.output) return;
    await navigator.clipboard.writeText(result.output);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = (ext: 'lua' | 'txt') => {
    if (!result?.output) return;
    const base = (filename || 'script').replace(/\.[^.]+$/, '') || 'script';
    const blob = new Blob([result.output], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${base}_obf.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 border-b border-slate-800 pb-5 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100 text-balance">
            Luau &amp; Lua Obfuscator Workbench
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Defaulted to Roblox Executor OP (anti-sandbox, rolling constant encryption, zero comments, clean variables).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              onChangeFilename('demo.luau');
              onChangeSource(SAMPLE_SCRIPTS.demo);
            }}
            className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-900 border border-slate-800 rounded-md hover:bg-slate-800 hover:text-white transition-colors whitespace-nowrap shrink-0"
          >
            Demo Luau
          </button>
          <button
            type="button"
            onClick={() => {
              onChangeFilename('roblox_client.lua');
              onChangeSource(SAMPLE_SCRIPTS.roblox);
              onSelectTarget('roblox');
            }}
            className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-900 border border-slate-800 rounded-md hover:bg-slate-800 hover:text-white transition-colors whitespace-nowrap shrink-0"
          >
            Roblox Sample
          </button>
          <button
            type="button"
            onClick={() => {
              onChangeFilename('selective.luau');
              onChangeSource(SAMPLE_SCRIPTS.selective);
              onSelectTarget('selective');
            }}
            className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-900 border border-slate-800 rounded-md hover:bg-slate-800 hover:text-white transition-colors whitespace-nowrap shrink-0"
          >
            Selective VM
          </button>
        </div>
      </div>

      {/* Target selector strip */}
      <section aria-label="Target Profile">
        <div className="mb-2.5 flex items-center justify-between">
          <span className="text-xs font-medium text-slate-400">Target Runtime Preset</span>
          {activeProfile && (
            <span className="text-xs text-slate-400">
              {activeProfile.summary}
            </span>
          )}
        </div>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-8">
          {profiles.map((p) => {
            const active = p.id === selectedTarget;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => onSelectTarget(p.id)}
                className={`flex flex-col items-start justify-between rounded-lg border px-3 py-2.5 text-left transition-colors ${
                  active
                    ? 'border-blue-500 bg-blue-500/10 text-white'
                    : 'border-slate-800 bg-slate-900/70 text-slate-300 hover:border-slate-700 hover:bg-slate-900'
                }`}
              >
                <span className="text-xs font-semibold whitespace-nowrap truncate max-w-full">
                  {p.id}
                </span>
                <span className="mt-1 text-[11px] text-slate-400 truncate max-w-full">
                  {p.recommended ? 'Recommended' : p.options.vmType || 'AST+CFF'}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Main Editor + Target Options Grid */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-stretch">
        {/* Left/Center: Input & Output Editors */}
        <div className="xl:col-span-8 flex flex-col gap-6">
          {/* Input Code Editor */}
          <div className="flex flex-col rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2 text-xs text-slate-300">
                <FileCode2 className="h-4 w-4 text-slate-400" />
                <span className="font-medium text-slate-200">{filename || 'input.lua'}</span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono tabular-nums text-slate-400">
                  {formatBytes(new TextEncoder().encode(source).length)}
                </span>
              </div>

              <div className="flex items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".lua,.luau,.txt"
                  className="hidden"
                  onChange={(e) => {
                    void handleFileUpload(e.target.files?.[0]);
                    e.target.value = '';
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Upload .lua / .txt
                </button>
                <button
                  type="button"
                  onClick={onRunObfuscate}
                  disabled={isLoading || !source.trim()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="h-3.5 w-3.5" />
                  {isLoading ? 'Obfuscating...' : 'Obfuscate'}
                </button>
              </div>
            </div>

            <textarea
              value={source}
              onChange={(e) => onChangeSource(e.target.value)}
              spellCheck={false}
              placeholder="-- Paste Luau or Lua script here..."
              className="h-64 w-full resize-y bg-[#0B0F17] p-4 font-mono text-xs leading-relaxed text-slate-200 placeholder-slate-600 focus:outline-none"
            />
          </div>

          {/* Output Panel */}
          <div className="flex flex-col rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-medium text-slate-200">Obfuscated Output</span>
                {result?.manifest && (
                  <>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-mono tabular-nums text-slate-300">
                      {formatBytes(result.manifest.output_bytes)}
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {result.manifest.elapsed_ms} ms
                    </span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span
                      className={`inline-flex items-center gap-1 font-medium ${
                        result.manifest.syntax_verified ? 'text-emerald-400' : 'text-amber-400'
                      }`}
                    >
                      {result.manifest.syntax_verified ? (
                        <ShieldCheck className="h-3.5 w-3.5" />
                      ) : (
                        <TriangleAlert className="h-3.5 w-3.5" />
                      )}
                      {result.manifest.syntax_verified ? 'Luau Syntax Verified' : 'Compiler Warning'}
                    </span>
                  </>
                )}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopy()}
                  disabled={!result?.output}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
                <button
                  type="button"
                  onClick={() => handleDownload('lua')}
                  disabled={!result?.output}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="h-3.5 w-3.5" />
                  .lua
                </button>
                <button
                  type="button"
                  onClick={() => handleDownload('txt')}
                  disabled={!result?.output}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="h-3.5 w-3.5" />
                  .txt
                </button>
              </div>
            </div>

            {result?.error ? (
              <div className="p-4 text-xs text-rose-300 bg-rose-950/30 font-mono whitespace-pre-wrap">
                {result.error}
              </div>
            ) : result?.output ? (
              <>
                {result.manifest?.passes && (
                  <div className="border-b border-slate-800/80 bg-slate-950/60 px-4 py-2 text-[11px] font-mono text-slate-400">
                    Passes: {result.manifest.passes.join(' · ')}
                  </div>
                )}
                <textarea
                  readOnly
                  value={result.output}
                  spellCheck={false}
                  className="h-64 w-full resize-y bg-[#0B0F17] p-4 font-mono text-xs leading-relaxed text-slate-300 focus:outline-none"
                />
                {result.execution && (
                  <div className="border-t border-slate-800 bg-slate-950/80 px-4 py-3">
                    <div className="text-xs font-medium text-slate-300">
                      Runtime Execution Check (`luau`)
                    </div>
                    {result.execution.skipped ? (
                      <p className="mt-1 text-xs text-amber-300">{result.execution.message}</p>
                    ) : result.execution.executed ? (
                      <div className="mt-1.5 font-mono text-xs">
                        <div className="text-slate-400 tabular-nums">
                          Exit {result.execution.exitCode} · {result.execution.durationMs} ms
                        </div>
                        <pre className="mt-1 whitespace-pre-wrap text-emerald-300">
                          {result.execution.stdout || '(no stdout)'}
                        </pre>
                        {result.execution.stderr && (
                          <pre className="mt-1 whitespace-pre-wrap text-rose-300">
                            {result.execution.stderr}
                          </pre>
                        )}
                      </div>
                    ) : (
                      <p className="mt-1 text-xs text-rose-300">{result.execution.error}</p>
                    )}
                  </div>
                )}
              </>
            ) : (
              <div className="flex h-48 items-center justify-center p-6 text-center text-sm text-slate-500">
                Select a target profile and click Obfuscate to generate and verify MoonVeil output.
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Target Customization Controls */}
        <aside className="xl:col-span-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 flex flex-col justify-between gap-6">
          <div className="space-y-5">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Target Tuning &amp; Options</h2>
              <p className="mt-1 text-xs text-slate-400">
                Tune VM profile, Roblox anti-tamper, and output formatting for your executor target.
              </p>
            </div>

            {/* VM Type */}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-2">
                VM Profile
              </label>
              <div className="grid grid-cols-4 gap-1 rounded-lg bg-slate-950 p-1 border border-slate-800">
                {(['fox', 'adder', 'skid', 'cat'] as const).map((vm) => (
                  <button
                    key={vm}
                    type="button"
                    disabled={isLua51}
                    onClick={() => onChangeOptions({ vmType: vm })}
                    className={`rounded-md py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      options.vmType === vm
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-400 hover:text-white'
                    } disabled:opacity-40`}
                  >
                    {vm}
                  </button>
                ))}
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500">
                fox: 25% decoy branches · adder: 35% + const pool · skid: v1.4.5 default · cat: compact
              </p>
            </div>

            {/* Safe Env Lock */}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-2">
                Stage-1.5 Environment Lock
              </label>
              <div className="grid grid-cols-3 gap-1 rounded-lg bg-slate-950 p-1 border border-slate-800">
                {(['auto', 'rbx', 'luau'] as const).map((lk) => (
                  <button
                    key={lk}
                    type="button"
                    disabled={isLua51}
                    onClick={() => onChangeOptions({ safeEnvLock: lk })}
                    className={`rounded-md py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      options.safeEnvLock === lk
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-400 hover:text-white'
                    } disabled:opacity-40`}
                  >
                    {lk}
                  </button>
                ))}
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500">
                auto: Luau &amp; Roblox · rbx: Roblox-only anti-tamper · luau: Luau-only
              </p>
            </div>

            {/* Compiler Opt Level */}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-2">
                Luau Bytecode Optimization (`luau-compile`)
              </label>
              <div className="grid grid-cols-3 gap-1 rounded-lg bg-slate-950 p-1 border border-slate-800">
                {([0, 1, 2] as const).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    disabled={isLua51}
                    onClick={() => onChangeOptions({ optLevel: lvl })}
                    className={`rounded-md py-1.5 text-xs font-mono font-medium transition-colors whitespace-nowrap ${
                      (options.optLevel ?? 2) === lvl
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-400 hover:text-white'
                    } disabled:opacity-40`}
                  >
                    -O{lvl}
                  </button>
                ))}
              </div>
            </div>

            {/* Boolean Safeguards & Passes */}
            <div className="space-y-3 pt-2 border-t border-slate-800">
              <label className="flex items-start justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-xs font-medium text-slate-200">LZSS Bundle Compress</div>
                  <div className="text-[11px] text-slate-500">
                    Requires `loadstring()`. Great for executors; turn off for Roblox Studio.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={Boolean(options.compress)}
                  disabled={isLua51}
                  onChange={(e) => onChangeOptions({ compress: e.target.checked })}
                  className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-950 text-blue-600"
                />
              </label>

              <label className="flex items-start justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-xs font-medium text-slate-200">Line Integrity Anti-Tamper</div>
                  <div className="text-[11px] text-slate-500">
                    Checks `debug.info` / traceback alignment. Disable if executor hooks debug.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={options.lineIntegrity !== false}
                  disabled={isLua51}
                  onChange={(e) => onChangeOptions({ lineIntegrity: e.target.checked })}
                  className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-950 text-blue-600"
                />
              </label>

              <label className="flex items-start justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-xs font-medium text-slate-200">Sandboxed Env Wrapper</div>
                  <div className="text-[11px] text-slate-500">
                    Avoids `getfenv()` for strict Luau / Lune / FiveM runtimes.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={Boolean(options.envWrapper)}
                  onChange={(e) => onChangeOptions({ envWrapper: e.target.checked })}
                  className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-950 text-blue-600"
                />
              </label>

              <label className="flex items-start justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-xs font-medium text-slate-200">Constant Folding &amp; DCE</div>
                  <div className="text-[11px] text-slate-500">
                    Evaluates static expressions and strips dead branches pre-VM.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={Boolean(options.foldConstants && options.dce)}
                  onChange={(e) =>
                    onChangeOptions({ foldConstants: e.target.checked, dce: e.target.checked })
                  }
                  className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-950 text-blue-600"
                />
              </label>

              <label className="flex items-start justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-xs font-medium text-slate-200">Emit Header Comment</div>
                  <div className="text-[11px] text-slate-500">
                    Keep disabled (default) for zero comments and clean output.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={Boolean(options.compatHeader)}
                  onChange={(e) => onChangeOptions({ compatHeader: e.target.checked })}
                  className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-950 text-blue-600"
                />
              </label>

              <label className="flex items-start justify-between gap-3 cursor-pointer">
                <div>
                  <div className="text-xs font-medium text-slate-200">Run Live `luau` Verification</div>
                  <div className="text-[11px] text-slate-500">
                    Executes output in local `luau` VM (skipped automatically for `rbx` lock).
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={runTest}
                  onChange={(e) => onToggleRunTest(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-slate-950 text-blue-600"
                />
              </label>
            </div>
          </div>

          <div className="border-t border-slate-800 pt-4 text-xs text-slate-400">
            Equivalent Discord command:{' '}
            <code className="block mt-1.5 rounded-md bg-slate-950 border border-slate-800 px-3 py-2 text-blue-300 font-mono break-all">
              .obf {selectedTarget}
              {options.vmType ? ` --vm=${options.vmType}` : ''}
              {options.compress ? ' --compress' : ''}
              {options.lineIntegrity === false ? ' --noline' : ''}
              {options.envWrapper ? ' --envwrap' : ''}
            </code>
          </div>
        </aside>
      </div>
    </div>
  );
}
