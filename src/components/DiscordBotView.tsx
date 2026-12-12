import { useRef, useState } from 'react';
import {
  Bot,
  Download,
  Power,
  PowerOff,
  Send,
  Upload,
} from 'lucide-react';
import type { BotStatusSnapshot, JobLogEntry, ObfuscateResponse } from '../types';

interface DiscordBotViewProps {
  botStatus: BotStatusSnapshot;
  logs: JobLogEntry[];
  onRefreshStatus: () => void;
}

interface SimResponse {
  ok: boolean;
  error?: string;
  helpText?: string;
  outputFilename?: string;
  parsed?: {
    subcommand: string;
    target?: string;
    outputExt: 'lua' | 'txt';
    inline: boolean;
    options: Record<string, unknown>;
  };
  result?: ObfuscateResponse;
}

const DEFAULT_SIM_MESSAGE = `.obf --txt
\`\`\`lua
local Players = game:GetService("Players")
print("Roblox Executor Ready!", Players.LocalPlayer)
\`\`\``;

export function DiscordBotView({ botStatus, logs, onRefreshStatus }: DiscordBotViewProps) {
  const [tokenInput, setTokenInput] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const [simMessage, setSimMessage] = useState(DEFAULT_SIM_MESSAGE);
  const [simFile, setSimFile] = useState<{ name: string; content: string } | null>(null);
  const [simLoading, setSimLoading] = useState(false);
  const [simResult, setSimResult] = useState<SimResponse | null>(null);
  const simFileRef = useRef<HTMLInputElement | null>(null);

  const handleConnect = async () => {
    setConnecting(true);
    setActionError(null);
    try {
      const resp = await fetch('/api/bot/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tokenInput.trim() ? { token: tokenInput.trim() } : {}),
      });
      const data = (await resp.json()) as { ok: boolean; bot?: BotStatusSnapshot; error?: string };
      if (!resp.ok || data.error) {
        setActionError(data.error || 'Failed to connect Discord bot.');
      } else if (data.bot?.lastError) {
        setActionError(data.bot.lastError);
      } else {
        setTokenInput('');
      }
      onRefreshStatus();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Network error');
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnect = async () => {
    setConnecting(true);
    setActionError(null);
    try {
      await fetch('/api/bot/disconnect', { method: 'POST' });
      onRefreshStatus();
    } finally {
      setConnecting(false);
    }
  };

  const handleSimulate = async () => {
    setSimLoading(true);
    setSimResult(null);
    try {
      const resp = await fetch('/api/bot/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messageContent: simMessage,
          attachment: simFile,
        }),
      });
      const data = (await resp.json()) as SimResponse;
      setSimResult(data);
      onRefreshStatus();
    } catch (err) {
      setSimResult({
        ok: false,
        error: err instanceof Error ? err.message : 'Simulation failed',
      });
    } finally {
      setSimLoading(false);
    }
  };

  const downloadSimOutput = () => {
    if (!simResult?.result?.output) return;
    const blob = new Blob([simResult.result.output], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = simResult.outputFilename || 'script_obf.lua';
    a.click();
    URL.revokeObjectURL(url);
  };

  const statusTone =
    botStatus.status === 'connected'
      ? 'text-emerald-400'
      : botStatus.status === 'error'
        ? 'text-rose-400'
        : botStatus.status === 'connecting'
          ? 'text-amber-400'
          : 'text-slate-400';

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800 pb-5">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100 text-balance">
          Discord `.obf` Bot Control &amp; Command Simulator
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Connect your Discord bot with <code className="text-slate-300">.obf</code> support for code blocks and <code className="text-slate-300">.lua</code> / <code className="text-slate-300">.txt</code> attachments, or test command parsing directly below.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Bot Connection & Portal Setup */}
        <section className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-slate-400" />
                <h2 className="text-sm font-semibold text-slate-100">Bot Connection</h2>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
                <span className={`font-semibold capitalize ${statusTone}`}>
                  {botStatus.status}
                </span>
                {botStatus.botTag && (
                  <>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-mono text-slate-200">{botStatus.botTag}</span>
                  </>
                )}
                {botStatus.status === 'connected' && (
                  <>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="tabular-nums text-slate-400">
                      {botStatus.guildCount} servers
                    </span>
                  </>
                )}
              </div>
            </div>

            {botStatus.status === 'connected' ? (
              <button
                type="button"
                onClick={() => void handleDisconnect()}
                disabled={connecting}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 transition-colors whitespace-nowrap shrink-0"
              >
                <PowerOff className="h-3.5 w-3.5" />
                Disconnect
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void handleConnect()}
                disabled={connecting || (!botStatus.hasEnvToken && !tokenInput.trim())}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <Power className="h-3.5 w-3.5" />
                {connecting ? 'Connecting...' : 'Connect Bot'}
              </button>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Bot Token (optional if `DISCORD_BOT_TOKEN` is set in Secrets)
            </label>
            <input
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder={
                botStatus.hasEnvToken
                  ? 'Server DISCORD_BOT_TOKEN detected — leave blank to use env secret'
                  : 'Paste Discord Bot Token to start in server memory...'
              }
              className="w-full rounded-lg border border-slate-800 bg-[#0B0F17] px-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
            <p className="mt-1.5 text-[11px] text-slate-500">
              Tokens entered here stay strictly in server memory for this session. For permanent hosting, add <code className="text-slate-400">DISCORD_BOT_TOKEN</code> in AI Studio Secrets.
            </p>
          </div>

          {(actionError || botStatus.lastError) && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 p-3 text-xs text-rose-300">
              {actionError || botStatus.lastError}
            </div>
          )}

          <div className="border-t border-slate-800 pt-4 space-y-2.5">
            <h3 className="text-xs font-semibold text-slate-200">
              Discord Developer Portal Requirements
            </h3>
            <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-400">
              <li>
                Enable <span className="text-slate-200 font-medium">Message Content Intent</span> under Bot → Privileged Gateway Intents.
              </li>
              <li>
                Invite bot with permissions: <span className="text-slate-200">View Channels</span>, <span className="text-slate-200">Send Messages</span>, <span className="text-slate-200">Attach Files</span>, <span className="text-slate-200">Read Message History</span>.
              </li>
              <li>
                Users can run <code className="text-blue-300">.obf</code> with code blocks, <code className="text-blue-300">.lua</code> / <code className="text-blue-300">.luau</code> / <code className="text-blue-300">.txt</code> files, or reply to any script message.
              </li>
            </ol>
          </div>
        </section>

        {/* Interactive .obf Simulator */}
        <section className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">`.obf` Command Simulator</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Test exact Discord message parsing, code blocks, and `.lua`/`.txt` attachments before going live.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <input
                ref={simFileRef}
                type="file"
                accept=".lua,.luau,.txt"
                className="hidden"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) {
                    setSimFile({ name: f.name, content: await f.text() });
                  }
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                onClick={() => simFileRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
              >
                <Upload className="h-3.5 w-3.5" />
                {simFile ? simFile.name : 'Attach .lua / .txt'}
              </button>
              {simFile && (
                <button
                  type="button"
                  onClick={() => setSimFile(null)}
                  className="text-xs text-slate-400 hover:text-rose-300"
                >
                  Clear
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleSimulate()}
                disabled={simLoading || !simMessage.trim()}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-40 transition-colors whitespace-nowrap shrink-0"
              >
                <Send className="h-3.5 w-3.5" />
                {simLoading ? 'Running...' : 'Simulate .obf'}
              </button>
            </div>
          </div>

          <textarea
            value={simMessage}
            onChange={(e) => setSimMessage(e.target.value)}
            spellCheck={false}
            className="h-36 w-full resize-y rounded-lg border border-slate-800 bg-[#0B0F17] p-3 font-mono text-xs leading-relaxed text-slate-200 focus:border-blue-500 focus:outline-none"
          />

          {simResult && (
            <div className="rounded-lg border border-slate-800 bg-[#0B0F17] p-4 space-y-3">
              {simResult.error ? (
                <p className="text-xs text-rose-300 font-mono">{simResult.error}</p>
              ) : simResult.helpText ? (
                <p className="text-xs text-slate-300">{simResult.helpText}</p>
              ) : simResult.result?.ok && simResult.result.manifest ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs text-slate-300">
                      <span className="font-semibold text-emerald-400">Bot Reply Ready</span>
                      <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
                      <span className="font-mono">{simResult.outputFilename}</span>
                      <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
                      <span className="font-mono tabular-nums text-slate-400">
                        {simResult.result.manifest.input_bytes} B → {simResult.result.manifest.output_bytes} B ({simResult.result.manifest.elapsed_ms} ms)
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={downloadSimOutput}
                      className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download {simResult.outputFilename}
                    </button>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Target: {simResult.result.target} · Mode: {simResult.result.manifest.mode} · VM: {simResult.result.manifest.vm_type || 'none'} · Lock: {simResult.result.manifest.env_lock || 'none'}
                  </div>
                </div>
              ) : (
                <p className="text-xs text-rose-300 font-mono">
                  {simResult.result?.error || 'Obfuscation error'}
                </p>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Recent Obfuscation Jobs Table */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-slate-100">Recent Obfuscation Jobs</h2>
          <span className="text-xs tabular-nums text-slate-400">{logs.length} recorded</span>
        </div>

        {logs.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No obfuscation jobs recorded yet. Run a script in the Workbench or simulate `.obf` above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-4 py-2.5 font-medium">Source</th>
                  <th className="px-4 py-2.5 font-medium">Input</th>
                  <th className="px-4 py-2.5 font-medium">Target / VM</th>
                  <th className="px-4 py-2.5 font-medium text-right">Size</th>
                  <th className="px-4 py-2.5 font-medium text-right">Time</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {logs.map((job) => (
                  <tr key={job.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="px-4 py-2.5 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(job.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">
                      {job.source} · {job.actor}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">
                      {job.filename || job.inputKind}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">
                      {job.target} / {job.vmType}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                      {job.inputBytes} B → {job.outputBytes} B
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-right text-slate-400 whitespace-nowrap">
                      {job.elapsedMs} ms
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span className={job.ok ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
                        {job.ok ? 'Success' : 'Failed'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
