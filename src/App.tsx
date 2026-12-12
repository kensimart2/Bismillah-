import { useCallback, useEffect, useState } from 'react';
import { PresetsView } from './components/PresetsView';
import { DiscordBotView } from './components/DiscordBotView';
import { WorkbenchView } from './components/WorkbenchView';
import {
  SAMPLE_SCRIPTS,
  type BotStatusSnapshot,
  type JobLogEntry,
  type ObfuscateOptions,
  type ObfuscateResponse,
  type TargetId,
  type TargetProfile,
} from './types';

type ActiveTab = 'workbench' | 'discord' | 'presets';

const INITIAL_BOT_STATUS: BotStatusSnapshot = {
  status: 'disconnected',
  botTag: null,
  botId: null,
  guildCount: 0,
  prefix: '.obf',
  hasEnvToken: false,
  lastError: null,
  connectedAt: null,
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('workbench');
  const [profiles, setProfiles] = useState<TargetProfile[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<TargetId>('roblox');
  const [options, setOptions] = useState<ObfuscateOptions>({
    preset: 'vm_encrypted_roblox',
    vmType: 'fox',
    safeEnvLock: 'rbx',
    foldConstants: true,
    dce: true,
    optLevel: 2,
    compress: false,
    envWrapper: false,
    lineIntegrity: false,
    lua51Compat: false,
    compatHeader: false,
  });

  const [source, setSource] = useState(SAMPLE_SCRIPTS.roblox);
  const [filename, setFilename] = useState('roblox_script.lua');
  const [runTest, setRunTest] = useState(false);
  const [isObfuscating, setIsObfuscating] = useState(false);
  const [result, setResult] = useState<ObfuscateResponse | null>(null);

  const [botStatus, setBotStatus] = useState<BotStatusSnapshot>(INITIAL_BOT_STATUS);
  const [logs, setLogs] = useState<JobLogEntry[]>([]);

  const refreshBotAndLogs = useCallback(async () => {
    try {
      const [statusRes, logsRes] = await Promise.all([
        fetch('/api/bot/status'),
        fetch('/api/logs'),
      ]);
      if (statusRes.ok) {
        const s = (await statusRes.json()) as { bot?: BotStatusSnapshot };
        if (s.bot) setBotStatus(s.bot);
      }
      if (logsRes.ok) {
        const l = (await logsRes.json()) as { logs?: JobLogEntry[] };
        if (l.logs) setLogs(l.logs);
      }
    } catch {
      // Ignore transient polling errors
    }
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        const resp = await fetch('/api/profiles');
        if (resp.ok) {
          const data = (await resp.json()) as { profiles?: TargetProfile[] };
          if (data.profiles && data.profiles.length > 0) {
            setProfiles(data.profiles);
          }
        }
      } catch {
        // ignore
      }
    })();
    void refreshBotAndLogs();
    const timer = setInterval(() => {
      void refreshBotAndLogs();
    }, 5000);
    return () => clearInterval(timer);
  }, [refreshBotAndLogs]);

  const handleSelectTarget = (targetId: TargetId) => {
    setSelectedTarget(targetId);
    const prof = profiles.find((p) => p.id === targetId);
    if (prof) {
      setOptions({ ...prof.options });
      setRunTest(prof.options.safeEnvLock !== 'rbx');
    }
  };

  const handleChangeOptions = (patch: Partial<ObfuscateOptions>) => {
    setOptions((prev) => ({ ...prev, ...patch }));
  };

  const handleRunObfuscate = async () => {
    if (!source.trim()) return;
    setIsObfuscating(true);
    setActiveTab('workbench');
    try {
      const resp = await fetch('/api/obfuscate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source,
          target: selectedTarget,
          options,
          runTest,
          filename,
        }),
      });
      const data = (await resp.json()) as ObfuscateResponse;
      setResult(data);
      void refreshBotAndLogs();
    } catch (err) {
      setResult({
        ok: false,
        error: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setIsObfuscating(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-200 flex flex-col">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="border-b border-slate-800 bg-[#0B0F17]/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-3.5">
          {/* Zone 1: Single text element wordmark */}
          <a
            href="#workbench"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('workbench');
            }}
            className="text-base font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            MoonVeil Studio
          </a>

          {/* Zone 2: Clean single-line text nav links */}
          <nav className="flex items-center gap-6 text-sm font-medium">
            <button
              type="button"
              onClick={() => setActiveTab('workbench')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'workbench'
                  ? 'border-blue-500 text-white'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Workbench
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('discord')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'discord'
                  ? 'border-blue-500 text-white'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Discord Bot
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('presets')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'presets'
                  ? 'border-blue-500 text-white'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Target Presets
            </button>
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={() => void handleRunObfuscate()}
              disabled={isObfuscating || !source.trim()}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              {isObfuscating ? 'Obfuscating...' : 'Run Obfuscate'}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 px-6 py-8">
        {activeTab === 'workbench' && (
          <WorkbenchView
            profiles={profiles}
            selectedTarget={selectedTarget}
            options={options}
            source={source}
            filename={filename}
            runTest={runTest}
            isLoading={isObfuscating}
            result={result}
            onSelectTarget={handleSelectTarget}
            onChangeOptions={handleChangeOptions}
            onChangeSource={setSource}
            onChangeFilename={setFilename}
            onToggleRunTest={setRunTest}
            onRunObfuscate={() => void handleRunObfuscate()}
          />
        )}

        {activeTab === 'discord' && (
          <DiscordBotView
            botStatus={botStatus}
            logs={logs}
            onRefreshStatus={() => void refreshBotAndLogs()}
          />
        )}

        {activeTab === 'presets' && (
          <PresetsView
            profiles={profiles}
            onLoadPreset={(targetId) => {
              handleSelectTarget(targetId);
              setActiveTab('workbench');
            }}
          />
        )}
      </main>
    </div>
  );
}
