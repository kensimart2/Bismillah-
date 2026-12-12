import { ArrowRight } from 'lucide-react';
import type { TargetId, TargetProfile } from '../types';

interface PresetsViewProps {
  profiles: TargetProfile[];
  onLoadPreset: (targetId: TargetId) => void;
}

export function PresetsView({ profiles, onLoadPreset }: PresetsViewProps) {
  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800 pb-5">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100 text-balance">
          Target Preset &amp; Compatibility Matrix
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Recommended target profiles tuned for Roblox executors (Delta, Solara, Xeno, Wave) and secondary Luau environments.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Command</th>
                <th className="px-4 py-3 font-medium">Profile &amp; Use Case</th>
                <th className="px-4 py-3 font-medium">Engine Preset</th>
                <th className="px-4 py-3 font-medium">VM / Lock</th>
                <th className="px-4 py-3 font-medium">Runtime Notes</th>
                <th className="px-4 py-3 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {profiles.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="px-4 py-3.5 font-mono font-semibold text-blue-300 whitespace-nowrap">
                    .obf {p.id}
                  </td>
                  <td className="px-4 py-3.5 max-w-xs">
                    <div className="font-medium text-slate-100">
                      {p.label}
                    </div>
                    <div className="mt-0.5 text-slate-400">{p.summary}</div>
                  </td>
                  <td className="px-4 py-3.5 font-mono text-slate-300 whitespace-nowrap">
                    {p.options.preset || 'custom'}
                  </td>
                  <td className="px-4 py-3.5 font-mono text-slate-300 whitespace-nowrap">
                    {p.options.vmType || 'AST'} · {p.options.safeEnvLock || 'none'}
                  </td>
                  <td className="px-4 py-3.5 text-slate-400">
                    {p.options.lua51Compat
                      ? 'Pure AST+CFF + bit32 polyfill + _G wrapper'
                      : [
                          p.options.compress ? 'LZSS compressed' : 'Direct chunk',
                          p.options.lineIntegrity === false ? 'line-check off' : 'line-check on',
                          p.options.envWrapper ? 'no getfenv()' : 'uses getfenv()',
                        ].join(' · ')}
                  </td>
                  <td className="px-4 py-3.5 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onLoadPreset(p.id)}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
                    >
                      Use in Workbench
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
