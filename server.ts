import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {
  addJobLog,
  getJobLogs,
  getTargetProfiles,
  runObfuscate,
  type ObfuscateOptions,
} from './server/obfuscator.ts';
import {
  getBotStatus,
  simulateBotCommand,
  startDiscordBot,
  stopDiscordBot,
} from './server/discordBot.ts';

const PORT = 3000;

async function createApp() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'moonveil-studio' });
  });

  app.get('/api/profiles', async (_req, res) => {
    try {
      const profiles = await getTargetProfiles();
      res.json({ ok: true, profiles });
    } catch (err) {
      res.status(500).json({ ok: false, error: err instanceof Error ? err.message : 'Failed to load profiles' });
    }
  });

  app.post('/api/obfuscate', async (req, res) => {
    try {
      const { source, target, options, runTest, filename } = req.body as {
        source?: unknown;
        target?: unknown;
        options?: unknown;
        runTest?: unknown;
        filename?: unknown;
      };
      if (typeof source !== 'string' || !source.trim()) {
        res.status(400).json({ ok: false, error: 'Script input cannot be empty.' });
        return;
      }

      const safeTarget = typeof target === 'string' ? target : undefined;
      const safeOptions = (options && typeof options === 'object' ? options : {}) as ObfuscateOptions;
      const result = await runObfuscate({
        source,
        target: safeTarget,
        options: safeOptions,
        runTest: Boolean(runTest),
      });

      addJobLog({
        source: 'workbench',
        actor: 'Web Studio',
        inputKind: typeof filename === 'string' && filename ? 'file' : 'editor',
        filename: typeof filename === 'string' ? filename : undefined,
        target: result.target || safeTarget || 'custom',
        vmType: result.manifest?.vm_type || safeOptions.vmType || 'fox',
        ok: result.ok,
        inputBytes: result.manifest?.input_bytes ?? Buffer.byteLength(source, 'utf-8'),
        outputBytes: result.manifest?.output_bytes ?? 0,
        elapsedMs: result.manifest?.elapsed_ms ?? 0,
        error: result.error,
      });

      res.json(result);
    } catch (err) {
      res.status(500).json({ ok: false, error: err instanceof Error ? err.message : 'Obfuscation failed' });
    }
  });

  app.post('/api/bot/simulate', async (req, res) => {
    try {
      const { messageContent, attachment } = req.body as {
        messageContent?: unknown;
        attachment?: { name?: unknown; content?: unknown } | null;
      };
      if (typeof messageContent !== 'string' || !messageContent.trim().toLowerCase().startsWith('.obf')) {
        res.status(400).json({ ok: false, error: 'Command must start with .obf' });
        return;
      }
      const cleanAttachment =
        attachment && typeof attachment.name === 'string' && typeof attachment.content === 'string'
          ? { name: attachment.name, content: attachment.content }
          : null;

      const sim = await simulateBotCommand({
        messageContent,
        attachment: cleanAttachment,
      });
      res.json({ ok: true, ...sim });
    } catch (err) {
      res.status(500).json({ ok: false, error: err instanceof Error ? err.message : 'Simulation failed' });
    }
  });

  app.get('/api/bot/status', (_req, res) => {
    res.json({ ok: true, bot: getBotStatus() });
  });

  app.post('/api/bot/connect', async (req, res) => {
    try {
      const { token } = (req.body || {}) as { token?: unknown };
      const cleanToken = typeof token === 'string' && token.trim() ? token.trim() : undefined;
      const status = await startDiscordBot(cleanToken);
      res.json({ ok: status.status === 'connected', bot: status });
    } catch (err) {
      res.status(500).json({ ok: false, error: err instanceof Error ? err.message : 'Failed to connect bot' });
    }
  });

  app.post('/api/bot/disconnect', async (_req, res) => {
    const status = await stopDiscordBot();
    res.json({ ok: true, bot: status });
  });

  app.get('/api/logs', (_req, res) => {
    res.json({ ok: true, logs: getJobLogs() });
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build not found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[MoonVeil Studio] Server listening on http://0.0.0.0:${PORT}`);
    if (process.env.DISCORD_BOT_TOKEN?.trim()) {
      void startDiscordBot().then((st) => {
        if (st.status === 'connected') {
          console.log(`[DiscordBot] Online as ${st.botTag} in ${st.guildCount} guild(s). Command: ${st.prefix}`);
        } else {
          console.warn(`[DiscordBot] Startup status=${st.status}: ${st.lastError}`);
        }
      });
    }
  });
}

void createApp();
