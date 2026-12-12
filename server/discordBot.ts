import {
  AttachmentBuilder,
  Client,
  EmbedBuilder,
  GatewayIntentBits,
  Message,
  Partials,
} from 'discord.js';
import {
  addJobLog,
  getTargetProfiles,
  runObfuscate,
  sanitizeOutputBasename,
  type ObfuscateOptions,
  type ObfuscateResponse,
} from './obfuscator.ts';

const PREFIX = '.obf';
const ALLOWED_EXTENSIONS = new Set(['.lua', '.luau', '.txt']);
const ALLOWED_CDN_HOSTS = new Set(['cdn.discordapp.com', 'media.discordapp.net']);
const MAX_ATTACHMENT_BYTES = 1_500_000;

const RAW_PRESETS = new Set([
  'cff',
  'vm',
  'safeEnv',
  'ast_lite',
  'ast_cff',
  'ast_constpool',
  'ast_heavy',
  'vm_direct',
  'vm_direct_ast',
  'vm_encrypted',
  'vm_encrypted_ast',
  'vm_encrypted_roblox',
  'vm_selective',
  'vm_selective_encrypted',
]);

export interface ParsedCommand {
  subcommand: 'obfuscate' | 'help' | 'presets';
  target?: string;
  options: ObfuscateOptions;
  outputExt: 'lua' | 'txt';
  inline: boolean;
  runTest: boolean;
  codeBlockSource?: string;
  codeBlockLang?: string;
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

let client: Client | null = null;
let runtimeToken: string | null = null;
let botState: BotStatusSnapshot = {
  status: 'disconnected',
  botTag: null,
  botId: null,
  guildCount: 0,
  prefix: PREFIX,
  hasEnvToken: Boolean(process.env.DISCORD_BOT_TOKEN?.trim()),
  lastError: null,
  connectedAt: null,
};

export function getBotStatus(): BotStatusSnapshot {
  return {
    ...botState,
    hasEnvToken: Boolean(process.env.DISCORD_BOT_TOKEN?.trim()),
    guildCount: client?.isReady() ? client.guilds.cache.size : botState.guildCount,
  };
}

export function extractCodeBlock(text: string): { code: string; lang: string } | null {
  const fenced = text.match(/```([A-Za-z0-9_+-]*)\r?\n([\s\S]*?)```/);
  if (fenced) {
    return {
      lang: (fenced[1] || 'lua').toLowerCase(),
      code: fenced[2],
    };
  }
  const singleLineFence = text.match(/```([^`\n]+)```/);
  if (singleLineFence) {
    return {
      lang: 'lua',
      code: singleLineFence[1].trim(),
    };
  }
  return null;
}

export async function parseObfCommand(rawContent: string): Promise<ParsedCommand> {
  const trimmed = rawContent.trim();
  const blockMatch = extractCodeBlock(trimmed);
  const headerPart = trimmed.split('```')[0].trim();
  const tokens = headerPart.split(/\s+/).filter(Boolean);
  const args = tokens.slice(1); // drop ".obf"

  const options: ObfuscateOptions = {};
  let target: string | undefined;
  let outputExt: 'lua' | 'txt' = 'lua';
  let inline = false;
  let runTest = false;

  const profiles = await getTargetProfiles();
  const targetLookup = new Map<string, string>();
  for (const p of profiles) {
    targetLookup.set(p.id.toLowerCase(), p.id);
    for (const a of p.aliases) {
      targetLookup.set(a.toLowerCase(), p.id);
    }
  }

  if (args[0] && ['help', 'h', '?'].includes(args[0].toLowerCase())) {
    return {
      subcommand: 'help',
      options,
      outputExt,
      inline,
      runTest,
    };
  }
  if (args[0] && ['presets', 'preset', 'targets', 'list'].includes(args[0].toLowerCase())) {
    return {
      subcommand: 'presets',
      options,
      outputExt,
      inline,
      runTest,
    };
  }

  for (const tok of args) {
    const low = tok.toLowerCase();
    if (low === '--txt' || low === 'txt') {
      outputExt = 'txt';
      continue;
    }
    if (low === '--lua' || low === 'lua') {
      outputExt = 'lua';
      continue;
    }
    if (low === '--inline') {
      inline = true;
      continue;
    }
    if (low === '--test') {
      runTest = true;
      continue;
    }
    if (low === '--compress') {
      options.compress = true;
      continue;
    }
    if (low === '--nocompress' || low === '--no-compress') {
      options.compress = false;
      continue;
    }
    if (low === '--noline' || low === '--no-line-check') {
      options.lineIntegrity = false;
      continue;
    }
    if (low === '--line') {
      options.lineIntegrity = true;
      continue;
    }
    if (low === '--envwrap' || low === '--env-wrapper') {
      options.envWrapper = true;
      continue;
    }
    if (low === '--fold') {
      options.foldConstants = true;
      continue;
    }
    if (low === '--dce') {
      options.dce = true;
      continue;
    }
    if (low.startsWith('--vm=')) {
      const vm = low.slice(5);
      if (vm === 'skid' || vm === 'cat' || vm === 'fox' || vm === 'adder') {
        options.vmType = vm;
      }
      continue;
    }
    if (low.startsWith('--lock=')) {
      const lk = low.slice(7);
      if (lk === 'auto' || lk === 'rbx' || lk === 'luau') {
        options.safeEnvLock = lk;
      }
      continue;
    }
    if (low.startsWith('--opt=')) {
      const lv = Number(low.slice(6));
      if (lv === 0 || lv === 1 || lv === 2) {
        options.optLevel = lv;
      }
      continue;
    }
    if (low.startsWith('--target=')) {
      const val = low.slice(9);
      target = targetLookup.get(val) || val;
      continue;
    }
    if (low.startsWith('--preset=')) {
      const val = tok.slice(9);
      if (RAW_PRESETS.has(val)) {
        options.preset = val;
      }
      continue;
    }
    if (!tok.startsWith('-')) {
      const matchedTarget = targetLookup.get(low);
      if (matchedTarget) {
        target = matchedTarget;
      } else if (RAW_PRESETS.has(tok)) {
        options.preset = tok;
      }
    }
  }

  return {
    subcommand: 'obfuscate',
    target: target || (options.preset ? undefined : 'roblox'),
    options,
    outputExt,
    inline,
    runTest,
    codeBlockSource: blockMatch?.code,
    codeBlockLang: blockMatch?.lang,
  };
}

function buildHelpEmbed(): EmbedBuilder {
  return new EmbedBuilder()
    .setColor(0x3b82f6)
    .setTitle('Obfuscator · Perintah `.obf`')
    .setDescription(
      [
        'Kirim **code block** (`lua`, `luau`, `txt`) atau upload file **`.lua` / `.luau` / `.txt`** bersama perintah `.obf`.',
        'Default `.obf` langsung memakai **Roblox Executor OP** (anti-sandbox palsu, tanpa komentar, variabel bersih, lancar di Delta, Solara, Xeno, Wave).',
      ].join('\n')
    )
    .addFields(
      {
        name: 'Target & Preset Rekomendasi',
        value: [
          '`roblox` *(Default)* — Roblox-locked 3-Stage ChaCha20 VM + Fox + Rolling PC/Constant + Anti-Hook (tanpa `loadstring`)',
          '`max` — Adder VM (35% opaque branches) + Roblox lock + Line Integrity',
          '`studio` — Roblox Studio (`compress=false`)',
          '`selective` — Virtualisasi fungsi `MV_VM` / `VM_PROTECT` saja (High FPS)',
          '`universal` — Dual Luau & Roblox (`auto`) untuk testing di luar Roblox',
          '`lune` / `cff` / `lua51` — Strict Luau / AST+CFF cepat / Lua 5.1',
        ].join('\n'),
      },
      {
        name: 'Flag Opsional',
        value: [
          '`--txt` / `--lua` — Format file output (`.txt` atau `.lua`)',
          '`--compress` / `--nocompress` — Bungkus LZSS + `loadstring` (opsional)',
          '`--noline` / `--line` — Atur line-integrity check',
          '`--vm=skid|cat|fox|adder` · `--lock=auto|rbx|luau` · `--opt=0|1|2`',
          '`--inline` — Tampilkan code block jika hasil <= 1.800 karakter',
        ].join('\n'),
      },
      {
        name: 'Contoh Penggunaan',
        value: [
          '`.obf` *(dengan file `.lua` / `.txt` atau code block)*',
          '`.obf max --txt`',
          '`.obf` lalu tempel ```` ```lua\nprint("Halo Roblox!")\n``` ````',
        ].join('\n'),
      }
    )
    .setFooter({ text: 'Gunakan .obf presets untuk melihat semua opsi lanjutan' });
}

function buildPresetsEmbed(): EmbedBuilder {
  return new EmbedBuilder()
    .setColor(0x6366f1)
    .setTitle('Preset & VM Profile Reference')
    .addFields(
      {
        name: 'Rekomendasi Preset Roblox Executor',
        value: [
          '• **Default (`.obf` / `.obf roblox`)**: `vm_encrypted_roblox` + `fox` (3-Stage VM langsung tanpa `loadstring`)',
          '• **Maksimal (`.obf max`)**: `vm_encrypted_roblox` + `adder` + line check',
          '• **Roblox Studio (`.obf studio`)**: `vm_encrypted_roblox` + `fox` + line check',
        ].join('\n'),
      },
      {
        name: 'VM Profiles (`--vm=`)',
        value: '`fox` *(kuat + decoy 25%)* · `adder` *(ekstrem 35%)* · `skid` *(standar)* · `cat` *(ringkas)*',
      }
    );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

async function fetchDiscordAttachmentText(url: string, size: number): Promise<string> {
  if (size > MAX_ATTACHMENT_BYTES) {
    throw new Error(`File terlalu besar (${(size / 1024 / 1024).toFixed(2)} MB). Maksimal 1.5 MB.`);
  }
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' || !ALLOWED_CDN_HOSTS.has(parsed.hostname)) {
    throw new Error('Attachment URL host is not allowed.');
  }
  const resp = await fetch(parsed.toString());
  if (!resp.ok) {
    throw new Error(`Gagal mengunduh attachment (HTTP ${resp.status}).`);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new Error('File melebihi batas ukuran 1.5 MB.');
  }
  return buf.toString('utf-8');
}

function getSupportedAttachment(msg: Message) {
  for (const att of msg.attachments.values()) {
    const name = (att.name || '').toLowerCase();
    const dot = name.lastIndexOf('.');
    const ext = dot >= 0 ? name.slice(dot) : '';
    if (ALLOWED_EXTENSIONS.has(ext)) {
      return att;
    }
  }
  return null;
}

export async function simulateBotCommand(params: {
  messageContent: string;
  attachment?: { name: string; content: string } | null;
}): Promise<{
  parsed: ParsedCommand;
  helpText?: string;
  result?: ObfuscateResponse;
  outputFilename?: string;
}> {
  const parsed = await parseObfCommand(params.messageContent);
  if (parsed.subcommand === 'help') {
    return {
      parsed,
      helpText: 'Menampilkan panduan perintah .obf (code block, .lua/.txt attachment, reply, dan target presets).',
    };
  }
  if (parsed.subcommand === 'presets') {
    return {
      parsed,
      helpText: 'Menampilkan daftar target preset & profil VM MoonVeil.',
    };
  }

  let source = parsed.codeBlockSource;
  let filename = params.attachment?.name;
  let inputKind: 'codeblock' | 'file' = 'codeblock';

  if (params.attachment?.content) {
    source = params.attachment.content;
    inputKind = 'file';
    if (
      params.attachment.name.toLowerCase().endsWith('.txt') &&
      !params.messageContent.toLowerCase().includes('--lua')
    ) {
      parsed.outputExt = 'txt';
    }
  }

  if (!source || !source.trim()) {
    return {
      parsed,
      result: {
        ok: false,
        error: 'Tidak ada code block atau lampiran .lua / .txt yang ditemukan pada perintah .obf.',
      },
    };
  }

  const result = await runObfuscate({
    source,
    target: parsed.target,
    options: parsed.options,
    runTest: parsed.runTest,
  });

  const outBase = sanitizeOutputBasename(filename);
  const outputFilename = `${outBase}.${parsed.outputExt}`;

  addJobLog({
    source: 'discord',
    actor: 'simulator',
    inputKind,
    filename,
    target: result.target || parsed.target || 'custom',
    vmType: result.manifest?.vm_type || parsed.options.vmType || 'fox',
    ok: result.ok,
    inputBytes: result.manifest?.input_bytes ?? Buffer.byteLength(source, 'utf-8'),
    outputBytes: result.manifest?.output_bytes ?? 0,
    elapsedMs: result.manifest?.elapsed_ms ?? 0,
    error: result.error,
  });

  return { parsed, result, outputFilename };
}

async function handleDiscordMessage(message: Message): Promise<void> {
  if (message.author.bot) return;
  const trimmed = message.content.trim();
  if (!/^(\.obf)(?:\s|$|```)/i.test(trimmed)) return;

  const parsed = await parseObfCommand(trimmed);

  if (parsed.subcommand === 'help') {
    await message.reply({ embeds: [buildHelpEmbed()] });
    return;
  }
  if (parsed.subcommand === 'presets') {
    await message.reply({ embeds: [buildPresetsEmbed()] });
    return;
  }

  let sourceCode = parsed.codeBlockSource;
  let sourceFilename: string | undefined;
  let inputKind: 'codeblock' | 'file' = 'codeblock';

  const ownAttachment = getSupportedAttachment(message);
  if (ownAttachment) {
    inputKind = 'file';
    sourceFilename = ownAttachment.name || 'script.lua';
    try {
      sourceCode = await fetchDiscordAttachmentText(ownAttachment.url, ownAttachment.size);
    } catch (err) {
      await message.reply({
        content: `Gagal membaca file \`${sourceFilename}\`: ${err instanceof Error ? err.message : String(err)}`,
      });
      return;
    }
    if (
      sourceFilename.toLowerCase().endsWith('.txt') &&
      !trimmed.toLowerCase().includes('--lua')
    ) {
      parsed.outputExt = 'txt';
    }
  } else if (!sourceCode && message.reference?.messageId) {
    try {
      const refMsg = await message.fetchReference();
      const refAttachment = getSupportedAttachment(refMsg);
      if (refAttachment) {
        inputKind = 'file';
        sourceFilename = refAttachment.name || 'script.lua';
        sourceCode = await fetchDiscordAttachmentText(refAttachment.url, refAttachment.size);
        if (
          sourceFilename.toLowerCase().endsWith('.txt') &&
          !trimmed.toLowerCase().includes('--lua')
        ) {
          parsed.outputExt = 'txt';
        }
      } else {
        const refBlock = extractCodeBlock(refMsg.content);
        if (refBlock) {
          sourceCode = refBlock.code;
        }
      }
    } catch {
      // Ignore inaccessible referenced message
    }
  }

  if (!sourceCode || !sourceCode.trim()) {
    await message.reply({
      content: 'Sertakan **code block** (```` ```lua ... ``` ````) atau lampirkan file **`.lua` / `.luau` / `.txt`**!',
      embeds: [buildHelpEmbed()],
    });
    return;
  }

  try {
    if ('sendTyping' in message.channel && typeof message.channel.sendTyping === 'function') {
      await message.channel.sendTyping();
    }
  } catch {
    // Typing indicator is optional
  }

  const res = await runObfuscate({
    source: sourceCode,
    target: parsed.target,
    options: parsed.options,
    runTest: parsed.runTest,
  });

  addJobLog({
    source: 'discord',
    actor: message.author.tag,
    guild: message.guild?.name || 'Direct Message',
    inputKind,
    filename: sourceFilename,
    target: res.target || parsed.target || 'custom',
    vmType: res.manifest?.vm_type || parsed.options.vmType || 'fox',
    ok: res.ok,
    inputBytes: res.manifest?.input_bytes ?? Buffer.byteLength(sourceCode, 'utf-8'),
    outputBytes: res.manifest?.output_bytes ?? 0,
    elapsedMs: res.manifest?.elapsed_ms ?? 0,
    error: res.error,
  });

  if (!res.ok || !res.output || !res.manifest) {
    const errEmbed = new EmbedBuilder()
      .setColor(0xdc2626)
      .setTitle('Obfuscation Failed')
      .setDescription(`\`\`\`\n${(res.error || 'Unknown error').slice(0, 1800)}\n\`\`\``)
      .setFooter({ text: 'Pastikan sintaks Luau/Lua valid. Coba target lua51 atau cff jika script memakai Lua standar.' });
    await message.reply({ embeds: [errEmbed] });
    return;
  }

  const m = res.manifest;
  const outBase = sanitizeOutputBasename(sourceFilename);
  const outName = `${outBase}.${parsed.outputExt}`;
  const attachment = new AttachmentBuilder(Buffer.from(res.output, 'utf-8'), { name: outName });

  const embed = new EmbedBuilder()
    .setColor(m.syntax_verified ? 0x16a34a : 0xd97706)
    .setTitle('Obfuscation Complete')
    .addFields(
      { name: 'Target', value: `\`${res.target || 'custom'}\``, inline: true },
      { name: 'Mode / VM', value: `\`${m.mode}\` · \`${m.vm_type || 'none'}\``, inline: true },
      { name: 'Env Lock', value: `\`${m.env_lock || 'none'}\``, inline: true },
      {
        name: 'Ukuran',
        value: `${formatBytes(m.input_bytes)} -> ${formatBytes(m.output_bytes)}`,
        inline: true,
      },
      { name: 'Waktu', value: `${m.elapsed_ms} ms`, inline: true },
      {
        name: 'Luau Bytecode',
        value: m.syntax_verified ? 'Verified' : `Warning: ${m.syntax_message.slice(0, 80)}`,
        inline: true,
      },
      {
        name: 'Active Passes',
        value: (m.passes && m.passes.length > 0 ? m.passes : ['MINIFY']).map((p) => `\`${p}\``).join(' '),
      }
    )
    .setFooter({ text: `Requested by ${message.author.username} · Output: ${outName}` });

  if (res.execution) {
    const execText = res.execution.skipped
      ? res.execution.message || 'Skipped'
      : res.execution.executed
        ? `Exit ${res.execution.exitCode} (${res.execution.durationMs} ms)\n${(res.execution.stdout || res.execution.stderr || '(no output)').slice(0, 400)}`
        : res.execution.error || 'Execution error';
    embed.addFields({ name: 'Runtime Test (`luau`)', value: `\`\`\`\n${execText}\n\`\`\`` });
  }

  if (parsed.inline && res.output.length <= 1850) {
    await message.reply({
      content: `\`\`\`lua\n${res.output}\n\`\`\``,
      embeds: [embed],
      files: [attachment],
    });
    return;
  }

  await message.reply({
    embeds: [embed],
    files: [attachment],
  });
}

export async function startDiscordBot(tokenOverride?: string): Promise<BotStatusSnapshot> {
  const token = (tokenOverride ?? runtimeToken ?? process.env.DISCORD_BOT_TOKEN ?? '').trim();
  if (!token) {
    botState = {
      ...botState,
      status: 'disconnected',
      lastError: 'DISCORD_BOT_TOKEN belum dikonfigurasi.',
    };
    return getBotStatus();
  }

  if (tokenOverride) {
    runtimeToken = tokenOverride.trim();
  }

  await stopDiscordBot();

  botState = {
    ...botState,
    status: 'connecting',
    lastError: null,
  };

  const nextClient = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
      GatewayIntentBits.DirectMessages,
    ],
    partials: [Partials.Channel],
  });

  client = nextClient;

  nextClient.on('messageCreate', (msg) => {
    void handleDiscordMessage(msg).catch((err) => {
      console.error('[DiscordBot] Error handling message:', err instanceof Error ? err.message : err);
    });
  });

  nextClient.on('error', (err) => {
    botState.lastError = err.message;
  });

  try {
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => {
        reject(new Error('Discord login timed out after 15 seconds.'));
      }, 15_000);

      nextClient.once('ready', () => {
        clearTimeout(timeout);
        botState = {
          status: 'connected',
          botTag: nextClient.user?.tag || null,
          botId: nextClient.user?.id || null,
          guildCount: nextClient.guilds.cache.size,
          prefix: PREFIX,
          hasEnvToken: Boolean(process.env.DISCORD_BOT_TOKEN?.trim()),
          lastError: null,
          connectedAt: new Date().toISOString(),
        };
        resolve();
      });

      nextClient.login(token).catch((err) => {
        clearTimeout(timeout);
        reject(err);
      });
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    botState = {
      ...botState,
      status: 'error',
      botTag: null,
      botId: null,
      guildCount: 0,
      lastError: msg.includes('Used disallowed intents')
        ? 'Message Content Intent belum diaktifkan di Discord Developer Portal (Bot -> Privileged Gateway Intents).'
        : msg,
    };
    try {
      await nextClient.destroy();
    } catch {
      // ignore
    }
    if (client === nextClient) {
      client = null;
    }
  }

  return getBotStatus();
}

export async function stopDiscordBot(): Promise<BotStatusSnapshot> {
  if (client) {
    try {
      await client.destroy();
    } catch {
      // ignore
    }
    client = null;
  }
  botState = {
    ...botState,
    status: 'disconnected',
    botTag: null,
    botId: null,
    guildCount: 0,
    connectedAt: null,
  };
  return getBotStatus();
}
