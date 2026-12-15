import fs from 'node:fs/promises';
import path from 'node:path';

function parseCliArgs(argv) {
  const opts = {
    inputFile: '',
    packages: [],
    outFile: 'storage/datasets/default/output.json',
    maxEvents: Infinity,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--input' && argv[i + 1]) opts.inputFile = argv[++i];
    else if (arg === '--packages' && argv[i + 1]) {
      opts.packages = argv[++i].split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg === '--out' && argv[i + 1]) opts.outFile = argv[++i];
    else if (arg === '--max-events' && argv[i + 1]) opts.maxEvents = Number(argv[++i]) || Infinity;
  }
  return opts;
}

/**
 * Runtime adapter:
 * - On Apify Cloud (or when `apify` npm package is installed): delegates directly to Apify SDK
 *   with Pay-per-Event charging (`Actor.pushData(item, eventName)`).
 * - In local standalone mode (zero npm install): reads CLI flags / INPUT.json, enforces optional
 *   simulated `--max-events` budget limit, and saves output JSON locally.
 */
export async function createRuntime(argv = process.argv.slice(2)) {
  const forceLocal = argv.includes('--local') || argv.includes('--packages') || argv.includes('--input');

  if (!forceLocal) {
    try {
      const { Actor } = await import('apify');
      await Actor.init();
      return {
        mode: 'apify',
        log: Actor.log,
        async getInput() {
          return (await Actor.getInput()) || {};
        },
        async pushAndCharge(item, eventName) {
          const chargeRes = await Actor.pushData(item, eventName);
          return {
            eventChargeLimitReached: Boolean(chargeRes?.eventChargeLimitReached),
            chargedCount: chargeRes?.chargedCount ?? 1,
          };
        },
        async exit() {
          await Actor.exit();
        },
      };
    } catch {
      // Fallback to local standalone runner when apify SDK is not installed locally
    }
  }

  const cli = parseCliArgs(argv);
  const collected = [];
  let chargedEvents = 0;

  return {
    mode: 'local',
    log: {
      info: (...a) => console.log('[INFO]', ...a),
      warning: (...a) => console.warn('[WARN]', ...a),
      error: (...a) => console.error('[ERROR]', ...a),
    },
    async getInput() {
      if (cli.inputFile) {
        const raw = await fs.readFile(cli.inputFile, 'utf8');
        return JSON.parse(raw);
      }
      if (cli.packages.length > 0) {
        return { packages: cli.packages, checkVulnerabilities: true };
      }
      try {
        const raw = await fs.readFile(path.resolve('INPUT.json'), 'utf8');
        return JSON.parse(raw);
      } catch {
        return { packages: ['npm:lodash', 'pypi:requests', 'crates:serde'], checkVulnerabilities: true };
      }
    },
    async pushAndCharge(item, _eventName) {
      if (chargedEvents >= cli.maxEvents) {
        return { eventChargeLimitReached: true, chargedCount: 0 };
      }
      collected.push(item);
      chargedEvents += 1;
      const limitReached = chargedEvents >= cli.maxEvents;
      return { eventChargeLimitReached: limitReached, chargedCount: 1 };
    },
    async exit() {
      const targetPath = path.resolve(cli.outFile);
      await fs.mkdir(path.dirname(targetPath), { recursive: true });
      await fs.writeFile(targetPath, JSON.stringify(collected, null, 2), 'utf8');
      console.log(`\n[LOCAL MODE] Audited ${collected.length} package(s) -> ${targetPath}`);
      for (const item of collected) {
        console.log(` - ${item.llmSummary}`);
      }
    },
  };
}
