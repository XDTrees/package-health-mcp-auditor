import { resolveTargetPackages } from './parsers.mjs';
import { fetchPackageAuditInputs } from './registries.mjs';
import { analyzePackageHealth } from './analyzer.mjs';
import { createRuntime } from './apify-bridge.mjs';

export const BILLABLE_EVENT_NAME = 'package-audited';

/**
 * Core actor workflow exported for direct unit testing as well as Apify/CLI execution.
 */
export async function runAuditWorkflow({
  input,
  pushAndCharge,
  log = console,
  fetcher = fetchPackageAuditInputs,
}) {
  const targets = resolveTargetPackages(input);
  if (targets.length === 0) {
    log.warning('No valid packages or manifest dependencies found in input.');
    return { auditedCount: 0, limitReached: false };
  }

  const checkVulnerabilities = input.checkVulnerabilities !== false;
  const concurrency = Math.max(1, Math.min(10, Number(input.concurrency) || 4));

  log.info(`Starting audit of ${targets.length} package(s) with concurrency=${concurrency} (OSV=${checkVulnerabilities})`);

  let nextIdx = 0;
  let auditedCount = 0;
  let limitReached = false;

  async function worker() {
    while (true) {
      if (limitReached) return;
      const idx = nextIdx++;
      if (idx >= targets.length) return;

      const spec = targets[idx];
      let report;

      try {
        const fetched = await fetcher(spec, { checkVulnerabilities });
        report = analyzePackageHealth(fetched);
      } catch (err) {
        log.error(`Failed auditing ${spec.ecosystem}:${spec.name}: ${err.message}`);
        report = {
          ecosystem: spec.ecosystem,
          packageName: spec.name,
          exists: null,
          requestedVersion: spec.version || null,
          auditedVersion: spec.version || null,
          latestVersion: null,
          healthScore: null,
          grade: 'N/A',
          riskLevel: 'unknown',
          recommendedAction: 'review_before_use',
          vulnerabilityCount: 0,
          vulnerabilities: [],
          flags: ['AUDIT_FETCH_ERROR'],
          error: err.message,
          llmSummary: `[ERROR] Could not audit ${spec.ecosystem}:${spec.name}: ${err.message}`,
          auditedAt: new Date().toISOString(),
        };
      }

      if (limitReached) return;

      try {
        const chargeResult = await pushAndCharge(report, BILLABLE_EVENT_NAME);
        auditedCount += 1;
        if (chargeResult?.eventChargeLimitReached) {
          limitReached = true;
          log.warning(`Pay-per-event spending limit reached after ${auditedCount} package(s). Stopping gracefully.`);
          return;
        }
      } catch (chargeErr) {
        limitReached = true;
        log.warning(`Charging halted (${chargeErr.message}). Stopping gracefully.`);
        return;
      }
    }
  }

  const workerCount = Math.min(concurrency, targets.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  log.info(`Audit complete. Audited=${auditedCount}/${targets.length}, budgetLimitReached=${limitReached}`);
  return { auditedCount, limitReached };
}

async function main() {
  const runtime = await createRuntime(process.argv.slice(2));
  try {
    const input = await runtime.getInput();
    await runAuditWorkflow({
      input,
      pushAndCharge: runtime.pushAndCharge,
      log: runtime.log,
    });
  } finally {
    await runtime.exit();
  }
}

const isDirectRun = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isDirectRun) {
  main().catch((err) => {
    console.error('Actor fatal error:', err);
    process.exit(1);
  });
}
