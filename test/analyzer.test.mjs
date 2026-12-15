import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePackageSpec, parseManifest, resolveTargetPackages } from '../src/parsers.mjs';
import { analyzePackageHealth } from '../src/analyzer.mjs';
import { runAuditWorkflow, BILLABLE_EVENT_NAME } from '../src/main.mjs';

test('parsePackageSpec handles scoped npm, pinned PyPI, and crates specs', () => {
  assert.deepEqual(parsePackageSpec('npm:@types/node@22.1.0'), {
    ecosystem: 'npm',
    name: '@types/node',
    version: '22.1.0',
  });
  assert.deepEqual(parsePackageSpec('pypi:requests==2.32.3'), {
    ecosystem: 'pypi',
    name: 'requests',
    version: '2.32.3',
  });
  assert.deepEqual(parsePackageSpec('crates:serde'), {
    ecosystem: 'crates',
    name: 'serde',
    version: null,
  });
  assert.equal(parsePackageSpec('invalid-format'), null);
});

test('parseManifest extracts dependencies from package.json, requirements.txt, and Cargo.toml', () => {
  const pkgJson = JSON.stringify({
    dependencies: { express: '^4.19.2', lodash: '4.17.21' },
    devDependencies: { vitest: '^2.0.0' },
  });
  const npmDeps = parseManifest('package.json', pkgJson, { includeDevDependencies: false });
  assert.equal(npmDeps.length, 2);
  assert.equal(npmDeps[0].version, '4.19.2');

  const reqTxt = `
    # Production deps
    requests==2.31.0
    uvicorn[standard]>=0.30.0
    -r other.txt
  `;
  const pyDeps = parseManifest('requirements.txt', reqTxt);
  assert.equal(pyDeps.length, 2);
  assert.deepEqual(pyDeps[0], { ecosystem: 'pypi', name: 'requests', version: '2.31.0' });
  assert.deepEqual(pyDeps[1], { ecosystem: 'pypi', name: 'uvicorn', version: null });

  const cargoToml = `
    [package]
    name = "demo"
    [dependencies]
    serde = { version = "1.0.210", features = ["derive"] }
    tokio = "1.40.0"
  `;
  const rustDeps = parseManifest('Cargo.toml', cargoToml);
  assert.equal(rustDeps.length, 2);
  assert.deepEqual(rustDeps[0], { ecosystem: 'crates', name: 'serde', version: '1.0.210' });
});

test('analyzePackageHealth accurately distinguishes healthy, vulnerable, deprecated, and non-existent packages', () => {
  const fixedNow = Date.parse('2026-12-15T00:00:00Z');

  // 1. Healthy package
  const healthy = analyzePackageHealth({
    nowMs: fixedNow,
    metadata: {
      exists: true,
      ecosystem: 'npm',
      packageName: 'zod',
      auditedVersion: '3.24.0',
      latestVersion: '3.24.0',
      license: 'MIT',
      deprecated: false,
      yanked: false,
      repositoryUrl: 'https://github.com/colinhacks/zod',
      maintainerCount: 3,
      releaseCount: 80,
      createdAt: '2020-03-01T00:00:00Z',
      lastReleaseAt: '2026-11-20T00:00:00Z',
      monthlyDownloads: 50000000,
    },
    vulnerabilities: [],
  });
  assert.equal(healthy.healthScore, 100);
  assert.equal(healthy.grade, 'A');
  assert.equal(healthy.riskLevel, 'low');
  assert.equal(healthy.recommendedAction, 'safe_to_use');

  // 2. Vulnerable outdated package
  const vuln = analyzePackageHealth({
    nowMs: fixedNow,
    metadata: {
      exists: true,
      ecosystem: 'npm',
      packageName: 'lodash',
      requestedVersion: '4.17.15',
      auditedVersion: '4.17.15',
      latestVersion: '4.17.21',
      license: 'MIT',
      deprecated: false,
      yanked: false,
      repositoryUrl: 'https://github.com/lodash/lodash',
      maintainerCount: 3,
      releaseCount: 100,
      createdAt: '2012-04-23T00:00:00Z',
      lastReleaseAt: '2026-10-01T00:00:00Z',
      monthlyDownloads: 150000000,
    },
    vulnerabilities: [
      { id: 'GHSA-xxxx-yyyy', severity: 'CRITICAL', summary: 'Prototype pollution' },
    ],
  });
  assert.equal(vuln.riskLevel, 'critical');
  assert.equal(vuln.recommendedAction, 'upgrade_required');
  assert.ok(vuln.flags.some((f) => f.startsWith('CRITICAL_CVE_DETECTED')));

  // 3. Non-existent (slopsquatting / hallucination)
  const ghost = analyzePackageHealth({
    nowMs: fixedNow,
    metadata: { exists: false, ecosystem: 'pypi', packageName: 'ai-super-magic-nonexistent' },
  });
  assert.equal(ghost.healthScore, 0);
  assert.equal(ghost.riskLevel, 'critical');
  assert.ok(ghost.flags.includes('POSSIBLE_SLOPSQUATTING_OR_HALLUCINATION'));
});

test('runAuditWorkflow enforces Apify pay-per-event spending cap gracefully', async () => {
  const pushed = [];
  const res = await runAuditWorkflow({
    input: {
      packages: ['npm:a', 'npm:b', 'npm:c', 'npm:d'],
      concurrency: 1,
    },
    log: { info() {}, warning() {}, error() {} },
    fetcher: async (spec) => ({
      metadata: {
        exists: true,
        ecosystem: spec.ecosystem,
        packageName: spec.name,
        auditedVersion: '1.0.0',
        latestVersion: '1.0.0',
        license: 'MIT',
        repositoryUrl: 'https://github.com/example/pkg',
        lastReleaseAt: new Date().toISOString(),
        monthlyDownloads: 50000,
      },
      vulnerabilities: [],
    }),
    pushAndCharge: async (item, eventName) => {
      assert.equal(eventName, BILLABLE_EVENT_NAME);
      pushed.push(item);
      return { eventChargeLimitReached: pushed.length >= 2, chargedCount: 1 };
    },
  });

  assert.equal(res.auditedCount, 2);
  assert.equal(res.limitReached, true);
  assert.equal(pushed.length, 2);
});
