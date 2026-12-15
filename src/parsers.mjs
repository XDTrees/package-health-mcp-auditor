const ECOSYSTEM_ALIASES = {
  npm: 'npm',
  node: 'npm',
  js: 'npm',
  javascript: 'npm',
  pypi: 'pypi',
  py: 'pypi',
  python: 'pypi',
  pip: 'pypi',
  crates: 'crates',
  crate: 'crates',
  cargo: 'crates',
  rust: 'crates',
  'crates.io': 'crates',
};

export function normalizeEcosystem(raw) {
  const key = String(raw || '').trim().toLowerCase();
  return ECOSYSTEM_ALIASES[key] || null;
}

/**
 * Parse strings like:
 * - "npm:lodash"
 * - "npm:@types/node@22.0.0"
 * - "pypi:requests==2.32.3"
 * - "crates:serde@1.0.210"
 * - Or object { ecosystem, name, version }
 */
export function parsePackageSpec(input) {
  if (input && typeof input === 'object') {
    const ecosystem = normalizeEcosystem(input.ecosystem);
    const name = String(input.name || '').trim();
    const version = input.version ? String(input.version).trim() : null;
    if (!ecosystem || !name) return null;
    return { ecosystem, name, version };
  }

  const raw = String(input || '').trim();
  if (!raw) return null;

  const colonIdx = raw.indexOf(':');
  if (colonIdx <= 0) return null;

  const ecosystem = normalizeEcosystem(raw.slice(0, colonIdx));
  if (!ecosystem) return null;

  let rest = raw.slice(colonIdx + 1).trim();
  if (!rest) return null;

  let name = rest;
  let version = null;

  // Handle Python "pkg==1.2.3"
  const eqIdx = rest.indexOf('==');
  if (eqIdx > 0) {
    name = rest.slice(0, eqIdx).trim();
    version = rest.slice(eqIdx + 2).trim() || null;
  } else {
    // Handle "@scope/name@1.2.3" vs "name@1.2.3"
    const searchStart = rest.startsWith('@') ? 1 : 0;
    const atIdx = rest.indexOf('@', searchStart);
    if (atIdx > 0) {
      name = rest.slice(0, atIdx).trim();
      version = rest.slice(atIdx + 1).trim() || null;
    }
  }

  if (!name) return null;
  return { ecosystem, name, version };
}

function cleanSemver(rawVer) {
  if (!rawVer || typeof rawVer !== 'string') return null;
  const trimmed = rawVer.trim();
  if (trimmed === '*' || trimmed === 'latest' || trimmed.startsWith('http') || trimmed.startsWith('git') || trimmed.startsWith('file:')) {
    return null;
  }
  const match = trimmed.match(/([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9.-]+)?)/);
  return match ? match[1] : null;
}

/**
 * Extract package specs from raw package.json, requirements.txt, or Cargo.toml text.
 */
export function parseManifest(manifestType, manifestContent, { includeDevDependencies = false } = {}) {
  if (!manifestContent || !manifestType || manifestType === 'none') return [];
  const specs = [];

  if (manifestType === 'package.json') {
    let pkg;
    try {
      pkg = JSON.parse(manifestContent);
    } catch {
      return [];
    }
    const groups = [pkg.dependencies || {}];
    if (includeDevDependencies) groups.push(pkg.devDependencies || {});
    for (const deps of groups) {
      for (const [name, ver] of Object.entries(deps)) {
        specs.push({ ecosystem: 'npm', name, version: cleanSemver(ver) });
      }
    }
    return specs;
  }

  if (manifestType === 'requirements.txt') {
    for (const rawLine of manifestContent.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line || line.startsWith('-')) continue;
      // Strip extras e.g. "uvicorn[standard]==0.30.0"
      const match = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;,]+))?/);
      if (!match) continue;
      const name = match[1];
      const op = match[2];
      const ver = op === '==' ? cleanSemver(match[3]) : null;
      specs.push({ ecosystem: 'pypi', name, version: ver });
    }
    return specs;
  }

  if (manifestType === 'Cargo.toml') {
    let inDeps = false;
    for (const rawLine of manifestContent.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line) continue;
      if (line.startsWith('[')) {
        inDeps = /^\[(dependencies|workspace\.dependencies)\]/i.test(line)
          || (includeDevDependencies && /^\[dev-dependencies\]/i.test(line));
        continue;
      }
      if (!inDeps) continue;
      const eqIdx = line.indexOf('=');
      if (eqIdx <= 0) continue;
      const name = line.slice(0, eqIdx).trim().replace(/^["']|["']$/g, '');
      const rhs = line.slice(eqIdx + 1).trim();
      let ver = null;
      if (rhs.startsWith('"') || rhs.startsWith("'")) {
        ver = cleanSemver(rhs.replace(/^["']|["']$/g, ''));
      } else {
        const verMatch = rhs.match(/version\s*=\s*["']([^"']+)["']/);
        if (verMatch) ver = cleanSemver(verMatch[1]);
      }
      if (name) specs.push({ ecosystem: 'crates', name, version: ver });
    }
    return specs;
  }

  return [];
}

/**
 * Combine explicit package list + manifest dependencies, deduplicated and capped.
 */
export function resolveTargetPackages(input = {}) {
  const combined = [];
  if (Array.isArray(input.packages)) {
    for (const item of input.packages) {
      const parsed = parsePackageSpec(item);
      if (parsed) combined.push(parsed);
    }
  }

  if (input.manifestType && input.manifestType !== 'none' && input.manifestContent) {
    combined.push(
      ...parseManifest(input.manifestType, input.manifestContent, {
        includeDevDependencies: Boolean(input.includeDevDependencies),
      }),
    );
  }

  const seen = new Set();
  const deduped = [];
  const cap = Math.max(1, Math.min(500, Number(input.maxPackages) || 50));

  for (const spec of combined) {
    const key = `${spec.ecosystem}:${spec.name.toLowerCase()}@${spec.version || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(spec);
    if (deduped.length >= cap) break;
  }

  return deduped;
}
