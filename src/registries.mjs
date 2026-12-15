const USER_AGENT = 'package-health-mcp-auditor/1.0 (https://apify.com; open-source supply-chain auditor)';

const OSV_ECOSYSTEM_MAP = {
  npm: 'npm',
  pypi: 'PyPI',
  crates: 'crates.io',
};

async function fetchJson(url, options = {}, timeoutMs = 15000) {
  const res = await fetch(url, {
    ...options,
    headers: {
      'User-Agent': USER_AGENT,
      Accept: 'application/json',
      ...(options.headers || {}),
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  return res;
}

function normalizeRepoUrl(raw) {
  if (!raw) return null;
  const value = typeof raw === 'string' ? raw : raw.url;
  if (!value) return null;
  return String(value).replace(/^git\+/, '').replace(/\.git$/, '');
}

export async function fetchNpmMetadata(name, requestedVersion = null) {
  const encoded = encodeURIComponent(name);
  const regRes = await fetchJson(`https://registry.npmjs.org/${encoded}`);
  if (regRes.status === 404) {
    return { exists: false, ecosystem: 'npm', packageName: name, requestedVersion };
  }
  if (!regRes.ok) {
    throw new Error(`npm registry HTTP ${regRes.status}`);
  }
  const data = await regRes.json();
  const latestVersion = data['dist-tags']?.latest || null;
  const targetVersion = requestedVersion && data.versions?.[requestedVersion]
    ? requestedVersion
    : latestVersion;
  const versionMeta = (targetVersion && data.versions?.[targetVersion]) || {};
  const timeMap = data.time || {};
  const lastReleaseAt = timeMap[latestVersion] || timeMap.modified || null;
  const createdAt = timeMap.created || null;
  const releaseCount = Object.keys(data.versions || {}).length;

  let monthlyDownloads = null;
  try {
    const dlRes = await fetchJson(`https://api.npmjs.org/downloads/point/last-month/${encoded}`, {}, 8000);
    if (dlRes.ok) {
      const dlData = await dlRes.json();
      if (typeof dlData.downloads === 'number') monthlyDownloads = dlData.downloads;
    }
  } catch {
    // Non-fatal: downloads endpoint may transiently timeout
  }

  return {
    exists: true,
    ecosystem: 'npm',
    packageName: data.name || name,
    requestedVersion,
    auditedVersion: targetVersion,
    latestVersion,
    description: data.description || versionMeta.description || '',
    license: typeof versionMeta.license === 'string'
      ? versionMeta.license
      : versionMeta.license?.type || (typeof data.license === 'string' ? data.license : null),
    deprecated: Boolean(versionMeta.deprecated),
    deprecatedMessage: typeof versionMeta.deprecated === 'string' ? versionMeta.deprecated : null,
    yanked: false,
    repositoryUrl: normalizeRepoUrl(versionMeta.repository || data.repository),
    homepageUrl: versionMeta.homepage || data.homepage || null,
    maintainerCount: Array.isArray(data.maintainers) ? data.maintainers.length : null,
    releaseCount,
    createdAt,
    lastReleaseAt,
    monthlyDownloads,
  };
}

export async function fetchPypiMetadata(name, requestedVersion = null) {
  const encoded = encodeURIComponent(name);
  const res = await fetchJson(`https://pypi.org/pypi/${encoded}/json`);
  if (res.status === 404) {
    return { exists: false, ecosystem: 'pypi', packageName: name, requestedVersion };
  }
  if (!res.ok) {
    throw new Error(`PyPI HTTP ${res.status}`);
  }
  const data = await res.json();
  const info = data.info || {};
  const releases = data.releases || {};
  const latestVersion = info.version || null;
  const targetVersion = requestedVersion && releases[requestedVersion] ? requestedVersion : latestVersion;

  const targetFiles = (targetVersion && releases[targetVersion]) || [];
  const latestFiles = (latestVersion && releases[latestVersion]) || [];
  const yanked = targetFiles.length > 0 && targetFiles.every((f) => Boolean(f.yanked));

  // Derive createdAt and lastReleaseAt across releases
  const uploadTimestamps = [];
  for (const files of Object.values(releases)) {
    for (const f of files || []) {
      const ts = f.upload_time_iso_8601 || f.upload_time;
      if (ts) {
        const ms = Date.parse(ts);
        if (Number.isFinite(ms)) uploadTimestamps.push(ms);
      }
    }
  }
  uploadTimestamps.sort((a, b) => a - b);

  const latestUpload = latestFiles
    .map((f) => Date.parse(f.upload_time_iso_8601 || f.upload_time || ''))
    .filter(Number.isFinite)
    .sort((a, b) => b - a)[0];

  const projectUrls = info.project_urls || {};
  const repoUrl = projectUrls.Source
    || projectUrls.Repository
    || projectUrls['Source Code']
    || projectUrls.GitHub
    || projectUrls.Homepage
    || info.home_page
    || null;

  let license = info.license_expression || info.license || null;
  if ((!license || license.length > 80) && Array.isArray(info.classifiers)) {
    const licClassifiers = info.classifiers
      .filter((c) => c.startsWith('License ::'))
      .map((c) => c.split('::').pop().trim());
    if (licClassifiers.length > 0) license = licClassifiers.join(' / ');
  }

  const isDeprecated = Array.isArray(info.classifiers)
    && info.classifiers.some((c) => /Development Status :: 7 - Inactive/i.test(c));

  return {
    exists: true,
    ecosystem: 'pypi',
    packageName: info.name || name,
    requestedVersion,
    auditedVersion: targetVersion,
    latestVersion,
    description: info.summary || '',
    license,
    deprecated: isDeprecated,
    deprecatedMessage: isDeprecated ? 'Marked Development Status :: 7 - Inactive on PyPI' : null,
    yanked,
    repositoryUrl: normalizeRepoUrl(repoUrl),
    homepageUrl: info.home_page || projectUrls.Homepage || null,
    maintainerCount: info.maintainer || info.author ? 1 : null,
    releaseCount: Object.keys(releases).length,
    createdAt: uploadTimestamps.length > 0 ? new Date(uploadTimestamps[0]).toISOString() : null,
    lastReleaseAt: Number.isFinite(latestUpload)
      ? new Date(latestUpload).toISOString()
      : uploadTimestamps.length > 0
        ? new Date(uploadTimestamps[uploadTimestamps.length - 1]).toISOString()
        : null,
    monthlyDownloads: null, // PyPI core JSON API does not expose downloads without external API key
  };
}

export async function fetchCratesMetadata(name, requestedVersion = null) {
  const encoded = encodeURIComponent(name);
  const res = await fetchJson(`https://crates.io/api/v1/crates/${encoded}`);
  if (res.status === 404) {
    return { exists: false, ecosystem: 'crates', packageName: name, requestedVersion };
  }
  if (!res.ok) {
    throw new Error(`crates.io HTTP ${res.status}`);
  }
  const data = await res.json();
  const crate = data.crate || {};
  const versions = Array.isArray(data.versions) ? data.versions : [];
  const latestVersion = crate.max_stable_version || crate.max_version || crate.newest_version || null;
  const matchedVerObj = requestedVersion
    ? versions.find((v) => v.num === requestedVersion)
    : versions.find((v) => v.num === latestVersion) || versions[0];

  // crates.io recent_downloads is 90-day downloads; approximate monthly = recent / 3
  const monthlyDownloads = typeof crate.recent_downloads === 'number'
    ? Math.round(crate.recent_downloads / 3)
    : null;

  return {
    exists: true,
    ecosystem: 'crates',
    packageName: crate.name || name,
    requestedVersion,
    auditedVersion: matchedVerObj?.num || latestVersion,
    latestVersion,
    description: crate.description || '',
    license: matchedVerObj?.license || null,
    deprecated: false,
    deprecatedMessage: null,
    yanked: Boolean(matchedVerObj?.yanked),
    repositoryUrl: normalizeRepoUrl(crate.repository),
    homepageUrl: crate.homepage || crate.documentation || null,
    maintainerCount: null,
    releaseCount: versions.length,
    createdAt: crate.created_at || null,
    lastReleaseAt: matchedVerObj?.updated_at || crate.updated_at || null,
    monthlyDownloads,
  };
}

/**
 * Query Google OSV.dev API for known vulnerabilities (CVE / GHSA / RUSTSEC / PYSEC).
 */
export async function fetchOsvVulnerabilities({ ecosystem, packageName, version }) {
  const osvEco = OSV_ECOSYSTEM_MAP[ecosystem];
  if (!osvEco) return [];

  const body = {
    package: { name: packageName, ecosystem: osvEco },
  };
  if (version) body.version = version;

  const res = await fetchJson(
    'https://api.osv.dev/v1/query',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
    12000,
  );

  if (!res.ok) {
    throw new Error(`OSV.dev HTTP ${res.status}`);
  }

  const data = await res.json();
  const vulns = Array.isArray(data.vulns) ? data.vulns : [];

  return vulns.map((v) => {
    const dbSeverity = v.database_specific?.severity;
    const fixedVersions = [];
    for (const aff of v.affected || []) {
      for (const range of aff.ranges || []) {
        for (const ev of range.events || []) {
          if (ev.fixed) fixedVersions.push(ev.fixed);
        }
      }
    }
    return {
      id: v.id,
      aliases: Array.isArray(v.aliases) ? v.aliases.slice(0, 4) : [],
      severity: normalizeSeverity(dbSeverity, v.severity),
      summary: (v.summary || v.details || 'Security advisory').slice(0, 180),
      fixedVersions: [...new Set(fixedVersions)].slice(0, 5),
      referenceUrl: (v.references && v.references[0]?.url) || `https://osv.dev/vulnerability/${v.id}`,
    };
  });
}

function normalizeSeverity(dbSeverity, severityList) {
  if (typeof dbSeverity === 'string' && dbSeverity.trim()) {
    const upper = dbSeverity.trim().toUpperCase();
    if (upper === 'MODERATE') return 'MEDIUM';
    if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(upper)) return upper;
  }
  if (Array.isArray(severityList) && severityList.length > 0) {
    const scoreStr = String(severityList[0]?.score || '');
    const numeric = Number(scoreStr);
    if (Number.isFinite(numeric)) {
      if (numeric >= 9.0) return 'CRITICAL';
      if (numeric >= 7.0) return 'HIGH';
      if (numeric >= 4.0) return 'MEDIUM';
      return 'LOW';
    }
  }
  return 'UNKNOWN';
}

export async function fetchPackageAuditInputs(spec, { checkVulnerabilities = true } = {}) {
  let metadata;
  if (spec.ecosystem === 'npm') {
    metadata = await fetchNpmMetadata(spec.name, spec.version);
  } else if (spec.ecosystem === 'pypi') {
    metadata = await fetchPypiMetadata(spec.name, spec.version);
  } else if (spec.ecosystem === 'crates') {
    metadata = await fetchCratesMetadata(spec.name, spec.version);
  } else {
    throw new Error(`Unsupported ecosystem: ${spec.ecosystem}`);
  }

  let vulnerabilities = [];
  let vulnLookupError = null;

  if (metadata.exists && checkVulnerabilities) {
    try {
      vulnerabilities = await fetchOsvVulnerabilities({
        ecosystem: spec.ecosystem,
        packageName: metadata.packageName,
        version: metadata.auditedVersion,
      });
    } catch (err) {
      vulnLookupError = err.message;
    }
  }

  return { metadata, vulnerabilities, vulnLookupError };
}
