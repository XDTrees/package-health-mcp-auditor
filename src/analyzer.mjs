const PERMISSIVE_LICENSE_RE = /\b(MIT|Apache-?2\.0|BSD|ISC|0BSD|Unlicense|CC0|Zlib|BSL-1\.0|BlueOak)\b/i;
const WEAK_COPYLEFT_RE = /\b(LGPL|MPL-?2\.0|EPL|CDDL|EUPL)\b/i;
const STRONG_COPYLEFT_RE = /\b(AGPL|GPL|SSPL|CPAL|EUPL)\b/i;

export function classifyLicense(licenseStr) {
  if (!licenseStr || !String(licenseStr).trim()) {
    return { category: 'unknown', label: 'UNKNOWN' };
  }
  const clean = String(licenseStr).trim();
  if (PERMISSIVE_LICENSE_RE.test(clean) && !STRONG_COPYLEFT_RE.test(clean)) {
    return { category: 'permissive', label: clean };
  }
  if (WEAK_COPYLEFT_RE.test(clean)) {
    return { category: 'weak_copyleft', label: clean };
  }
  if (STRONG_COPYLEFT_RE.test(clean)) {
    return { category: 'strong_copyleft', label: clean };
  }
  return { category: 'other', label: clean };
}

function gradeFromScore(score) {
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Evaluate package metadata + OSV vulnerabilities into a deterministic 0-100 health report
 * with structured signals and a compact LLM-ready summary for MCP agents.
 */
export function analyzePackageHealth({ metadata, vulnerabilities = [], vulnLookupError = null, nowMs = Date.now() }) {
  const auditedAt = new Date(nowMs).toISOString();

  if (!metadata.exists) {
    return {
      ecosystem: metadata.ecosystem,
      packageName: metadata.packageName,
      exists: false,
      auditedVersion: metadata.requestedVersion || null,
      latestVersion: null,
      healthScore: 0,
      grade: 'F',
      riskLevel: 'critical',
      recommendedAction: 'avoid_or_replace',
      vulnerabilityCount: 0,
      vulnerabilities: [],
      license: null,
      licenseCategory: 'unknown',
      deprecated: false,
      yanked: false,
      daysSinceLastRelease: null,
      monthlyDownloads: null,
      repositoryUrl: null,
      flags: ['PACKAGE_NOT_FOUND', 'POSSIBLE_SLOPSQUATTING_OR_HALLUCINATION'],
      scoreBreakdown: {
        securityScore: 0,
        maintenanceScore: 0,
        adoptionScore: 0,
        complianceScore: 0,
      },
      llmSummary: `[CRITICAL] ${metadata.ecosystem}:${metadata.packageName} does NOT exist on the official registry. Do NOT install — possible AI hallucinated name or slopsquatting vector.`,
      auditedAt,
    };
  }

  const flags = [];

  // 1. Security score (0-35)
  let securityScore = 35;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  for (const v of vulnerabilities) {
    if (v.severity === 'CRITICAL') {
      criticalCount += 1;
      securityScore -= 25;
    } else if (v.severity === 'HIGH') {
      highCount += 1;
      securityScore -= 16;
    } else if (v.severity === 'MEDIUM') {
      mediumCount += 1;
      securityScore -= 8;
    } else {
      lowCount += 1;
      securityScore -= 4;
    }
  }
  securityScore = Math.max(0, securityScore);

  if (criticalCount > 0) flags.push(`CRITICAL_CVE_DETECTED(${criticalCount})`);
  if (highCount > 0) flags.push(`HIGH_CVE_DETECTED(${highCount})`);
  if (vulnerabilities.length > 0 && criticalCount === 0 && highCount === 0) {
    flags.push(`VULNERABILITIES_PRESENT(${vulnerabilities.length})`);
  }
  if (vulnLookupError) flags.push('OSV_LOOKUP_PARTIAL_ERROR');

  // 2. Maintenance & freshness score (0-25)
  let maintenanceScore = 25;
  let daysSinceLastRelease = null;
  if (metadata.lastReleaseAt) {
    const ms = Date.parse(metadata.lastReleaseAt);
    if (Number.isFinite(ms)) {
      daysSinceLastRelease = Math.max(0, Math.floor((nowMs - ms) / (1000 * 60 * 60 * 24)));
    }
  }

  if (metadata.deprecated) {
    maintenanceScore = 0;
    flags.push('DEPRECATED_PACKAGE');
  } else if (metadata.yanked) {
    maintenanceScore = 0;
    flags.push('VERSION_YANKED');
  } else if (daysSinceLastRelease !== null) {
    if (daysSinceLastRelease > 1095) {
      maintenanceScore = 4;
      flags.push('ABANDONED_OVER_3_YEARS');
    } else if (daysSinceLastRelease > 730) {
      maintenanceScore = 10;
      flags.push('STALE_OVER_2_YEARS');
    } else if (daysSinceLastRelease > 365) {
      maintenanceScore = 17;
      flags.push('STALE_OVER_1_YEAR');
    }
  } else {
    maintenanceScore = 14;
  }

  const versionOutdated = Boolean(
    metadata.requestedVersion && metadata.latestVersion && metadata.auditedVersion !== metadata.latestVersion,
  );
  if (versionOutdated) {
    flags.push(`OUTDATED_VERSION(audited=${metadata.auditedVersion},latest=${metadata.latestVersion})`);
    maintenanceScore = Math.max(0, maintenanceScore - 4);
  }

  // 3. Adoption & anti-slopsquatting score (0-20)
  let adoptionScore = 14; // Neutral baseline when registry doesn't report downloads (PyPI)
  if (typeof metadata.monthlyDownloads === 'number') {
    if (metadata.monthlyDownloads >= 100000) {
      adoptionScore = 20;
    } else if (metadata.monthlyDownloads >= 10000) {
      adoptionScore = 17;
    } else if (metadata.monthlyDownloads >= 1000) {
      adoptionScore = 13;
    } else if (metadata.monthlyDownloads >= 100) {
      adoptionScore = 8;
      flags.push('LOW_ADOPTION');
    } else {
      adoptionScore = 3;
      flags.push('VERY_LOW_DOWNLOADS_VERIFY_LEGITIMACY');
    }
  }

  let packageAgeDays = null;
  if (metadata.createdAt) {
    const createdMs = Date.parse(metadata.createdAt);
    if (Number.isFinite(createdMs)) {
      packageAgeDays = Math.max(0, Math.floor((nowMs - createdMs) / (1000 * 60 * 60 * 24)));
      if (packageAgeDays < 30 && (metadata.monthlyDownloads === null || metadata.monthlyDownloads < 500)) {
        adoptionScore = Math.max(0, adoptionScore - 5);
        flags.push('NEWLY_CREATED_LOW_TRUST_PACKAGE');
      }
    }
  }

  // 4. Compliance & metadata score (0-20)
  let complianceScore = 20;
  const lic = classifyLicense(metadata.license);
  if (lic.category === 'unknown') {
    complianceScore -= 8;
    flags.push('UNKNOWN_LICENSE');
  } else if (lic.category === 'strong_copyleft') {
    complianceScore -= 6;
    flags.push('STRONG_COPYLEFT_LICENSE');
  } else if (lic.category === 'weak_copyleft') {
    complianceScore -= 2;
  }

  if (!metadata.repositoryUrl) {
    complianceScore -= 7;
    flags.push('MISSING_SOURCE_REPOSITORY');
  }
  if (metadata.maintainerCount === 1 && (daysSinceLastRelease ?? 0) > 365) {
    complianceScore -= 3;
    flags.push('SINGLE_MAINTAINER_BUS_FACTOR');
  }
  complianceScore = Math.max(0, complianceScore);

  const healthScore = Math.max(
    0,
    Math.min(100, securityScore + maintenanceScore + adoptionScore + complianceScore),
  );
  const grade = gradeFromScore(healthScore);

  let riskLevel = 'low';
  let recommendedAction = 'safe_to_use';

  if (criticalCount > 0 || metadata.yanked || healthScore < 40) {
    riskLevel = 'critical';
    recommendedAction = versionOutdated && vulnerabilities.length > 0 ? 'upgrade_required' : 'avoid_or_replace';
  } else if (highCount > 0 || metadata.deprecated || healthScore < 60) {
    riskLevel = 'high';
    recommendedAction = versionOutdated && vulnerabilities.length > 0 ? 'upgrade_required' : 'review_before_use';
  } else if (vulnerabilities.length > 0 || healthScore < 75) {
    riskLevel = 'medium';
    recommendedAction = versionOutdated && vulnerabilities.length > 0 ? 'upgrade_required' : 'review_before_use';
  }

  const vulnNote = vulnerabilities.length > 0
    ? `${vulnerabilities.length} OSV advisory(ies) (${vulnerabilities.slice(0, 3).map((v) => v.id).join(', ')})`
    : '0 known OSV CVEs';
  const dlNote = typeof metadata.monthlyDownloads === 'number'
    ? `${metadata.monthlyDownloads.toLocaleString('en-US')} monthly DLs`
    : 'DLs n/a';
  const staleNote = daysSinceLastRelease !== null ? `last release ${daysSinceLastRelease}d ago` : 'release date unknown';

  const llmSummary = `[${riskLevel.toUpperCase()} | ${healthScore}/100 (${grade})] ${metadata.ecosystem}:${metadata.packageName}@${metadata.auditedVersion || 'latest'} — ${vulnNote}; license=${lic.label} (${lic.category}); ${staleNote}; ${dlNote}. Action: ${recommendedAction}.${flags.length ? ` Flags: ${flags.slice(0, 4).join(', ')}.` : ''}`;

  return {
    ecosystem: metadata.ecosystem,
    packageName: metadata.packageName,
    exists: true,
    requestedVersion: metadata.requestedVersion || null,
    auditedVersion: metadata.auditedVersion,
    latestVersion: metadata.latestVersion,
    healthScore,
    grade,
    riskLevel,
    recommendedAction,
    vulnerabilityCount: vulnerabilities.length,
    vulnerabilities,
    license: lic.label,
    licenseCategory: lic.category,
    deprecated: Boolean(metadata.deprecated),
    deprecatedMessage: metadata.deprecatedMessage || null,
    yanked: Boolean(metadata.yanked),
    daysSinceLastRelease,
    packageAgeDays,
    releaseCount: metadata.releaseCount ?? null,
    monthlyDownloads: metadata.monthlyDownloads,
    repositoryUrl: metadata.repositoryUrl,
    homepageUrl: metadata.homepageUrl,
    description: (metadata.description || '').slice(0, 240),
    flags,
    scoreBreakdown: {
      securityScore,
      maintenanceScore,
      adoptionScore,
      complianceScore,
    },
    llmSummary,
    auditedAt,
  };
}
