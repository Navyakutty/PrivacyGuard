// Privacy Risk Analyzer & Exposure Map
// Consumes the scanner's masked findings; never requires raw matched values.

const CATEGORY_RULES = [
  { match: /aadhaar|12-digit/i, label: "Aadhaar-like ID", severity: 20, band: "Critical" },
  { match: /\bpan\b/i, label: "PAN-like ID", severity: 18, band: "High" },
  { match: /phone/i, label: "Phone Number", severity: 10, band: "High" },
  { match: /email/i, label: "Email Address", severity: 8, band: "Medium" },
  { match: /name/i, label: "Name", severity: 6, band: "Medium" }
];

function ruleFor(type) {
  return CATEGORY_RULES.find(rule => rule.match.test(String(type || ""))) ||
    { label: String(type || "Other PII"), severity: 8, band: "Medium" };
}

function riskLevel(score) {
  if (score >= 75) return "Critical";
  if (score >= 50) return "High";
  if (score >= 25) return "Moderate";
  return "Low";
}

function analyzePrivacyRisk(scanResult) {
  if (!scanResult || !Array.isArray(scanResult.findings)) {
    throw new Error("A valid scanner result with a findings array is required.");
  }

  const findings = scanResult.findings;
  const categoryMap = new Map();
  const locationMap = new Map();
  let rawScore = 0;

  for (const finding of findings) {
    const rule = ruleFor(finding.type);
    rawScore += rule.severity;

    const category = categoryMap.get(rule.label) || {
      category: rule.label, count: 0, severity: rule.band, pointsPerFinding: rule.severity
    };
    category.count += 1;
    categoryMap.set(rule.label, category);

    const location = String(finding.location || "Unknown location");
    const entry = locationMap.get(location) || {
      location, count: 0, categories: new Set(), examples: []
    };
    entry.count += 1;
    entry.categories.add(rule.label);
    if (finding.maskedExample && entry.examples.length < 3) {
      entry.examples.push(String(finding.maskedExample));
    }
    locationMap.set(location, entry);
  }

  const score = Math.min(100, rawScore);
  const categories = [...categoryMap.values()].sort((a, b) => b.pointsPerFinding - a.pointsPerFinding);
  const exposureMap = [...locationMap.values()]
    .map(item => ({
      location: item.location,
      count: item.count,
      categories: [...item.categories],
      maskedExamples: item.examples
    }))
    .sort((a, b) => b.count - a.count);

  const recommendations = [];
  if (categories.some(c => /Aadhaar|PAN/.test(c.category))) {
    recommendations.push("Restrict access to identity-number fields and keep only the minimum data required.");
  }
  if (categories.some(c => /Email|Phone/.test(c.category))) {
    recommendations.push("Mask contact details in shared reports and limit access to authorised users.");
  }
  if (categories.some(c => /Name/.test(c.category))) {
    recommendations.push("Avoid exposing names alongside other identifiers; use internal reference IDs where possible.");
  }
  if (findings.length) {
    recommendations.push("Review the listed rows or lines, then apply the team's approved masking or deletion workflow.");
  } else {
    recommendations.push("No supported PII patterns were detected. Review the file type and scanner limitations before treating it as clear.");
  }

  return {
    risk: {
      score,
      level: riskLevel(score),
      totalFindings: findings.length,
      categoriesFound: categories.length,
      explanation: "Score = sum of category severity points per detected finding, capped at 100. It is a prioritisation indicator, not a legal or security certification."
    },
    categories,
    exposureMap,
    recommendations,
    limitations: [
      "The analysis is based only on the scanner's pattern matches and can contain false positives or miss data.",
      "Aadhaar-like and PAN-like matches are pattern indicators; they are not verified identity numbers.",
      "The exposure map shows file row/column or line locations, not geographic locations.",
      "Use synthetic data for demonstrations; do not upload real personal information."
    ]
  };
}

module.exports = { analyzePrivacyRisk };
