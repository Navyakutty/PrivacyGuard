const { parse } = require("csv-parse/sync");

const PATTERNS = [
  {
    type: "Email Address",
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    mask: value => {
      const [local, domain] = value.split("@");
      return `${local.slice(0, 1)}***@${domain || "***"}`;
    }
  },
  {
    type: "Phone Number",
    // Broad phone-like pattern; results are pattern matches, not proof a number is valid.
    regex: /(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)\d{5,8}\b/g,
    mask: value => `${"*".repeat(Math.max(0, value.replace(/\D/g, "").length - 4))}${value.replace(/\D/g, "").slice(-4)}`
  },
  {
    type: "Aadhaar-like 12-digit ID",
    // Detects a 12-digit pattern only. It does not verify an Aadhaar number.
    regex: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
    mask: value => `XXXX-XXXX-${value.replace(/\D/g, "").slice(-4)}`
  },
  {
    type: "PAN-like ID",
    // Pattern-based indicator only; it does not validate an issued PAN.
    regex: /\b[A-Z]{5}\d{4}[A-Z]\b/gi,
    mask: value => `${value.slice(0, 2)}XXX****${value.slice(-1)}`
  }
];

const NAME_HEADERS = new Set([
  "name", "full_name", "fullname", "customer_name", "person_name",
  "first_name", "last_name", "employee_name", "contact_name"
]);

function findMatches(text, pattern) {
  const matches = [];
  pattern.regex.lastIndex = 0;
  let match;
  while ((match = pattern.regex.exec(text)) !== null) {
    matches.push({
      type: pattern.type,
      maskedExample: pattern.mask(match[0]),
      start: match.index,
      end: match.index + match[0].length
    });
    if (match[0].length === 0) pattern.regex.lastIndex++;
  }
  return matches;
}

function scanText(text, sourceLabel) {
  const findings = [];
  const lines = text.split(/\r?\n/);

  lines.forEach((line, index) => {
    for (const pattern of PATTERNS) {
      for (const match of findMatches(line, pattern)) {
        findings.push({
          type: match.type,
          location: `${sourceLabel} ${index + 1}`,
          maskedExample: match.maskedExample
        });
      }
    }
  });

  return findings;
}

function scanCsv(text) {
  let rows;
  try {
    rows = parse(text, {
      bom: true,
      skip_empty_lines: true,
      relax_column_count: true,
      columns: false
    });
  } catch (_error) {
    throw new Error("The CSV could not be read. Check that it is a valid comma-separated file.");
  }

  if (!rows.length) return [];

  const findings = [];
  const headers = rows[0].map(value => String(value || "").trim().toLowerCase());

  // Scan all cells for pattern-based PII.
  for (let rowIndex = 0; rowIndex < rows.length; rowIndex++) {
    const row = rows[rowIndex];
    row.forEach((cell, columnIndex) => {
      const value = String(cell ?? "");
      for (const pattern of PATTERNS) {
        for (const match of findMatches(value, pattern)) {
          findings.push({
            type: match.type,
            location: `Row ${rowIndex + 1}, column ${headers[columnIndex] || columnIndex + 1}`,
            maskedExample: match.maskedExample
          });
        }
      }
    });
  }

  // Names are identified only when the CSV has a clearly labelled name column.
  // This avoids pretending that arbitrary text-name recognition is reliable.
  const nameColumns = headers
    .map((header, index) => ({ header, index }))
    .filter(item => NAME_HEADERS.has(item.header));

  for (const { header, index } of nameColumns) {
    for (let rowIndex = 1; rowIndex < rows.length; rowIndex++) {
      const value = String(rows[rowIndex][index] ?? "").trim();
      if (value && /^[A-Za-z][A-Za-z .'-]{1,59}$/.test(value)) {
        const parts = value.split(/\s+/);
        const masked = parts.map(part => part.length <= 2 ? `${part[0] || ""}*` : `${part[0]}${"*".repeat(part.length - 1)}`).join(" ");
        findings.push({
          type: "Name (labelled column)",
          location: `Row ${rowIndex + 1}, column ${header}`,
          maskedExample: masked
        });
      }
    }
  }

  return findings;
}

function scanFile(file) {
  const text = file.buffer.toString("utf8");
  if (!text.trim()) throw new Error("The uploaded file is empty.");

  const isCsv = file.originalname.toLowerCase().endsWith(".csv");
  const findings = isCsv ? scanCsv(text) : scanText(text, "Line");

  const counts = {};
  for (const finding of findings) {
    counts[finding.type] = (counts[finding.type] || 0) + 1;
  }

  return {
    summary: {
      totalFindings: findings.length,
      categoriesFound: Object.keys(counts).length,
      counts
    },
    findings,
    notes: [
      "Only CSV and TXT files are supported in this version.",
      "Names are detected in CSV columns with recognised name-related headers; arbitrary free-text name detection is not reliable here.",
      "ID-like matches are pattern indicators only and are not verified identity numbers.",
      "The uploaded file is processed in memory and is not saved by this module."
    ]
  };
}

module.exports = { scanFile };