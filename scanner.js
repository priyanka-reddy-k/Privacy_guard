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

const HEADER_CATEGORIES = [
  [/^(employee_?id|employee_?number|staff_?id)$/i, 'Employee ID'],
  [/^(address|street_address|postal_address|home_address)$/i, 'Address'],
  [/^(dob|date_of_birth|birth_date)$/i, 'Date of Birth'],
  [/^(salary|bank_account|account_number|financial_info|card_number|credit_card|debit_card|ifsc)$/i, 'Financial Information'],
  [/^(aadhaar|aadhar|pan|passport|government_id|national_id|ssn|tax_id)$/i, 'Government Identification'],
  [/^(password|passcode|credential|api_key|secret|access_token|auth_token|otp|private_key)$/i, 'Authentication Information'],
  [/^(city|location)$/i, 'City / Location']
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

  // Scan all cells for pattern-based PII and clearly labelled sensitive columns.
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

  // Header-aware classification captures labelled fields that have no reliable
  // universal value pattern (e.g. employee IDs, DOB, address, financial fields).
  const labelledColumns = headers.map((header, index) => ({ header, index, rule: HEADER_CATEGORIES.find(([re]) => re.test(header)) }))
    .filter(item => item.rule);
  for (const { header, index, rule } of labelledColumns) {
    for (let rowIndex = 1; rowIndex < rows.length; rowIndex++) {
      const value = String(rows[rowIndex][index] ?? '').trim();
      if (!value) continue;
      const location = `Row ${rowIndex + 1}, column ${header}`;
      // A clearly labelled column is stronger context than a broad pattern
      // match in that same cell; keep one contextual finding rather than
      // double-counting the same cell as (for example) both phone and staff ID.
      for (let i = findings.length - 1; i >= 0; i--) if (findings[i].location === location) findings.splice(i, 1);
      const masked = value.length <= 4 ? `${'*'.repeat(value.length)}` : `${value.slice(0, 1)}${'*'.repeat(Math.min(8, value.length - 2))}${value.slice(-1)}`;
      findings.push({ type: rule[1], location, maskedExample: masked });
    }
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
  const isCsv = file.originalname.toLowerCase().endsWith(".csv");
  const findings = isCsv ? scanCsv(text) : scanText(text, "Line");

  const seenFindings = new Set();
  const uniqueFindings = findings.filter(finding => {
    const key = [finding.type, finding.location, finding.maskedExample].map(value => String(value || '').trim().toLowerCase()).join('|');
    if (seenFindings.has(key)) return false;
    seenFindings.add(key);
    return true;
  });
  const counts = {};
  for (const finding of uniqueFindings) {
    counts[finding.type] = (counts[finding.type] || 0) + 1;
  }

  return {
    summary: {
      totalFindings: uniqueFindings.length,
      categoriesFound: Object.keys(counts).length,
      totalRecords: isCsv ? Math.max(0, (() => { try { return parse(text, { bom:true, skip_empty_lines:true, relax_column_count:true }).length - (text.trim() ? 1 : 0); } catch { return 0; } })()) : (text.trim() ? text.split(/\r?\n/).filter(Boolean).length : 0),
      counts
    },
    findings: uniqueFindings,
    notes: [
      "Only CSV and TXT files are supported in this version.",
      "Names are detected in CSV columns with recognised name-related headers; arbitrary free-text name detection is not reliable here.",
      "ID-like matches are pattern indicators only and are not verified identity numbers.",
      "The uploaded file is processed in memory and is not saved by this module."
    ]
  };
}

module.exports = { scanFile };