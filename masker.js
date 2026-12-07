const { parse } = require('csv-parse/sync');

function maskValue(value, type, mode = 'partial') {
  if (value === null || value === undefined) return value;
  const str = String(value);
  if (!str.trim()) return str;
  if (mode === 'redact') {
    const label = String(type || 'PII').toUpperCase().replace(/[^A-Z0-9]+/g, '_');
    return `[REDACTED_${label}]`;
  }
  switch (type) {
    case 'Email Address': {
      const at = str.indexOf('@');
      return at > 0 ? `${str[0]}***${str.slice(at)}` : '*'.repeat(str.length);
    }
    case 'Phone Number': {
      const digits = str.replace(/\D/g, '');
      return digits.length > 4 ? `${'X'.repeat(digits.length - 4)}${digits.slice(-4)}` : 'X'.repeat(digits.length || str.length);
    }
    case 'Aadhaar-like 12-digit ID': {
      const digits = str.replace(/\D/g, '');
      return `XXXX-XXXX-${digits.slice(-4).padStart(4, 'X')}`;
    }
    case 'PAN-like ID':
      return str.length >= 10 ? `${str.slice(0, 2)}XXX****${str.slice(-1)}` : 'X'.repeat(str.length);
    case 'Name (labelled column)':
      return str.split(/\s+/).map(part => part.length > 1 ? `${part[0]}${'*'.repeat(part.length - 1)}` : '*').join(' ');
    default:
      return str.length > 2 ? `${str[0]}${'*'.repeat(str.length - 2)}${str.slice(-1)}` : '*'.repeat(str.length);
  }
}

function parseCsvLocation(location) {
  const match = String(location || '').match(/^Row\s+(\d+),\s*column\s+(.+)$/i);
  if (!match) return null;
  return { rowIndex: Number(match[1]) - 1, columnName: match[2].trim() };
}

function maskFindings(findings = [], mode = 'partial') {
  if (!['partial', 'redact'].includes(mode)) throw new Error('Masking mode must be partial or redact.');
  return findings.map(item => ({
    type: item.type,
    location: item.location,
    maskedValue: mode === 'redact'
      ? maskValue(item.maskedExample || 'PII', item.type, 'redact')
      : (item.maskedExample || maskValue('PII', item.type, 'partial')),
    maskingMode: mode
  }));
}

function csvEscape(value) {
  const text = String(value ?? '');
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function maskCsvContent(csvText, findings = [], mode = 'partial') {
  if (!['partial', 'redact'].includes(mode)) throw new Error('Masking mode must be partial or redact.');
  let rows;
  try {
    rows = parse(csvText, { bom: true, skip_empty_lines: false, relax_column_count: true });
  } catch (_error) {
    throw new Error('The CSV could not be parsed for masking.');
  }
  if (!rows.length) return '';
  const headers = rows[0].map(value => String(value ?? '').trim());

  for (const finding of findings) {
    const location = parseCsvLocation(finding.location);
    if (!location || location.rowIndex < 1 || location.rowIndex >= rows.length) continue;
    const colIndex = headers.findIndex(header => header.toLowerCase() === location.columnName.toLowerCase());
    if (colIndex < 0 || colIndex >= rows[location.rowIndex].length) continue;
    rows[location.rowIndex][colIndex] = maskValue(rows[location.rowIndex][colIndex], finding.type, mode);
  }
  return rows.map(row => row.map(csvEscape).join(',')).join('\r\n');
}

module.exports = { maskValue, maskFindings, maskCsvContent };
