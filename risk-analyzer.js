// Centralised, explainable privacy-risk scoring. Scores are prioritisation indicators,
// not legal or security certifications. Only masked scanner findings are consumed.
const RULES = [
  { re: /authentication|password|credential|secret|token|api key|private key|otp/i, label: 'Authentication Information', weight: 100, recommendation: 'Immediately restrict access to authentication material, rotate exposed credentials, and remove secrets from shared files.' },
  { re: /aadhaar|government|passport|ssn|national id|tax id|pan-like|pan number/i, label: 'Government Identification', weight: 85, recommendation: 'Restrict government-identifier access and retain only legally necessary fields.' },
  { re: /financial|bank|account number|card number|credit card|debit card|ifsc/i, label: 'Financial Information', weight: 65, recommendation: 'Protect financial fields with strict access controls and approved masking.' },
  { re: /date of birth|birth date|dob/i, label: 'Date of Birth', weight: 35, recommendation: 'Avoid exposing full dates of birth; use age bands or minimum necessary values.' },
  { re: /^(address|street address|postal address|home address)$/i, label: 'Address', weight: 30, recommendation: 'Mask residential or postal addresses in exports and shared reports.' },
  { re: /phone|mobile|telephone/i, label: 'Phone Number', weight: 25, recommendation: 'Mask phone numbers and limit access to authorised staff.' },
  { re: /email/i, label: 'Email Address', weight: 20, recommendation: 'Mask email addresses in shared reports and limit access.' },
  { re: /employee id|employee number|staff id/i, label: 'Employee ID', weight: 20, recommendation: 'Treat employee identifiers as linkable data and restrict unnecessary disclosure.' },
  { re: /name/i, label: 'Name', weight: 10, recommendation: 'Avoid exposing names alongside other identifiers; use internal reference IDs where possible.' },
  { re: /city|location/i, label: 'City / Location', weight: 10, recommendation: 'Limit location detail when it is not required for the business purpose.' }
];
function ruleFor(type) { return RULES.find(r => r.re.test(String(type || ''))) || { label: String(type || 'Other PII'), weight: 20 }; }
function riskLevel(score) { if (score >= 80) return 'Critical'; if (score >= 60) return 'High'; if (score >= 30) return 'Medium'; return 'Low'; }
function uniqueFindings(findings) {
  const seen = new Set();
  return findings.filter(f => { const key = [f.type, f.location, f.maskedExample].map(x => String(x || '').trim().toLowerCase()).join('|'); if (seen.has(key)) return false; seen.add(key); return true; });
}
function analyzePrivacyRisk(scanResult, options = {}) {
  if (!scanResult || !Array.isArray(scanResult.findings)) throw new Error('A valid scanner result with a findings array is required.');
  const findings = uniqueFindings(scanResult.findings);
  const categoryMap = new Map(), locationMap = new Map(), affectedRows = new Set();
  let weightedTotal = 0, maxWeight = 0;
  for (const finding of findings) {
    const rule = ruleFor(finding.type); weightedTotal += rule.weight; maxWeight = Math.max(maxWeight, rule.weight);
    const item = categoryMap.get(rule.label) || { category: rule.label, count: 0, weight: rule.weight, sensitivity: rule.weight };
    item.count++; categoryMap.set(rule.label, item);
    const location = String(finding.location || 'Unknown location');
    const loc = locationMap.get(location) || { location, count: 0, categories: new Set(), examples: [] };
    loc.count++; loc.categories.add(rule.label); if (finding.maskedExample && loc.examples.length < 3) loc.examples.push(String(finding.maskedExample)); locationMap.set(location, loc);
    const rowMatch = location.match(/row\s+(\d+)/i); if (rowMatch) affectedRows.add(Number(rowMatch[1]));
  }
  const categoryCount = categoryMap.size, findingCount = findings.length;
  const averageSensitivity = findingCount ? weightedTotal / findingCount : 0;
  const recordCount = Math.max(0, Number(options.recordCount ?? scanResult.summary?.totalRecords ?? affectedRows.size ?? 0));
  const affectedRecordCount = affectedRows.size || (findingCount ? Math.min(recordCount || findingCount, findingCount) : 0);
  // Average category sensitivity is scaled by finding volume, category diversity, and
  // affected-record coverage. Logarithmic volume growth avoids a single match => 100.
  const volumeFactor = findingCount ? 0.90 + 0.12 * Math.log2(findingCount + 1) : 0;
  const diversityFactor = categoryCount > 1 ? 1 + 0.08 * (categoryCount - 1) : 1;
  const coverageFactor = recordCount > 0 ? 1 + 0.10 * Math.min(1, affectedRecordCount / recordCount) : 1;
  const score = findingCount ? Math.max(0, Math.min(100, Math.round(averageSensitivity * volumeFactor * diversityFactor * coverageFactor))) : 0;
  const categories = [...categoryMap.values()].sort((a,b) => b.weight-a.weight);
  const recommendations = [...new Set(categories.flatMap(c => { const r = RULES.find(x => x.label === c.category); return r?.recommendation ? [r.recommendation] : []; }))];
  if (findingCount) recommendations.push('Review affected rows and apply the approved masking, minimisation, or deletion workflow.');
  else recommendations.push('No supported PII patterns were detected. This is not proof that the file contains no personal information.');
  const exposureMap = [...locationMap.values()].map(x => ({ location:x.location, count:x.count, categories:[...x.categories], maskedExamples:x.examples })).sort((a,b)=>b.count-a.count);
  const explanation = findingCount
    ? `Score = round(average sensitivity (${averageSensitivity.toFixed(1)}) × volume factor (${volumeFactor.toFixed(2)}) × category diversity (${diversityFactor.toFixed(2)}) × affected-record coverage (${coverageFactor.toFixed(2)})); capped at 100. ${findingCount} unique finding(s), ${categoryCount} category/categories, ${affectedRecordCount} affected record(s).`
    : 'No unique PII findings were detected; risk score is 0.';
  return { risk:{ score, level:riskLevel(score), totalFindings:findingCount, categoriesFound:categoryCount, affectedRecords:affectedRecordCount, recordCount, maxSensitivity:maxWeight, explanation }, categories, exposureMap, recommendations, limitations:['Scores are transparent project-defined prioritisation indicators, not validated security standards or legal assessments.','Pattern matches can contain false positives and scanners can miss personal information.','Government-ID-like patterns are not verified issued identifiers.','Use synthetic data for demonstrations; do not upload real personal information.'] };
}
module.exports = { analyzePrivacyRisk, riskLevel, ruleFor, uniqueFindings };
