require('dotenv').config();
const express = require('express');
const multer = require('multer');
const path = require('path');
const { randomUUID, randomBytes, createHash, createHmac } = require('crypto');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const PDFDocument = require('pdfkit');
const { classifyText, modelInfo } = require('./ml-classifier');
const db = require('./database');
const { scanFile } = require('./scanner');
const { analyzePrivacyRisk } = require('./risk-analyzer');
const { maskFindings, maskCsvContent } = require('./masker');

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const MAX_FILE_SIZE = 5 * 1024 * 1024;
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_DAYS = 7;
const COOKIE_NAME = 'pg_session';

app.disable('x-powered-by');
app.use((req,res,next)=>{
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  next();
});
const authRate = new Map();
app.use('/api/auth', (req,res,next)=>{
  if(!['POST'].includes(req.method) || !['/login','/register','/password/recovery-question','/password/reset'].includes(req.path)) return next();
  const key=`${req.ip}:${req.path}`; const now=Date.now(); const entry=authRate.get(key)||{count:0,start:now};
  if(now-entry.start>10*60*1000){entry.count=0;entry.start=now;}
  entry.count++;authRate.set(key,entry);
  if(entry.count>12) return res.status(429).json({success:false,error:'Too many attempts. Wait a few minutes and try again.'});
  next();
});
app.use(express.json({ limit: '5mb' }));
app.use('/api', (req,res,next)=>{
  if(!['POST','PUT','PATCH','DELETE'].includes(req.method)) return next();
  const origin=req.get('origin');
  if(origin){
    try { if(new URL(origin).host !== req.get('host')) return res.status(403).json({success:false,error:'Request origin was not accepted.'}); }
    catch { return res.status(403).json({success:false,error:'Invalid request origin.'}); }
  }
  next();
});
app.use(express.static(PUBLIC_DIR));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE, files: 1 },
  fileFilter: (_req, file, callback) => {
    const extension = path.extname(file.originalname).toLowerCase();
    if (!['.csv', '.txt'].includes(extension)) return callback(new Error('Unsupported file type. Upload a CSV or TXT file.'));
    callback(null, true);
  }
});

const sha256 = value => createHash('sha256').update(value).digest('hex');
const safeJson = value => { try { return JSON.parse(value || '{}'); } catch { return {}; } };
// Recalculate legacy scan risk once on startup using the same central engine,
// so historical rows do not retain the old capped-sum score or default values.
for (const legacy of db.prepare('SELECT id,user_id,findings_json,total_records FROM scans').all()) {
  const findings = safeJson(legacy.findings_json);
  if (!Array.isArray(findings)) continue;
  try {
    const analysis = analyzePrivacyRisk({ findings, summary: { totalRecords: legacy.total_records || 0 } }, { recordCount: legacy.total_records || 0 });
    db.prepare('UPDATE scans SET total_findings=?,risk_score=?,risk_level=?,risk_json=?,compliance_score=? WHERE id=?')
      .run(analysis.risk.totalFindings, analysis.risk.score, analysis.risk.level, JSON.stringify(analysis), 100-analysis.risk.score, legacy.id);
  } catch (error) { console.warn(`Could not migrate risk for scan ${legacy.id}:`, error.message); }
}
const validEmail = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || '').trim());
const publicUser = user => ({ id: user.id, name: user.name, email: user.email, avatarPath: user.avatar_path || '', createdAt: user.created_at, role: user.role || 'user', mfaEnabled: !!user.mfa_enabled, hasRecoveryQuestion: !!user.recovery_question, recoveryQuestion: user.recovery_question || '' });
const normalizeRecoveryAnswer = value => String(value || '').trim().replace(/\s+/g, ' ').toLowerCase();

function addAuditLog(userId, requestId, action, actor, details) {
  db.prepare(`INSERT INTO audit_logs (user_id, request_id, action, actor, details) VALUES (?, ?, ?, ?, ?)`).run(
    userId || null, requestId || null, action, actor || 'System',
    typeof details === 'string' ? details : JSON.stringify(details || {})
  );
}

// DSR request IDs belong to dsr_jobs, not deletion_requests. Keep DSR evidence
// separate so the original deletion-request audit FK remains strict.
function addDsrAuditEvent(userId, requestId, action, actor, details) {
  db.prepare(`INSERT INTO dsr_audit_events (user_id, request_id, action, actor, details) VALUES (?, ?, ?, ?, ?)`).run(
    userId, requestId, action, actor || 'System',
    typeof details === 'string' ? details : JSON.stringify(details || {})
  );
}

function getCookie(req, name) {
  const header = req.headers.cookie || '';
  const part = header.split(';').map(x => x.trim()).find(x => x.startsWith(`${name}=`));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure}`);
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);
}

function createSession(userId, res) {
  const token = randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  db.prepare('INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)').run(userId, sha256(token), expires);
  setSessionCookie(res, token);
}

function authRequired(req, res, next) {
  const token = getCookie(req, COOKIE_NAME);
  if (!token || token.length > 200) return res.status(401).json({ success: false, error: 'Please log in to continue.' });
  const session = db.prepare(`
    SELECT s.id AS session_id, s.expires_at, u.id, u.name, u.email, u.created_at, u.role, u.mfa_enabled, u.avatar_path, u.recovery_question
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(sha256(token));
  if (!session || new Date(session.expires_at).getTime() <= Date.now()) {
    if (session) db.prepare('DELETE FROM sessions WHERE id = ?').run(session.session_id);
    clearSessionCookie(res);
    return res.status(401).json({ success: false, error: 'Your session has expired. Please log in again.' });
  }
  req.user = { id: session.id, name: session.name, email: session.email, created_at: session.created_at, role: session.role || 'user', mfa_enabled: session.mfa_enabled || 0, avatar_path:session.avatar_path||'', recovery_question:session.recovery_question||'' };
  req.sessionId = session.session_id;
  next();
}

function requireScanOwner(scanId, userId) {
  return db.prepare('SELECT * FROM scans WHERE id = ? AND user_id = ?').get(Number(scanId), userId);
}


function base32Encode(buffer) {
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits=0,value=0,out='';
  for (const byte of buffer) { value=(value<<8)|byte; bits+=8; while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5;} }
  if(bits) out+=alphabet[(value<<(5-bits))&31]; return out;
}
function base32Decode(text) {
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits=0,value=0,out=[];
  for(const char of String(text||'').toUpperCase().replace(/=+$/,'')){const idx=alphabet.indexOf(char);if(idx<0)continue;value=(value<<5)|idx;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;}}
  return Buffer.from(out);
}
function totp(secret, time=Date.now()) {
  const counter=Math.floor(time/30000); const buf=Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter));
  const digest=createHmac('sha1',base32Decode(secret)).update(buf).digest(); const offset=digest[digest.length-1]&15;
  const binary=((digest[offset]&127)<<24)|((digest[offset+1]&255)<<16)|((digest[offset+2]&255)<<8)|(digest[offset+3]&255);
  return String(binary%1000000).padStart(6,'0');
}
function verifyTotp(secret, code) {
  if(!secret || !/^\d{6}$/.test(String(code||''))) return false;
  return [-30000,0,30000].some(delta=>totp(secret,Date.now()+delta)===String(code));
}
function requireAdmin(req,res,next) {
  if(req.user.role!=='admin') return res.status(403).json({success:false,error:'Administrator access is required.'});
  next();
}
function notifyUser(userId,title,message,category='General') {
  db.prepare('INSERT INTO user_notifications (user_id,title,message,category) VALUES (?,?,?,?)').run(userId,title,message,category);
}

app.get('/api/health', (_req, res) => res.json({ success: true, service: 'PrivacyGuard', status: 'ready', version: '4.1' }));

// Authentication routes
app.get('/api/auth/me', authRequired, (req, res) => {
  const pref = db.prepare('SELECT theme, theme_family FROM user_preferences WHERE user_id = ?').get(req.user.id);
  res.json({ success: true, user: publicUser(req.user), theme: pref?.theme || 'dark', themeFamily: pref?.theme_family || 'violet' });
});

app.post('/api/auth/register', async (req,res) => {
  try {
    const name=String(req.body?.name||'').trim();
    const email=String(req.body?.email||'').trim().toLowerCase();
    const password=String(req.body?.password||'');
    const recoveryQuestion=String(req.body?.recoveryQuestion||'').trim();
    const recoveryAnswer=normalizeRecoveryAnswer(req.body?.recoveryAnswer);
    if(name.length<2||name.length>80) return res.status(400).json({success:false,error:'Name must be between 2 and 80 characters.'});
    if(!validEmail(email)||email.length>180) return res.status(400).json({success:false,error:'Enter a valid email address.'});
    if(password.length<10||password.length>72||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password)) return res.status(400).json({success:false,error:'Use a password with at least 10 characters, including a letter and a number.'});
    if(recoveryQuestion.length<8||recoveryQuestion.length>160) return res.status(400).json({success:false,error:'Write a recovery question between 8 and 160 characters.'});
    if(recoveryAnswer.length<3||recoveryAnswer.length>100) return res.status(400).json({success:false,error:'Your recovery answer must be between 3 and 100 characters.'});
    if(db.prepare('SELECT id FROM users WHERE email=?').get(email)) return res.status(409).json({success:false,error:'An account with this email already exists.'});
    const passwordHash=await bcrypt.hash(password,12);
    const recoveryAnswerHash=await bcrypt.hash(recoveryAnswer,12);
    const first=db.prepare('SELECT COUNT(*) count FROM users').get().count===0;
    const info=db.prepare('INSERT INTO users(name,email,password_hash,recovery_question,recovery_answer_hash,role) VALUES(?,?,?,?,?,?)').run(name,email,passwordHash,recoveryQuestion,recoveryAnswerHash,first?'admin':'user');
    const userId=Number(info.lastInsertRowid);
    db.prepare('INSERT INTO user_preferences(user_id,theme,theme_family) VALUES(?,?,?)').run(userId,'dark','violet');
    createSession(userId,res);
    addAuditLog(userId,null,'ACCOUNT_REGISTERED',name,{email,recoveryQuestionSet:true});
    const user=db.prepare('SELECT * FROM users WHERE id=?').get(userId);
    res.status(201).json({success:true,user:publicUser(user),theme:'dark',themeFamily:'violet'});
  } catch(error) {
    console.error('Registration error:',error);
    res.status(500).json({success:false,error:'Unable to create the account. Please try again.'});
  }
});

app.post('/api/auth/password/recovery-question', (req,res) => {
  const email=String(req.body?.email||'').trim().toLowerCase();
  if(!validEmail(email)) return res.status(400).json({success:false,error:'Enter a valid email address.'});
  const user=db.prepare('SELECT recovery_question FROM users WHERE email=?').get(email);
  if(!user || !user.recovery_question) return res.status(404).json({success:false,error:'No recovery question is set for this account. Contact your workspace administrator.'});
  res.json({success:true,recoveryQuestion:user.recovery_question});
});

app.post('/api/auth/password/reset', async (req,res) => {
  const email=String(req.body?.email||'').trim().toLowerCase();
  const answer=normalizeRecoveryAnswer(req.body?.recoveryAnswer);
  const password=String(req.body?.newPassword||'');
  if(!validEmail(email)) return res.status(400).json({success:false,error:'Enter a valid email address.'});
  if(password.length<10||password.length>72||!/[A-Za-z]/.test(password)||!/[0-9]/.test(password)) return res.status(400).json({success:false,error:'New password must be 10–72 characters and include a letter and a number.'});
  if(answer.length<3||answer.length>100) return res.status(400).json({success:false,error:'Enter your recovery answer.'});
  const user=db.prepare('SELECT id,recovery_answer_hash FROM users WHERE email=?').get(email);
  if(!user || !user.recovery_answer_hash || !(await bcrypt.compare(answer,user.recovery_answer_hash))) {
    return res.status(400).json({success:false,error:'The email or recovery answer is incorrect.'});
  }
  const hash=await bcrypt.hash(password,12);
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash,user.id);
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
  addAuditLog(user.id,null,'PASSWORD_RESET','System',{method:'security_question'});
  clearSessionCookie(res);
  res.json({success:true,message:'Password reset successfully. Please log in with your new password.'});
});

app.put('/api/account/recovery-question', authRequired, async (req,res) => {
  const currentPassword=String(req.body?.currentPassword||'');
  const recoveryQuestion=String(req.body?.recoveryQuestion||'').trim();
  const recoveryAnswer=normalizeRecoveryAnswer(req.body?.recoveryAnswer);
  const user=db.prepare('SELECT password_hash FROM users WHERE id=?').get(req.user.id);
  if(!user || !(await bcrypt.compare(currentPassword,user.password_hash))) return res.status(400).json({success:false,error:'Current password is incorrect.'});
  if(recoveryQuestion.length<8||recoveryQuestion.length>160) return res.status(400).json({success:false,error:'Write a recovery question between 8 and 160 characters.'});
  if(recoveryAnswer.length<3||recoveryAnswer.length>100) return res.status(400).json({success:false,error:'Your recovery answer must be between 3 and 100 characters.'});
  const answerHash=await bcrypt.hash(recoveryAnswer,12);
  db.prepare('UPDATE users SET recovery_question=?,recovery_answer_hash=? WHERE id=?').run(recoveryQuestion,answerHash,req.user.id);
  addAuditLog(req.user.id,null,'RECOVERY_QUESTION_UPDATED',req.user.name,{});
  res.json({success:true,message:'Account recovery question updated.'});
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      db.prepare('INSERT INTO login_attempts (user_id,email_hash,ip_hash,success) VALUES (?,?,?,0)').run(user?.id || null,sha256(email),sha256(req.ip||'unknown'));
      return res.status(401).json({ success: false, error: 'Email or password is incorrect.' });
    }
    if (user.mfa_enabled) {
      const code = String(req.body?.mfaCode || '').replace(/\s/g, '');
      let verified = verifyTotp(user.mfa_secret, code);
      if (!verified && code) {
        const recovery = safeJson(user.recovery_hashes);
        const index = recovery.indexOf(sha256(code.toUpperCase()));
        if (index >= 0) { recovery.splice(index, 1); db.prepare('UPDATE users SET recovery_hashes=? WHERE id=?').run(JSON.stringify(recovery), user.id); verified = true; }
      }
      if (!verified) { db.prepare('INSERT INTO login_attempts (user_id,email_hash,ip_hash,success) VALUES (?,?,?,0)').run(user.id,sha256(email),sha256(req.ip||'unknown')); return res.status(200).json({ success: false, requiresMfa: true, error: 'Enter a valid authenticator code or unused recovery code to finish signing in.' }); }
    }
    db.prepare('INSERT INTO login_attempts (user_id,email_hash,ip_hash,success) VALUES (?,?,?,1)').run(user.id,sha256(email),sha256(req.ip||'unknown'));
    createSession(user.id, res);
    addAuditLog(user.id, null, 'LOGIN', user.name, { email: user.email });
    const pref = db.prepare('SELECT theme, theme_family FROM user_preferences WHERE user_id = ?').get(user.id);
    res.json({ success: true, user: publicUser(user), theme: pref?.theme || 'dark', themeFamily: pref?.theme_family || 'violet' });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ success: false, error: 'Unable to log in.' });
  }
});

app.post('/api/auth/logout', authRequired, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE id = ?').run(req.sessionId);
  addAuditLog(req.user.id, null, 'LOGOUT', req.user.name, {});
  clearSessionCookie(res);
  res.json({ success: true });
});

// Everything below this point is user-authenticated.
app.use('/api', (req, res, next) => {
  if (req.path === '/health' || req.path.startsWith('/auth/')) return next();
  return authRequired(req, res, next);
});

app.get('/api/profile', (req, res) => res.json({ success: true, user: publicUser(db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id)) }));

app.get('/api/preferences', (req, res) => {
  const row = db.prepare('SELECT theme, theme_family FROM user_preferences WHERE user_id = ?').get(req.user.id);
  res.json({ success: true, theme: row?.theme || 'dark', themeFamily: row?.theme_family || 'violet' });
});
app.put('/api/preferences', (req, res) => {
  const theme = req.body?.theme;
  const family = req.body?.themeFamily || 'violet';
  if (!['light', 'dark'].includes(theme) || !['violet','ocean','emerald','crimson','graphite','aurora','cyber','sunset','arctic','royal'].includes(family)) return res.status(400).json({ success: false, error: 'Choose a valid theme and colour family.' });
  db.prepare(`INSERT INTO user_preferences (user_id, theme, theme_family, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(user_id) DO UPDATE SET theme = excluded.theme, theme_family = excluded.theme_family, updated_at = CURRENT_TIMESTAMP`).run(req.user.id, theme, family);
  res.json({ success: true, theme, themeFamily: family });
});

app.post('/api/scan', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ success: false, error: "No file received. Upload it using the field name 'file'." });
  try {
    const result = scanFile(req.file);
    const risk = analyzePrivacyRisk(result, { recordCount: result.summary.totalRecords || 0 });
    const score = Math.max(0, 100 - risk.risk.score);
    const fileType = path.extname(req.file.originalname).slice(1).toUpperCase();
    const info = db.prepare(`INSERT INTO scans (user_id,file_name,file_type,total_findings,total_records,risk_score,risk_level,scan_status,counts_json,findings_json,risk_json,compliance_score)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`).run(req.user.id, req.file.originalname, fileType, risk.risk.totalFindings,
      result.summary.totalRecords || 0, risk.risk.score, risk.risk.level, 'Completed',
      JSON.stringify(result.summary.counts), JSON.stringify(result.findings), JSON.stringify(risk), score);
    const scanId = Number(info.lastInsertRowid);
    addAuditLog(req.user.id, null, 'FILE_SCANNED', req.user.name, {
      scanId, fileName: req.file.originalname, fileType, totalFindings: risk.risk.totalFindings, totalRecords: result.summary.totalRecords || 0,
      counts: result.summary.counts, riskScore: risk.risk.score, riskLevel: risk.risk.level, complianceScore: score
    });
    notifyUser(req.user.id, `${risk.risk.level} exposure detected`, `${result.summary.totalFindings} potential finding(s) in ${req.file.originalname}.`, 'Exposure');
    if (['High', 'Critical'].includes(risk.risk.level)) {
      db.prepare('INSERT INTO alerts (user_id,scan_id,title,message,severity) VALUES (?,?,?,?,?)').run(
        req.user.id, scanId, `${risk.risk.level} exposure detected`,
        `${result.summary.totalFindings} potential finding(s) in ${req.file.originalname}. Review the heatmap and apply masking where appropriate.`,
        risk.risk.level
      );
      addAuditLog(req.user.id, null, 'EXPOSURE_ALERT_CREATED', req.user.name, { scanId, severity: risk.risk.level });
    }
    res.json({ success: true, scanId, scan_id: scanId, scanStatus: 'Completed', riskScore: risk.risk.score, riskLevel: risk.risk.level, createdAt: db.prepare('SELECT created_at FROM scans WHERE id=? AND user_id=?').get(scanId, req.user.id)?.created_at, complianceScore: score, fileName: req.file.originalname, fileType, ...result, riskAnalysis: risk });
  } catch (error) {
    res.status(400).json({ success: false, error: error.message || 'Unable to scan this file.' });
  }
});

app.get('/api/scans', (req, res) => {
  const rows = db.prepare('SELECT id, file_name, file_type, total_findings, total_records, risk_score, risk_level, scan_status, counts_json, findings_json, risk_json, compliance_score, masked, created_at FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 500').all(req.user.id);
  res.json({ success: true, scans: rows.map(row => {
    const risk = safeJson(row.risk_json);
    return { ...row, scan_id: row.id, scanId: row.id, fileName: row.file_name, totalFindings: row.total_findings,
      totalRecords: row.total_records, riskScore: row.risk_score, riskLevel: row.risk_level, scanStatus: row.scan_status,
      counts: safeJson(row.counts_json), findings: safeJson(row.findings_json), risk,
      categories: risk.categories || [], summary: risk.risk || {}, counts_json: undefined, findings_json: undefined, risk_json: undefined };
  }) });
});
app.get('/api/scans/:id', (req, res) => {
  const row = requireScanOwner(req.params.id, req.user.id);
  if (!row) return res.status(404).json({ success: false, error: 'Scan not found.' });
  const risk = safeJson(row.risk_json);
  res.json({ success: true, scan: { ...row, scanId:row.id, fileName:row.file_name, totalFindings:row.total_findings, totalRecords:row.total_records, riskScore:row.risk_score, riskLevel:row.risk_level, scanStatus:row.scan_status, findings: safeJson(row.findings_json), risk, counts: safeJson(row.counts_json) } });
});

app.get('/api/risk-analyzer', (req,res) => {
  const scans = db.prepare('SELECT id,file_name,file_type,total_findings,total_records,risk_score,risk_level,scan_status,counts_json,risk_json,created_at FROM scans WHERE user_id=? ORDER BY id DESC').all(req.user.id);
  const categoryDistribution = {}, riskDistribution = { Low:0, Medium:0, High:0, Critical:0 };
  scans.forEach(scan => { const level = riskDistribution[scan.risk_level] === undefined ? 'Low' : scan.risk_level; riskDistribution[level]++;
    Object.entries(safeJson(scan.counts_json)).forEach(([category,count]) => { categoryDistribution[category]=(categoryDistribution[category]||0)+Number(count||0); }); });
  const totalFindings = scans.reduce((sum,x)=>sum+x.total_findings,0);
  const averageRiskScore = scans.length ? Math.round(scans.reduce((sum,x)=>sum+x.risk_score,0)/scans.length) : 0;
  const findingsByDate = {};
  scans.forEach(x=>{ const day=String(x.created_at).slice(0,10); const item=findingsByDate[day]||(findingsByDate[day]={scans:0,totalRisk:0}); item.scans++; item.totalRisk+=x.risk_score; });
  res.json({success:true,summary:{totalFiles:scans.length,totalFindings,totalCategories:Object.keys(categoryDistribution).length,
    lowRiskFiles:riskDistribution.Low,mediumRiskFiles:riskDistribution.Medium,highRiskFiles:riskDistribution.High,criticalRiskFiles:riskDistribution.Critical,averageRiskScore},
    riskDistribution,categoryDistribution,trends:Object.entries(findingsByDate).sort(([a],[b])=>a.localeCompare(b)).map(([date,v])=>({date,scans:v.scans,averageRiskScore:Math.round(v.totalRisk/v.scans)})),
    files:scans.map(x=>{const risk=safeJson(x.risk_json);return {id:x.id,scanId:x.id,fileName:x.file_name,fileType:x.file_type,scanDate:x.created_at,totalFindings:x.total_findings,totalRecords:x.total_records,
      categories:safeJson(x.counts_json),riskScore:x.risk_score,riskLevel:x.risk_level,scanStatus:x.scan_status,explanation:risk.risk?.explanation||'Risk explanation unavailable.',
      factors:(risk.categories||[]).map(c=>({category:c.category,count:c.count,sensitivity:c.weight})),recommendations:risk.recommendations||[]};})});
});

app.post('/api/mask/findings', (req, res) => {
  try {
    const findings = req.body?.findings || [];
    const mode = req.body?.mode || 'partial';
    if (!Array.isArray(findings)) return res.status(400).json({ success: false, error: 'findings must be an array.' });
    const maskedFindings = maskFindings(findings, mode);
    addAuditLog(req.user.id, null, 'FINDINGS_MASKED', req.user.name, { totalMasked: maskedFindings.length, mode });
    res.json({ success: true, mode, totalMasked: maskedFindings.length, maskedFindings });
  } catch (error) { res.status(400).json({ success: false, error: error.message }); }
});

app.post('/api/mask/file', upload.single('file'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, error: "No file uploaded under field 'file'." });
    if (path.extname(req.file.originalname).toLowerCase() !== '.csv') return res.status(415).json({ success: false, error: 'Downloadable file masking currently supports CSV files only.' });
    const findings = JSON.parse(req.body.findings || '[]');
    if (!Array.isArray(findings)) return res.status(400).json({ success: false, error: 'findings must be a JSON array.' });
    const mode = req.body.mode || 'partial';
    const scanId = req.body.scanId ? Number(req.body.scanId) : null;
    if (scanId && !requireScanOwner(scanId, req.user.id)) return res.status(404).json({ success: false, error: 'Scan not found.' });
    const maskedContent = maskCsvContent(req.file.buffer.toString('utf8'), findings, mode);
    db.prepare('INSERT INTO mask_history (user_id,scan_id,file_name,mode,total_masked) VALUES (?,?,?,?,?)')
      .run(req.user.id, scanId, req.file.originalname, mode, findings.length);
    if (scanId) {
      db.prepare('UPDATE scans SET masked = 1 WHERE id = ? AND user_id = ?').run(scanId, req.user.id);
    }
    addAuditLog(req.user.id, null, 'FILE_MASKED', req.user.name, { scanId, fileName: req.file.originalname, totalMasked: findings.length, mode });
    res.json({ success: true, fileName: req.file.originalname, mode, totalMasked: findings.length, maskedContent });
  } catch (error) { res.status(400).json({ success: false, error: error.message || 'Unable to mask this file.' }); }
});

app.post('/api/requests', (req, res) => {
  try {
    const { requester_name, requester_email, request_type, description = '' } = req.body || {};
    if (!requester_name?.trim() || !requester_email?.trim() || !request_type?.trim()) return res.status(400).json({ success: false, message: 'Name, email and request type are required.' });
    if (!validEmail(requester_email)) return res.status(400).json({ success: false, message: 'Enter a valid email address.' });
    const requestId = `DSR-${randomUUID()}`;
    db.prepare(`INSERT INTO deletion_requests (user_id,request_id,requester_name,requester_email,request_type,description) VALUES (?,?,?,?,?,?)`)
      .run(req.user.id, requestId, requester_name.trim(), requester_email.trim(), request_type.trim(), String(description).trim());
    addAuditLog(req.user.id, requestId, 'REQUEST_CREATED', req.user.name, 'Request tracking only; no external data was deleted.');
    notifyUser(req.user.id, 'Deletion request created', `${requestId} was added with Pending status.`, 'Deletion');
    res.status(201).json({ success: true, message: 'Request submitted successfully.', request_id: requestId, status: 'Pending' });
  } catch (error) { console.error(error); res.status(500).json({ success: false, message: 'Unable to create the request.' }); }
});
app.get('/api/requests', (req, res) => {
  const requests = db.prepare(`SELECT r.*,
    j.request_id AS dsr_request_id,
    j.workflow_status AS dsr_workflow_status,
    j.certificate_code AS dsr_certificate_code,
    json_extract(j.result_json, '$.verification') AS dsr_verification
    FROM deletion_requests r
    LEFT JOIN dsr_jobs j ON j.legacy_request_id=r.id AND j.user_id=r.user_id
    WHERE r.user_id=? ORDER BY r.created_at DESC,r.id DESC`).all(req.user.id);
  res.json(requests);
});
// Link a tracked deletion request to an auditable DSR erasure job.
app.post('/api/requests/:id/orchestrate', (req, res) => {
  const request = db.prepare('SELECT * FROM deletion_requests WHERE request_id=? AND user_id=?').get(req.params.id, req.user.id);
  if (!request) return res.status(404).json({success:false,message:'Deletion request not found.'});
  if (!/delet|eras|account/i.test(request.request_type || '')) return res.status(400).json({success:false,message:'This request is not a deletion/erasure request and cannot be sent to the erasure executor.'});
  const existing = db.prepare('SELECT request_id,workflow_status FROM dsr_jobs WHERE legacy_request_id=? AND user_id=?').get(request.id, req.user.id);
  if (existing) return res.json({success:true,requestId:existing.request_id,status:existing.workflow_status,reused:true});
  const matches = db.prepare('SELECT COUNT(*) AS n FROM discovered_records WHERE user_id=? AND lower(subject_email)=? AND deleted_at IS NULL')
    .get(req.user.id, String(request.requester_email).toLowerCase()).n;
  if (!matches) return res.status(404).json({success:false,message:'No active synthetic inventory records match this email. Run DSPM discovery and check the requester email first.'});
  const requestId = `DSR-${randomUUID()}`;
  const tx = db.transaction(() => {
    db.prepare(`INSERT INTO dsr_jobs (user_id,request_id,subject_email,request_type,verification_status,workflow_status,legacy_request_id)
      VALUES (?,?,?,?,?,?,?)`).run(req.user.id,requestId,request.requester_email,'Erasure','Verified (operator attestation)','Ready for execution',request.id);
    addDsrAuditEvent(req.user.id,requestId,'DSR_VERIFIED',req.user.name,{linkedDeletionRequest:request.request_id,subjectLookupHash:sha256(request.requester_email.toLowerCase()).slice(0,16),verification:'in-app demo confirmation'});
    db.prepare('UPDATE deletion_requests SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?').run('Processing',request.id,req.user.id);
    addAuditLog(req.user.id,request.request_id,'DSR_ORCHESTRATION_LINKED',req.user.name,`Linked to verified DSR job ${requestId}; deletion not yet executed.`);
  });
  tx();
  res.status(201).json({success:true,requestId,status:'Ready for execution',matches});
});
app.get('/api/requests/:id', (req, res) => {
  const request = db.prepare('SELECT * FROM deletion_requests WHERE request_id = ? AND user_id = ?').get(req.params.id, req.user.id);
  if (!request) return res.status(404).json({ success: false, message: 'Request not found.' });
  res.json(request);
});
app.patch('/api/requests/:id', (req, res) => {
  try {
    const { status } = req.body || {};
    const allowed = ['Pending', 'Processing', 'Completed', 'Rejected'];
    if (!allowed.includes(status)) return res.status(400).json({ success: false, message: 'Invalid request status.' });
    const existing = db.prepare('SELECT * FROM deletion_requests WHERE request_id = ? AND user_id = ?').get(req.params.id, req.user.id);
    if (!existing) return res.status(404).json({ success: false, message: 'Request not found.' });
    if (existing.status === status) return res.status(400).json({ success: false, message: 'Request already has this status.' });
    if (status === 'Completed') {
      const proof = db.prepare(`SELECT j.workflow_status, json_extract(j.result_json,'$.verification') AS verification
        FROM dsr_jobs j WHERE j.legacy_request_id=? AND j.user_id=?`).get(existing.id, req.user.id);
      if (!proof || proof.workflow_status !== 'Completed' || proof.verification !== 'Passed') {
        return res.status(409).json({success:false,message:'Cannot mark this request Completed without a linked DSR job whose post-deletion verification passed. Use “Start verified deletion” first.'});
      }
    }
    db.transaction(() => {
      db.prepare('UPDATE deletion_requests SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE request_id = ? AND user_id = ?').run(status, req.params.id, req.user.id);
      addAuditLog(req.user.id, req.params.id, 'STATUS_UPDATED', req.user.name, `Status changed from ${existing.status} to ${status}`);
      notifyUser(req.user.id, 'Deletion request updated', `${req.params.id} is now ${status}.`, 'Deletion');
    })();
    res.json({ success: true, request_id: req.params.id, status, message: 'Request status updated.' });
  } catch (error) { res.status(500).json({ success: false, message: 'Unable to update request status.' }); }
});

app.get('/api/audit-logs', (req, res) => {
  const logs = db.prepare('SELECT * FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC,id DESC LIMIT 250').all(req.user.id);
  res.json(logs.map(log => ({ ...log, metadata: safeJson(log.details) })));
});

app.get('/api/dashboard', (req, res) => {
  try {
    const scans = db.prepare('SELECT * FROM scans WHERE user_id = ? ORDER BY id DESC').all(req.user.id);
    const requests = db.prepare('SELECT status,COUNT(*) AS count FROM deletion_requests WHERE user_id = ? GROUP BY status').all(req.user.id);
    const requestCounts = Object.fromEntries(requests.map(row => [row.status, row.count]));
    const categoryCounts = {};
    scans.forEach(scan => Object.entries(safeJson(scan.counts_json)).forEach(([key,value]) => { categoryCounts[key] = (categoryCounts[key] || 0) + Number(value || 0); }));
    const high = scans.filter(scan => scan.risk_level === 'High').length;
    const medium = scans.filter(scan => scan.risk_level === 'Medium').length;
    const low = scans.filter(scan => scan.risk_level === 'Low').length;
    const critical = scans.filter(scan => scan.risk_level === 'Critical').length;
    const logs = db.prepare('SELECT * FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT 8').all(req.user.id);
    const recent = logs.map(log => {
      const meta = safeJson(log.details);
      const label = ({ FILE_SCANNED:'File scanned',FILE_MASKED:'Data masked',FINDINGS_MASKED:'Findings masked',REQUEST_CREATED:'Request submitted',STATUS_UPDATED:'Request status updated',EXPOSURE_ALERT_CREATED:'Exposure alert created',CONSENT_CREATED:'Consent recorded',RETENTION_CREATED:'Retention record created' })[log.action] || log.action;
      return { type: label, ref: meta.fileName || log.request_id || 'Workspace', date: log.created_at, status: log.action.includes('MASK') ? 'Protected' : log.action === 'REQUEST_CREATED' ? 'Pending' : 'Recorded' };
    });
    const latest = scans[0] ? safeJson(scans[0].risk_json) : null;
    res.json({ success:true, stats:{
      filesScanned:scans.length, piiItems:scans.reduce((sum,s)=>sum+s.total_findings,0), latestComplianceScore:scans[0]?.compliance_score ?? null, averageRiskScore:scans.length?Math.round(scans.reduce((sum,s)=>sum+s.risk_score,0)/scans.length):0,
      highRiskFiles:high+critical, filesMasked:scans.filter(s=>s.masked).length,
      totalRequests:Object.values(requestCounts).reduce((a,b)=>a+b,0),
      pendingRequests:requestCounts.Pending||0, completedRequests:requestCounts.Completed||0,
      categoryCounts, riskLevels:{high,medium,low,critical}
    }, latestRisk:latest, recent });
  } catch (error) { console.error(error); res.status(500).json({ success:false,message:'Unable to load dashboard data.' }); }
});

// New feature APIs: alerts, heatmap, trends, reports, assistant, consent and retention.
app.get('/api/alerts', (req,res) => {
  const rows = db.prepare('SELECT * FROM alerts WHERE user_id = ? ORDER BY id DESC LIMIT 100').all(req.user.id);
  res.json({ success:true, alerts:rows });
});
app.patch('/api/alerts/:id/read', (req,res) => {
  const result = db.prepare('UPDATE alerts SET is_read = 1 WHERE id = ? AND user_id = ?').run(req.params.id,req.user.id);
  if (!result.changes) return res.status(404).json({success:false,error:'Alert not found.'});
  res.json({success:true});
});
app.get('/api/heatmap', (req,res) => {
  const scan = db.prepare('SELECT * FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(req.user.id);
  if (!scan) return res.json({success:true,scan:null,heatmap:[]});
  const risk = safeJson(scan.risk_json);
  const heatmap = (risk.exposureMap || []).map(item => ({
    location:item.location, count:item.count, categories:item.categories,
    severity:item.categories?.some(x=>/aadhaar|pan|government|authentication/i.test(x))?'Critical':item.categories?.some(x=>/financial/i.test(x))?'High':item.categories?.some(x=>/phone|address|date of birth|email/i.test(x))?'Medium':'Low'
  }));
  res.json({success:true,scan:{id:scan.id,scanId:scan.id,fileName:scan.file_name,createdAt:scan.created_at,riskScore:scan.risk_score,riskLevel:scan.risk_level},heatmap});
});
app.get('/api/mask-history', (req,res) => {
  const rows = db.prepare(`SELECT m.*, s.file_name AS scan_file, s.total_findings AS original_findings FROM mask_history m
    LEFT JOIN scans s ON s.id=m.scan_id WHERE m.user_id=? ORDER BY m.id DESC LIMIT 100`).all(req.user.id);
  res.json({success:true,history:rows});
});
app.get('/api/trends', (req,res) => {
  const rows = db.prepare('SELECT id,file_name,total_findings,compliance_score,risk_json,risk_score,risk_level,created_at FROM scans WHERE user_id = ? ORDER BY id ASC LIMIT 100').all(req.user.id);
  res.json({success:true,trends:rows.map(r=>({id:r.id,fileName:r.file_name,findings:r.total_findings,complianceScore:r.compliance_score,riskLevel:r.risk_level, riskScore:r.risk_score,date:r.created_at}))});
});
app.get('/api/reports/:id', (req,res) => {
  const scan = requireScanOwner(req.params.id,req.user.id);
  if (!scan) return res.status(404).json({success:false,error:'Scan not found.'});
  const risk = safeJson(scan.risk_json);
  const findings = safeJson(scan.findings_json);
  res.setHeader('Content-Type','application/pdf');
  res.setHeader('Content-Disposition',`attachment; filename="privacyguard-scan-${scan.id}-report.pdf"`);
  const doc = new PDFDocument({margin:48, size:'A4', info:{Title:'PrivacyGuard Security Report',Author:'PrivacyGuard'}});
  doc.pipe(res);
  doc.fontSize(22).fillColor('#6246c5').text('PrivacyGuard Security Report');
  doc.moveDown(0.4).fontSize(10).fillColor('#555').text(`Scan #${scan.id} · ${scan.file_name} · ${scan.created_at}`);
  doc.moveDown().fontSize(14).fillColor('#222').text('Executive summary');
  doc.fontSize(11).text(`Potential findings: ${scan.total_findings}`);
  doc.text(`Risk level: ${risk.risk?.level || 'Unknown'} (score ${risk.risk?.score ?? 0}/100)`);
  doc.text(`Project-defined privacy score: ${scan.compliance_score}/100`);
  doc.moveDown().fontSize(14).text('Detected categories');
  const counts = safeJson(scan.counts_json);
  Object.entries(counts).forEach(([name,count])=>doc.fontSize(10).text(`${name}: ${count}`));
  doc.moveDown().fontSize(14).text('Recommended actions');
  (risk.recommendations || []).forEach(item=>doc.fontSize(10).text(`• ${item}`,{indent:12}));
  doc.moveDown().fontSize(14).text('Finding locations');
  findings.slice(0,80).forEach((item,i)=>doc.fontSize(9).text(`${i+1}. ${item.type} — ${item.location || 'Unknown'} — ${item.maskedExample || ''}`));
  doc.moveDown().fontSize(8).fillColor('#777').text('This is a student-project prioritisation report, not a legal compliance certificate or validated security assessment. Pattern detection can produce false positives and false negatives. Use synthetic data only.');
  doc.end();
});
app.post('/api/assistant', (req,res) => {
  const question = String(req.body?.message || '').trim().slice(0,1000);
  if (!question) return res.status(400).json({success:false,error:'Enter a question.'});
  const q = question.toLowerCase();
  let answer = 'I can explain scan results, PII categories, masking, risk scores, consent records and retention tracking. Try asking about one of those topics.';
  if (/score|compliance/.test(q)) answer = 'PrivacyGuard uses a project-defined score: 100 minus the scanner risk score, with a minimum of 0. It is a prioritisation indicator only and is not official DPDP certification or legal advice.';
  else if (/aadhaar|pan|identity/.test(q)) answer = 'The scanner identifies Aadhaar-like and PAN-like patterns only. It does not verify an issued identity number. Review matches before taking action.';
  else if (/mask|redact/.test(q)) answer = 'Partial masking retains limited characters; full redaction replaces matched values with a redaction label. The original upload is not modified. Check the downloaded CSV before sharing it.';
  else if (/delete|deletion/.test(q)) answer = 'Deletion Requests records and tracks a request inside this prototype. It does not automatically delete information from external systems.';
  else if (/consent/.test(q)) answer = 'Consent Management records a subject label, processing purpose and consent status. This demo record is not proof that legally valid consent was collected.';
  else if (/retention|expiry|expired/.test(q)) answer = 'Retention Monitor tracks a configured review or retention date. It does not automatically delete files or data from external services.';
  else if (/alert|risk|exposure/.test(q)) answer = 'Exposure alerts are generated when a scan reaches High or Critical risk using the configured category severity points. Review the findings and apply appropriate protection.';
  else if (/email|phone|name|pii/.test(q)) answer = 'PII means information that can identify or relate to a person. This prototype detects configured email, phone-like, name-column and identity-number patterns; it may miss other formats.';
  const language=String(req.body?.language||'en');
  const topic=/score|compliance/.test(q)?'score':/mask|redact/.test(q)?'mask':/delete|deletion/.test(q)?'delete':/consent/.test(q)?'consent':/retention|expiry|expired/.test(q)?'retention':/aadhaar|pan|identity/.test(q)?'identity':/risk|exposure|alert/.test(q)?'risk':/email|phone|name|pii/.test(q)?'pii':'general';
  const localized={
    hi:{score:'PrivacyGuard का स्कोर एक प्रोजेक्ट-आधारित संकेतक है: 100 में से जोखिम स्कोर घटाया जाता है। यह आधिकारिक DPDP प्रमाणन या कानूनी सलाह नहीं है।',mask:'आंशिक मास्किंग कुछ अक्षर दिखाती है; पूर्ण रिडैक्शन संवेदनशील मान को हटाए गए लेबल से बदलता है। साझा करने से पहले डाउनलोड की गई CSV जाँचें।',delete:'यह प्रोटोटाइप केवल deletion request को रिकॉर्ड और ट्रैक करता है। यह बाहरी सिस्टम से डेटा अपने आप नहीं हटाता।',consent:'Consent Management उद्देश्य और सहमति की स्थिति रिकॉर्ड करता है। यह कानूनी रूप से वैध सहमति का प्रमाण नहीं है।',retention:'Retention Monitor निर्धारित समीक्षा या समाप्ति तिथि ट्रैक करता है। यह बाहरी सेवाओं से डेटा अपने आप नहीं हटाता।',identity:'स्कैनर Aadhaar-जैसे और PAN-जैसे पैटर्न पहचानता है; यह आधिकारिक पहचान संख्या सत्यापित नहीं करता।',risk:'जोखिम अलर्ट कॉन्फ़िगर किए गए नियमों पर आधारित हैं। निष्कर्षों की समीक्षा करें और उपयुक्त सुरक्षा कार्रवाई करें।',pii:'PII ऐसी जानकारी है जो किसी व्यक्ति की पहचान कर सकती है। यह प्रोटोटाइप केवल कॉन्फ़िगर किए गए पैटर्न खोजता है और कुछ जानकारी छूट सकती है।',general:'PrivacyGuard स्कैन, जोखिम समीक्षा, मास्किंग और गोपनीयता रिकॉर्ड के लिए नियम-आधारित छात्र प्रोटोटाइप है। यह कानूनी सलाह या आधिकारिक प्रमाणन नहीं है।'},
    kn:{score:'PrivacyGuard ಸ್ಕೋರ್ ಯೋಜನೆಗಾಗಿ ರೂಪಿಸಿದ ಸೂಚಕ ಮಾತ್ರ. ಇದು ಅಧಿಕೃತ DPDP ಪ್ರಮಾಣೀಕರಣ ಅಥವಾ ಕಾನೂನು ಸಲಹೆಯಲ್ಲ.',mask:'ಭಾಗಶಃ ಮರೆಮಾಡುವಿಕೆ ಕೆಲವು ಅಕ್ಷರಗಳನ್ನು ಉಳಿಸುತ್ತದೆ; ಸಂಪೂರ್ಣ ಮರೆಮಾಡುವಿಕೆ ಮೌಲ್ಯವನ್ನು ಬದಲಿಸುತ್ತದೆ. ಹಂಚುವ ಮೊದಲು ಡೌನ್‌ಲೋಡ್ ಮಾಡಿದ CSV ಪರಿಶೀಲಿಸಿ.',delete:'ಈ ಪ್ರೋಟೋಟೈಪ್ ಅಳಿಸುವಿಕೆ ವಿನಂತಿಯನ್ನು ದಾಖಲಿಸಿ ಸ್ಥಿತಿಯನ್ನು ಟ್ರ್ಯಾಕ್ ಮಾಡುತ್ತದೆ. ಬಾಹ್ಯ ವ್ಯವಸ್ಥೆಗಳಿಂದ ಡೇಟಾವನ್ನು ಸ್ವಯಂಚಾಲಿತವಾಗಿ ಅಳಿಸುವುದಿಲ್ಲ.',consent:'Consent Management ಉದ್ದೇಶ ಮತ್ತು ಒಪ್ಪಿಗೆಯ ಸ್ಥಿತಿಯನ್ನು ದಾಖಲಿಸುತ್ತದೆ. ಇದು ಕಾನೂನುಬದ್ಧ ಒಪ್ಪಿಗೆಯ ಸಾಕ್ಷಿಯಲ್ಲ.',retention:'Retention Monitor ಪರಿಶೀಲನೆ ಅಥವಾ ಮುಕ್ತಾಯ ದಿನಾಂಕವನ್ನು ಟ್ರ್ಯಾಕ್ ಮಾಡುತ್ತದೆ. ಬಾಹ್ಯ ಸೇವೆಗಳಿಂದ ಡೇಟಾವನ್ನು ಸ್ವಯಂಚಾಲಿತವಾಗಿ ಅಳಿಸುವುದಿಲ್ಲ.',identity:'ಸ್ಕ್ಯಾನರ್ Aadhaar-ಹೋಲುವ ಮತ್ತು PAN-ಹೋಲುವ ಮಾದರಿಗಳನ್ನು ಗುರುತಿಸುತ್ತದೆ; ಅಧಿಕೃತ ಸಂಖ್ಯೆಯನ್ನು ಪರಿಶೀಲಿಸುವುದಿಲ್ಲ.',risk:'ಅಪಾಯ ಎಚ್ಚರಿಕೆಗಳು ಕಾನ್ಫಿಗರ್ ಮಾಡಿದ ನಿಯಮಗಳ ಆಧಾರದಲ್ಲಿವೆ. ಕಂಡುಬಂದ ಮಾಹಿತಿಯನ್ನು ಪರಿಶೀಲಿಸಿ.',pii:'PII ವ್ಯಕ್ತಿಯನ್ನು ಗುರುತಿಸಬಹುದಾದ ಮಾಹಿತಿ. ಈ ಪ್ರೋಟೋಟೈಪ್ ಕೆಲವು ನಿರ್ದಿಷ್ಟ ಮಾದರಿಗಳನ್ನು ಮಾತ್ರ ಹುಡುಕುತ್ತದೆ.',general:'PrivacyGuard ಸ್ಕ್ಯಾನಿಂಗ್, ಅಪಾಯ ಪರಿಶೀಲನೆ ಮತ್ತು ಡೇಟಾ ರಕ್ಷಣೆಗೆ ನಿಯಮಾಧಾರಿತ ವಿದ್ಯಾರ್ಥಿ ಪ್ರೋಟೋಟೈಪ್ ಆಗಿದೆ.'},
    ta:{score:'PrivacyGuard மதிப்பெண் திட்டத்திற்காக உருவாக்கப்பட்ட குறியீடு மட்டுமே. இது அதிகாரப்பூர்வ DPDP சான்றிதழோ சட்ட ஆலோசனையோ அல்ல.',mask:'பகுதி மறைப்பு சில எழுத்துகளை வைத்திருக்கும்; முழு மறைப்பு மதிப்பை மாற்றும். பகிர்வதற்கு முன் பதிவிறக்கிய CSV-ஐ சரிபார்க்கவும்.',delete:'இந்த முன்மாதிரி நீக்கக் கோரிக்கையை பதிவு செய்து கண்காணிக்கும். வெளிப்புற அமைப்புகளிலிருந்து தரவை தானாக நீக்காது.',consent:'Consent Management நோக்கத்தையும் ஒப்புதல் நிலையையும் பதிவு செய்கிறது. இது சட்டப்படி செல்லுபடியாகும் ஒப்புதலுக்கான சான்றல்ல.',retention:'Retention Monitor மதிப்பாய்வு அல்லது காலாவதி தேதியை கண்காணிக்கும். வெளிப்புற சேவைகளிலிருந்து தரவை தானாக நீக்காது.',identity:'ஸ்கேனர் Aadhaar போன்ற மற்றும் PAN போன்ற வடிவங்களை கண்டறியும்; அதிகாரப்பூர்வ எண்ணை சரிபார்க்காது.',risk:'ஆபத்து எச்சரிக்கைகள் அமைக்கப்பட்ட விதிகளின் அடிப்படையில் உருவாகின்றன. கண்டறிதல்களை மதிப்பாய்வு செய்யவும்.',pii:'PII என்பது ஒருவரை அடையாளம் காண உதவும் தகவல். இந்த முன்மாதிரி குறிப்பிட்ட வடிவங்களை மட்டுமே கண்டறியும்.',general:'PrivacyGuard என்பது ஸ்கேன், ஆபத்து மதிப்பீடு மற்றும் தரவு பாதுகாப்புக்கான விதி அடிப்படையிலான மாணவர் முன்மாதிரி.'}
  };
  if(localized[language]?.[topic]) answer=localized[language][topic];
  addAuditLog(req.user.id,null,'PRIVACY_ASSISTANT_USED',req.user.name,{question,language});
  res.json({success:true,answer,mode:'rule-based-guidance',language});
});

app.get('/api/consents', (req,res) => res.json({success:true,records:db.prepare('SELECT * FROM consent_records WHERE user_id = ? ORDER BY id DESC').all(req.user.id)}));
app.post('/api/consents', (req,res) => {
  const subject = String(req.body?.subject_label||'').trim();
  const purpose = String(req.body?.purpose||'').trim();
  const status = req.body?.status;
  const notes = String(req.body?.notes||'').trim();
  if (!subject || !purpose || !['Granted','Withdrawn','Pending'].includes(status)) return res.status(400).json({success:false,error:'Subject, purpose and a valid status are required.'});
  const info = db.prepare('INSERT INTO consent_records (user_id,subject_label,purpose,status,notes) VALUES (?,?,?,?,?)').run(req.user.id,subject,purpose,status,notes);
  addAuditLog(req.user.id,null,'CONSENT_CREATED',req.user.name,{recordId:Number(info.lastInsertRowid),status});
  res.status(201).json({success:true,id:Number(info.lastInsertRowid)});
});
app.patch('/api/consents/:id', (req,res) => {
  const status = req.body?.status;
  if (!['Granted','Withdrawn','Pending'].includes(status)) return res.status(400).json({success:false,error:'Invalid consent status.'});
  const result = db.prepare('UPDATE consent_records SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?').run(status,req.params.id,req.user.id);
  if (!result.changes) return res.status(404).json({success:false,error:'Consent record not found.'});
  addAuditLog(req.user.id,null,'CONSENT_UPDATED',req.user.name,{recordId:Number(req.params.id),status});
  res.json({success:true});
});
app.get('/api/retention', (req,res) => {
  const rows = db.prepare(`SELECT * FROM retention_records WHERE user_id=? ORDER BY retention_until ASC`).all(req.user.id);
  const today = new Date().toISOString().slice(0,10);
  res.json({success:true,records:rows.map(row=>({...row,computedStatus:row.status==='Disposed'?'Disposed':row.retention_until<today?'Expired':row.retention_until===today?'Due today':row.status}))});
});
app.post('/api/retention', (req,res) => {
  const label=String(req.body?.record_label||'').trim(), category=String(req.body?.data_category||'').trim(), until=String(req.body?.retention_until||'').trim();
  if (!label || !category || !/^\d{4}-\d{2}-\d{2}$/.test(until) || Number.isNaN(Date.parse(until))) return res.status(400).json({success:false,error:'Record name, category and a valid retention date are required.'});
  const info=db.prepare('INSERT INTO retention_records (user_id,record_label,data_category,retention_until,notes) VALUES (?,?,?,?,?)').run(req.user.id,label,category,until,String(req.body?.notes||'').trim());
  addAuditLog(req.user.id,null,'RETENTION_CREATED',req.user.name,{recordId:Number(info.lastInsertRowid),retentionUntil:until});
  notifyUser(req.user.id,'Retention record added',`${label} is scheduled for review on ${until}.`,'Retention');
  res.status(201).json({success:true,id:Number(info.lastInsertRowid)});
});
app.patch('/api/retention/:id', (req,res) => {
  const status=req.body?.status;
  if (!['Active','Review','Expired','Disposed'].includes(status)) return res.status(400).json({success:false,error:'Invalid retention status.'});
  const result=db.prepare('UPDATE retention_records SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?').run(status,req.params.id,req.user.id);
  if (!result.changes) return res.status(404).json({success:false,error:'Retention record not found.'});
  addAuditLog(req.user.id,null,'RETENTION_UPDATED',req.user.name,{recordId:Number(req.params.id),status});
  notifyUser(req.user.id,'Retention status updated',`A retention record is now marked ${status}.`,'Retention');
  res.json({success:true});
});


// Profile, account security, notifications, export and administration.
app.put('/api/profile', async (req,res) => {
  const name=String(req.body?.name||'').trim(), email=String(req.body?.email||'').trim().toLowerCase();
  if(name.length<2||name.length>80||!validEmail(email)||email.length>180) return res.status(400).json({success:false,error:'Enter a valid name and email.'});
  const existing=db.prepare('SELECT email FROM users WHERE id=?').get(req.user.id);
  if(existing && existing.email.toLowerCase()!==email) return res.status(400).json({success:false,error:'Changing the account email is disabled in this prototype.'});
  const duplicate=db.prepare('SELECT id FROM users WHERE email=? AND id<>?').get(email,req.user.id);
  if(duplicate) return res.status(409).json({success:false,error:'That email is already used by another account.'});
  db.prepare('UPDATE users SET name=?,email=? WHERE id=?').run(name,email,req.user.id);
  addAuditLog(req.user.id,null,'PROFILE_UPDATED',name,{email});
  res.json({success:true,user:publicUser(db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id))});
});
const avatarUpload = multer({storage:multer.memoryStorage(),limits:{fileSize:2*1024*1024,files:1},fileFilter:(_req,file,cb)=>{if(!['image/png','image/jpeg','image/webp'].includes(file.mimetype)) return cb(new Error('Upload a PNG, JPG or WebP image.'));cb(null,true);}});
app.post('/api/profile/avatar',avatarUpload.single('avatar'),(req,res)=>{
  if(!req.file) return res.status(400).json({success:false,error:'Choose a profile image first.'});
  const b=req.file.buffer;
  const validPng=b.length>8&&b.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
  const validJpeg=b.length>3&&b[0]===0xff&&b[1]===0xd8&&b[2]===0xff;
  const validWebp=b.length>12&&b.toString('ascii',0,4)==='RIFF'&&b.toString('ascii',8,12)==='WEBP';
  if(!validPng&&!validJpeg&&!validWebp) return res.status(400).json({success:false,error:'The uploaded file does not match a supported image format.'});
  const ext={ 'image/png':'.png','image/jpeg':'.jpg','image/webp':'.webp'}[req.file.mimetype];
  const dir=path.join(PUBLIC_DIR,'uploads');fs.mkdirSync(dir,{recursive:true});
  const filename=`avatar-${req.user.id}-${randomUUID()}${ext}`;
  const destination=path.join(dir,filename);fs.writeFileSync(destination,req.file.buffer);
  const old=db.prepare('SELECT avatar_path FROM users WHERE id=?').get(req.user.id)?.avatar_path||'';
  db.prepare('UPDATE users SET avatar_path=? WHERE id=?').run(`/uploads/${filename}`,req.user.id);
  if(old.startsWith('/uploads/avatar-')) { const oldPath=path.join(PUBLIC_DIR,old.replace(/^\/uploads\//,'')); if(oldPath.startsWith(dir)) try{fs.unlinkSync(oldPath);}catch{} }
  addAuditLog(req.user.id,null,'PROFILE_AVATAR_UPDATED',req.user.name,{});
  res.json({success:true,avatarPath:`/uploads/${filename}`});
});
app.delete('/api/profile/avatar',(req,res)=>{
  const old=db.prepare('SELECT avatar_path FROM users WHERE id=?').get(req.user.id)?.avatar_path||'';
  db.prepare("UPDATE users SET avatar_path='' WHERE id=?").run(req.user.id);
  if(old.startsWith('/uploads/avatar-')) { const dir=path.join(PUBLIC_DIR,'uploads'); const oldPath=path.join(PUBLIC_DIR,old.replace(/^\/uploads\//,'')); if(oldPath.startsWith(dir)) try{fs.unlinkSync(oldPath);}catch{} }
  res.json({success:true});
});
app.post('/api/account/password', async (req,res) => {
  const current=String(req.body?.currentPassword||''), next=String(req.body?.newPassword||'');
  const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if(!(await bcrypt.compare(current,user.password_hash))) return res.status(400).json({success:false,error:'Current password is incorrect.'});
  if(next.length<10||next.length>72||!/[A-Za-z]/.test(next)||!/[0-9]/.test(next)) return res.status(400).json({success:false,error:'New password must be 10–72 characters and include letters and numbers.'});
  const hash=await bcrypt.hash(next,12);
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash,req.user.id);
  db.prepare('DELETE FROM sessions WHERE user_id=? AND id<>?').run(req.user.id,req.sessionId);
  addAuditLog(req.user.id,null,'PASSWORD_CHANGED',req.user.name,{});
  res.json({success:true,message:'Password updated. Other sessions were signed out.'});
});
app.delete('/api/account',async(req,res)=>{
  const password=String(req.body?.password||'');
  const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if(!(await bcrypt.compare(password,user.password_hash))) return res.status(400).json({success:false,error:'Password is incorrect.'});
  if(user.avatar_path && user.avatar_path.startsWith('/uploads/avatar-')) { const uploadDir=path.join(PUBLIC_DIR,'uploads'); const avatarFile=path.join(PUBLIC_DIR,user.avatar_path.replace(/^\/uploads\//,'')); if(avatarFile.startsWith(uploadDir)) try{fs.unlinkSync(avatarFile);}catch{} }
  db.prepare('DELETE FROM users WHERE id=?').run(req.user.id);
  clearSessionCookie(res);
  res.json({success:true,message:'Your account and its workspace records were deleted.'});
});
app.get('/api/account/sessions',(req,res)=>{
  const rows=db.prepare('SELECT id,created_at,expires_at FROM sessions WHERE user_id=? ORDER BY created_at DESC').all(req.user.id);
  res.json({success:true,sessions:rows.map(x=>({...x,current:x.id===req.sessionId}))});
});
app.delete('/api/account/sessions/:id',(req,res)=>{
  if(Number(req.params.id)===req.sessionId) return res.status(400).json({success:false,error:'Use Log out to end your current session.'});
  const result=db.prepare('DELETE FROM sessions WHERE id=? AND user_id=?').run(req.params.id,req.user.id);
  res.json({success:true,revoked:!!result.changes});
});
app.get('/api/notifications',(req,res)=>res.json({success:true,notifications:db.prepare('SELECT * FROM user_notifications WHERE user_id=? ORDER BY id DESC LIMIT 100').all(req.user.id)}));
app.patch('/api/notifications/:id/read',(req,res)=>{
  db.prepare('UPDATE user_notifications SET is_read=1 WHERE id=? AND user_id=?').run(req.params.id,req.user.id);
  res.json({success:true});
});
app.get('/api/account/login-activity',(req,res)=>{
  const attempts=db.prepare('SELECT success,created_at FROM login_attempts WHERE user_id=? ORDER BY id DESC LIMIT 20').all(req.user.id);
  res.json({success:true,attempts});
});
app.post('/api/mfa/setup',(req,res)=>{
  const secret=base32Encode(randomBytes(20));
  db.prepare('UPDATE users SET mfa_secret=?,mfa_enabled=0 WHERE id=?').run(secret,req.user.id);
  const label=encodeURIComponent(`PrivacyGuard:${req.user.email}`);
  res.json({success:true,secret,otpauth:`otpauth://totp/${label}?secret=${secret}&issuer=PrivacyGuard&algorithm=SHA1&digits=6&period=30`});
});
app.post('/api/mfa/enable',(req,res)=>{
  const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if(!user.mfa_secret||!verifyTotp(user.mfa_secret,req.body?.code)) return res.status(400).json({success:false,error:'The authenticator code is not valid. Check the device time and try again.'});
  const codes=Array.from({length:8},()=>randomBytes(5).toString('hex').toUpperCase());
  db.prepare('UPDATE users SET mfa_enabled=1,recovery_hashes=? WHERE id=?').run(JSON.stringify(codes.map(sha256)),req.user.id);
  addAuditLog(req.user.id,null,'MFA_ENABLED',req.user.name,{});
  res.json({success:true,recoveryCodes:codes});
});
app.post('/api/mfa/disable',async (req,res)=>{
  const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if(!(await bcrypt.compare(String(req.body?.password||''),user.password_hash))) return res.status(400).json({success:false,error:'Password is incorrect.'});
  db.prepare('UPDATE users SET mfa_enabled=0,mfa_secret=NULL,recovery_hashes="[]" WHERE id=?').run(req.user.id);
  addAuditLog(req.user.id,null,'MFA_DISABLED',req.user.name,{});
  res.json({success:true});
});
app.get('/api/admin/overview',requireAdmin,(req,res)=>{
  res.json({success:true,stats:{users:db.prepare('SELECT COUNT(*) n FROM users').get().n,scans:db.prepare('SELECT COUNT(*) n FROM scans').get().n,alerts:db.prepare('SELECT COUNT(*) n FROM alerts').get().n,requests:db.prepare('SELECT COUNT(*) n FROM deletion_requests').get().n}});
});
app.get('/api/admin/users',requireAdmin,(req,res)=>{
  res.json({success:true,users:db.prepare('SELECT id,name,email,role,created_at,mfa_enabled FROM users ORDER BY id').all()});
});
app.patch('/api/admin/users/:id/role',requireAdmin,(req,res)=>{
  const role=req.body?.role;
  if(!['admin','user'].includes(role)) return res.status(400).json({success:false,error:'Invalid role.'});
  if(Number(req.params.id)===req.user.id) return res.status(400).json({success:false,error:'You cannot change your own role.'});
  const changed=db.prepare('UPDATE users SET role=? WHERE id=?').run(role,req.params.id);
  if(!changed.changes) return res.status(404).json({success:false,error:'User not found.'});
  addAuditLog(req.user.id,null,'USER_ROLE_CHANGED',req.user.name,{targetUser:Number(req.params.id),role});
  res.json({success:true});
});
app.get('/api/exports/:kind',(req,res)=>{
  const kind=req.params.kind;
  const allowed={
    scans:db.prepare('SELECT id,file_name,total_records,total_findings,risk_score,risk_level,scan_status,compliance_score,created_at FROM scans WHERE user_id=? ORDER BY id DESC').all(req.user.id),
    alerts:db.prepare('SELECT title,message,severity,is_read,created_at FROM alerts WHERE user_id=? ORDER BY id DESC').all(req.user.id),
    audit:db.prepare('SELECT action,actor,details,created_at FROM audit_logs WHERE user_id=? ORDER BY id DESC').all(req.user.id),
    requests:db.prepare('SELECT request_id,requester_name,requester_email,request_type,status,description,created_at,updated_at FROM deletion_requests WHERE user_id=? ORDER BY id DESC').all(req.user.id),
    consent:db.prepare('SELECT subject_label,purpose,status,recorded_at,updated_at FROM consent_records WHERE user_id=? ORDER BY id DESC').all(req.user.id),
    retention:db.prepare('SELECT record_label,data_category,retention_until,status,created_at FROM retention_records WHERE user_id=? ORDER BY id DESC').all(req.user.id),
    incidents:db.prepare('SELECT title,severity,status,description,created_at,updated_at FROM incidents WHERE user_id=? ORDER BY id DESC').all(req.user.id)
  };
  if(!allowed[kind]) return res.status(400).json({success:false,error:'Unknown export type.'});
  const rows=allowed[kind]; const keys=rows.length?Object.keys(rows[0]):['message'];
  if(req.query.format==='pdf'){
    res.setHeader('Content-Type','application/pdf');
    res.setHeader('Content-Disposition',`attachment; filename="privacyguard-${kind}.pdf"`);
    const doc=new PDFDocument({margin:42,size:'A4'});doc.pipe(res);
    const logoPath=path.join(PUBLIC_DIR,'assets','privacyguard-guardian-shield.png');if(fs.existsSync(logoPath))doc.image(logoPath,42,34,{width:42});
    doc.fontSize(19).text(`PrivacyGuard ${kind.toUpperCase()} export`,92,45,{color:'#4F46E5'});
    doc.moveDown(.4).fontSize(9).fillColor('#555').text(`Generated ${new Date().toLocaleString('en-IN')} · Account-scoped export`);
    doc.moveDown();
    rows.forEach((row,index)=>{
      const summary=keys.map(key=>`${key}: ${String(row[key]??'')}`).join('   |   ');
      doc.fontSize(8).fillColor('#222').text(`${index+1}. ${summary}`,{width:510});
      doc.moveDown(.35);
      if(doc.y>740) doc.addPage();
    });
    if(!rows.length) doc.fontSize(10).text('No records available for this export.');
    doc.end();return;
  }
  const safeCell=value=>{let v=String(value??'');if(/^[=+@\\-]/.test(v))v="'"+v;return `"${v.replace(/"/g,'""')}"`;};
  const csv=[keys.join(','),...rows.map(row=>keys.map(key=>safeCell(row[key])).join(','))].join('\\r\\n');
  res.setHeader('Content-Type','text/csv; charset=utf-8');res.setHeader('Content-Disposition',`attachment; filename="privacyguard-${kind}.csv"`);res.send(csv);
});


app.get('/api/incidents',(req,res)=>res.json({success:true,incidents:db.prepare('SELECT * FROM incidents WHERE user_id=? ORDER BY id DESC').all(req.user.id)}));
app.post('/api/incidents',(req,res)=>{
  const title=String(req.body?.title||'').trim(),description=String(req.body?.description||'').trim(),severity=String(req.body?.severity||'Medium');
  if(title.length<3||title.length>120||!['Low','Medium','High','Critical'].includes(severity)) return res.status(400).json({success:false,error:'Enter a valid incident title and severity.'});
  const info=db.prepare('INSERT INTO incidents(user_id,title,severity,description,source_scan_id) VALUES(?,?,?,?,?)').run(req.user.id,title,severity,description,req.body?.scanId||null);
  notifyUser(req.user.id,'Incident created',`${title} · ${severity} severity`,'Incident');addAuditLog(req.user.id,null,'INCIDENT_CREATED',req.user.name,{title,severity});
  res.status(201).json({success:true,incident:db.prepare('SELECT * FROM incidents WHERE id=?').get(info.lastInsertRowid)});
});
app.patch('/api/incidents/:id',(req,res)=>{
  const status=String(req.body?.status||'');
  if(!['Open','Investigating','Contained','Resolved'].includes(status)) return res.status(400).json({success:false,error:'Choose a valid incident status.'});
  const info=db.prepare('UPDATE incidents SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?').run(status,req.params.id,req.user.id);
  if(!info.changes) return res.status(404).json({success:false,error:'Incident not found.'});
  addAuditLog(req.user.id,null,'INCIDENT_STATUS_UPDATED',req.user.name,{id:req.params.id,status});
  res.json({success:true});
});



// PrivacyGuard 4.0: DSPM inventory + verified DSR orchestration (synthetic demo connectors).
const demoSubjects = [
  {key:'CUST-1001',name:'Asha Rao',email:'asha.rao@example.test',phone:'+91 9876543210',pan:'ABCDE1234F',notes:'Customer support profile'},
  {key:'CUST-1002',name:'Rohan Mehta',email:'rohan.mehta@example.test',phone:'+91 9123456780',pan:'FGHIJ5678K',notes:'Billing profile'},
  {key:'CUST-1003',name:'Mira Shah',email:'mira.shah@example.test',phone:'+91 9988776655',pan:'LMNOP4321Q',notes:'Account activity record'}
];
function ensureDemoSources(userId) {
  const sources = [
    ['PrivacyGuard SQLite Workspace','SQLite Workspace','live-local'],
    ['PostgreSQL Customer DB','PostgreSQL','demo'],
    ['Amazon S3 Customer Exports','Amazon S3','demo'],
    ['Snowflake Analytics','Snowflake','demo'],
    ['Application Logs','Application Logs','demo']
  ];
  const insert = db.prepare('INSERT OR IGNORE INTO data_sources (user_id,source_name,source_type,connection_mode,status,config_json) VALUES (?,?,?,?,?,?)');
  for (const [name,type,mode] of sources) insert.run(userId,name,type,mode,'Connected',JSON.stringify({readOnly:true,synthetic:true,mode}));
}
function classifyDemoRecord(subject, sourceType) {
  const description = `${subject.name} ${subject.email} ${subject.phone} ${subject.pan} ${subject.notes}`;
  const ml = classifyText(description);
  const categories = ['Person Name','Email Address'];
  if (subject.phone) categories.push('Phone Number');
  if (subject.pan) categories.push('PAN-like ID');
  const confidence = Math.max(0.82, Math.min(0.99, ml.confidence));
  return {categories,confidence,method:'Pattern detection + Multinomial Naive Bayes context classification',model:ml.model,topContextClass:ml.label,modelConfidence:ml.confidence,sourceType};
}
app.get('/api/dspm/summary',(req,res)=>{
  ensureDemoSources(req.user.id);
  const sources=db.prepare('SELECT * FROM data_sources WHERE user_id=? ORDER BY id').all(req.user.id);
  const records=db.prepare('SELECT * FROM discovered_records WHERE user_id=?').all(req.user.id);
  res.json({success:true,sourceCount:sources.length,recordCount:records.length,piiCount:records.filter(r=>!r.deleted_at).length,highCount:records.filter(r=>!r.deleted_at&&['High','Critical'].includes(r.risk_level)).length});
});
app.get('/api/dspm/sources',(req,res)=>{
  ensureDemoSources(req.user.id);
  res.json({success:true,sources:db.prepare('SELECT * FROM data_sources WHERE user_id=? ORDER BY id').all(req.user.id).map(x=>({...x,config: safeJson(x.config_json),config_json:undefined}))});
});
app.post('/api/dspm/connect',(req,res)=>{
  const type=String(req.body?.type||'');
  const allowed=['PostgreSQL','Amazon S3','Snowflake','Application Logs'];
  if(!allowed.includes(type)) return res.status(400).json({success:false,error:'Unsupported demo connector.'});
  ensureDemoSources(req.user.id);
  addAuditLog(req.user.id,null,'DSPM_DEMO_CONNECTOR_READY',req.user.name,{type,mode:'synthetic demo'});
  res.json({success:true,message:`${type} demo connector is ready.`,mode:'synthetic demo'});
});
app.post('/api/dspm/discover',(req,res)=>{
  ensureDemoSources(req.user.id);
  const sources=db.prepare('SELECT * FROM data_sources WHERE user_id=?').all(req.user.id);
  const insert=db.prepare(`INSERT INTO discovered_records (user_id,source_id,record_key,subject_name,subject_email,data_json,pii_types_json,risk_level,deleted_at)
    VALUES (?,?,?,?,?,?,?,?,NULL) ON CONFLICT(source_id,record_key) DO UPDATE SET data_json=excluded.data_json,pii_types_json=excluded.pii_types_json,risk_level=excluded.risk_level,deleted_at=NULL`);
  let discovered=0;
  const tx=db.transaction(()=>{
    for(const source of sources){
      for(const subject of demoSubjects){
        const erased=db.prepare('SELECT id FROM erased_subject_tombstones WHERE user_id=? AND subject_hash=?').get(req.user.id,sha256(subject.email.toLowerCase()));
        if(erased) continue;
        const classification=classifyDemoRecord(subject,source.source_type);
        const level=subject.pan?'Critical':'High';
        insert.run(req.user.id,source.id,`${source.source_type}-${subject.key}`,subject.name,subject.email,JSON.stringify({...subject,notes:subject.notes}),JSON.stringify(classification),level);
        discovered++;
      }
    }
  }); tx();
  addAuditLog(req.user.id,null,'DSPM_DISCOVERY_COMPLETED',req.user.name,{sources:sources.length,records:discovered,synthetic:true});
  res.json({success:true,sources:sources.length,records:discovered,message:'Discovery completed across synthetic demo sources.'});
});
app.get('/api/dspm/inventory',(req,res)=>{
  const rows=db.prepare(`SELECT r.*,s.source_name,s.source_type FROM discovered_records r JOIN data_sources s ON s.id=r.source_id WHERE r.user_id=? ORDER BY r.deleted_at IS NOT NULL,r.id DESC`).all(req.user.id);
  res.json({success:true,records:rows.map(r=>({...r,data:safeJson(r.data_json),classification:safeJson(r.pii_types_json),data_json:undefined,pii_types_json:undefined}))});
});
app.post('/api/dsr/jobs',(req,res)=>{
  const name=String(req.body?.name||'').trim(), email=String(req.body?.email||'').trim().toLowerCase();
  const type=String(req.body?.type||'Erasure');
  if(!name||!validEmail(email)||!req.body?.verified) return res.status(400).json({success:false,error:'Name, valid email and demo verification confirmation are required.'});
  if(!['Erasure','Access','Correction'].includes(type)) return res.status(400).json({success:false,error:'Unsupported request type.'});
  const matches=db.prepare('SELECT COUNT(*) AS n FROM discovered_records WHERE user_id=? AND lower(subject_email)=? AND deleted_at IS NULL').get(req.user.id,email).n;
  if(!matches) return res.status(404).json({success:false,error:'No active discovered records match this email. Run DSPM discovery first and use a synthetic demo subject.'});
  const requestId=`DSR-${randomUUID()}`;
  const status=type==='Erasure'?'Ready for execution':'Ready for review';
  const tx=db.transaction(()=>{
    db.prepare(`INSERT INTO dsr_jobs (user_id,request_id,subject_email,request_type,verification_status,workflow_status)
      VALUES (?,?,?,?,?,?)`).run(req.user.id,requestId,email,type,'Verified (operator attestation)',status);
    // Parent first, then its FK-constrained event, in one atomic transaction.
    addDsrAuditEvent(req.user.id,requestId,'DSR_VERIFIED',req.user.name,{subjectLookupHash:sha256(email).slice(0,16),type,verification:'in-app demo confirmation'});
  });
  tx();
  res.status(201).json({success:true,requestId,status,matches});
});
app.get('/api/dsr/jobs',(req,res)=>{
  const jobs=db.prepare('SELECT * FROM dsr_jobs WHERE user_id=? ORDER BY id DESC').all(req.user.id);
  res.json({success:true,jobs:jobs.map(j=>({...j,result:safeJson(j.result_json),result_json:undefined}))});
});
app.get('/api/dsr/jobs/:id/events',(req,res)=>{
  const job=db.prepare('SELECT id FROM dsr_jobs WHERE request_id=? AND user_id=?').get(req.params.id,req.user.id);
  if(!job) return res.status(404).json({success:false,error:'DSR job not found.'});
  const events=db.prepare('SELECT id,request_id,action,actor,details,created_at FROM dsr_audit_events WHERE request_id=? AND user_id=? ORDER BY id').all(req.params.id,req.user.id);
  res.json({success:true,events:events.map(e=>({...e,details:safeJson(e.details)}))});
});
app.post('/api/dsr/jobs/:id/execute',(req,res)=>{
  const initial=db.prepare('SELECT * FROM dsr_jobs WHERE request_id=? AND user_id=?').get(req.params.id,req.user.id);
  if(!initial) return res.status(404).json({success:false,error:'DSR job not found.'});
  if(initial.workflow_status==='Completed') return res.status(409).json({success:false,error:'This DSR job has already been executed.'});
  if(initial.request_type!=='Erasure') return res.status(400).json({success:false,error:'The automated demo execution currently supports erasure requests. Access and correction requests remain tracked for review.'});
  const now=new Date().toISOString();
  const tx=db.transaction(()=>{
    const job=db.prepare('SELECT * FROM dsr_jobs WHERE request_id=? AND user_id=?').get(req.params.id,req.user.id);
    if(!job) throw new Error('DSR job not found.');
    if(job.workflow_status==='Completed') throw new Error('This DSR job has already been executed.');
    if(job.request_type!=='Erasure') throw new Error('Only erasure requests can be executed.');
    const matchedEmail=job.subject_email.toLowerCase();
    const targets=db.prepare(`SELECT r.id,r.source_id,s.source_name FROM discovered_records r JOIN data_sources s ON s.id=r.source_id WHERE r.user_id=? AND lower(r.subject_email)=? AND r.deleted_at IS NULL`).all(req.user.id,matchedEmail);
    if(!targets.length) throw new Error('No active matching records remain.');
    db.prepare('INSERT OR IGNORE INTO erased_subject_tombstones (user_id,subject_hash,erased_at) VALUES (?,?,?)').run(req.user.id,sha256(matchedEmail),now);
    for(const target of targets) {
      db.prepare(`UPDATE discovered_records SET record_key='ERASED-'||id,subject_name='[ERASED]',subject_email='erased-'||id||'@redacted.invalid',data_json='{}',pii_types_json='[]',deleted_at=? WHERE id=? AND user_id=?`).run(now,target.id,req.user.id);
    }
    const remaining=db.prepare('SELECT COUNT(*) AS n FROM discovered_records WHERE user_id=? AND lower(subject_email)=? AND deleted_at IS NULL').get(req.user.id,matchedEmail).n;
    const result={sources:[...new Set(targets.map(t=>t.source_name))],recordsIdentified:targets.length,recordsErased:targets.length,remainingMatchingRecords:remaining,verification:remaining===0?'Passed':'Failed',executedAt:now,scope:'Synthetic PrivacyGuard demo data only',erasureMethod:'PII fields hard-cleared and replaced with non-identifying tombstone values'};
    const cert=`PG-CERT-${randomUUID().slice(0,8).toUpperCase()}`;
    db.prepare(`UPDATE dsr_jobs SET subject_email=?,workflow_status=?,result_json=?,certificate_code=?,completed_at=? WHERE id=?`).run(`erased-${sha256(matchedEmail).slice(0,12)}@redacted.invalid`,remaining===0?'Completed':'Verification failed',JSON.stringify(result),cert,now,job.id);
    if (job.legacy_request_id && remaining===0) {
      db.prepare('UPDATE deletion_requests SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?').run('Completed',job.legacy_request_id,req.user.id);
      addAuditLog(req.user.id, null, 'REQUEST_DELETION_VERIFIED', req.user.name, `Linked request ${job.legacy_request_id} completed after DSR post-deletion verification passed.`);
    }
    addDsrAuditEvent(req.user.id,job.request_id,'DSR_DELETION_EXECUTED',req.user.name,{...result,certificateCode:cert});
    return job.id;
  });
  let jobId;
  try { jobId=tx.immediate(); }
  catch(error) {
    const message=error.message||'DSR execution failed.';
    const status=message.includes('not found')?404:message.includes('already')?409:message.includes('Only erasure')||message.includes('No active')?400:500;
    return res.status(status).json({success:false,error:status===500?'DSR execution failed; no changes were committed.':message});
  }
  const updated=db.prepare('SELECT * FROM dsr_jobs WHERE id=?').get(jobId);
  res.json({success:true,job:{...updated,result:safeJson(updated.result_json),result_json:undefined}});
});
app.get('/api/dsr/jobs/:id/certificate',(req,res)=>{
  const job=db.prepare('SELECT * FROM dsr_jobs WHERE request_id=? AND user_id=?').get(req.params.id,req.user.id);
  if(!job) return res.status(404).json({success:false,error:'DSR job not found.'});
  if(job.workflow_status!=='Completed'||!job.certificate_code) return res.status(409).json({success:false,error:'A certificate is available only after successful deletion verification.'});
  res.json({success:true,certificate:{certificateCode:job.certificate_code,requestId:job.request_id,subjectEmail:job.subject_email,requestType:job.request_type,verificationStatus:job.verification_status,workflowStatus:job.workflow_status,result:safeJson(job.result_json),issuedAt:job.completed_at,issuer:'PrivacyGuard Student Prototype',disclaimer:'This certificate records a synthetic demo workflow. It is not a legal compliance certificate.'}});
});


app.get('/api/dsr/jobs/:id/certificate.pdf',(req,res)=>{
  const job=db.prepare('SELECT * FROM dsr_jobs WHERE request_id=? AND user_id=?').get(req.params.id,req.user.id);
  if(!job) return res.status(404).json({success:false,error:'DSR job not found.'});
  if(job.workflow_status!=='Completed'||!job.certificate_code) return res.status(409).json({success:false,error:'Certificate is available only after verified erasure.'});
  const result=safeJson(job.result_json);
  res.setHeader('Content-Type','application/pdf');
  res.setHeader('Content-Disposition',`attachment; filename="${job.certificate_code}.pdf"`);
  const doc=new PDFDocument({size:'A4',margin:52}); doc.pipe(res);
  doc.fontSize(20).text('PRIVACYGUARD', {align:'center'}).moveDown(.3);
  doc.fontSize(15).text('DSR EXECUTION EVIDENCE CERTIFICATE',{align:'center'}).moveDown();
  doc.fontSize(10).fillColor('#444').text('Technical record of a synthetic demonstration workflow. Not a legal compliance certificate.',{align:'center'}).moveDown(2);
  doc.fillColor('#111').fontSize(11);
  const fields=[
    ['Certificate ID',job.certificate_code],['Request ID',job.request_id],['Request type',job.request_type],
    ['Subject reference','Redacted after erasure'],['Verification status',job.verification_status],
    ['Workflow status',job.workflow_status],['Sources processed',(result.sources||[]).join(', ')],
    ['Records identified',String(result.recordsIdentified??0)],['Records erased',String(result.recordsErased??0)],
    ['Remaining matching records',String(result.remainingMatchingRecords??'Unknown')],['Post-erasure verification',result.verification||'Unknown'],
    ['Execution time',result.executedAt||job.completed_at],['Erasure method',result.erasureMethod||'Not recorded']
  ];
  for(const [k,v] of fields){doc.font('Helvetica-Bold').text(k,{continued:true});doc.font('Helvetica').text(`: ${v}`);doc.moveDown(.45);}
  doc.moveDown().fontSize(9).fillColor('#666').text('Scope: synthetic records stored in the PrivacyGuard demo workspace only. This document does not certify GDPR or DPDP Act compliance and does not represent deletion from external production systems.');
  doc.end();
});
app.get('/api/dspm/model-info',(req,res)=>res.json({success:true,model:modelInfo}));

// Keep the not-found handler after every API route so valid endpoints remain reachable.
app.use((req,res,next) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({success:false,error:'API route not found.'});
  if (req.method === 'GET') return res.sendFile(path.join(PUBLIC_DIR,'index.html'));
  next();
});

app.use((error,_req,res,_next) => {
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') return res.status(413).json({success:false,error:'File is too large. Maximum size is 5 MB.'});
  res.status(400).json({success:false,error:error.message||'Request could not be processed.'});
});

app.listen(PORT,() => {
  console.log(`PrivacyGuard 4.1 is running at http://localhost:${PORT}`);
  console.log(`Database: ${process.env.DATABASE_PATH || path.join(__dirname,'data','privacyguard.db')}`);
});
