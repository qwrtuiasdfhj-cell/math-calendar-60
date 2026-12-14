/**
 * ====================================================================
 * Math 60-Day — Google Apps Script Web App (เวอร์ชัน 2.1)
 * ====================================================================
 * จุดสำคัญด้านความปลอดภัย:
 *  - ไม่เก็บรหัสผ่านแบบข้อความธรรมดา (plaintext) ลง Google Sheets
 *  - เก็บเฉพาะ "salted hash" รูปแบบ sha256$รอบ$salt$hash (ถอดกลับไม่ได้)
 *  - ตรวจสอบรหัสผ่านที่ฝั่งเซิร์ฟเวอร์เท่านั้น ฝั่งเบราว์เซอร์ไม่เคยได้รับ hash
 *  - จำกัดจำนวนครั้งที่ล็อกอินผิด (กันการเดารหัสผ่าน)
 *  - รองรับการอัปเกรดบัญชีเก่าที่เป็น plaintext ให้เป็น hash อัตโนมัติเมื่อล็อกอิน
 *
 * สิ่งที่เพิ่มในเวอร์ชัน 2.1:
 *  - สมัคร/ล็อกอินสำเร็จจะได้ "token" กลับไป (อายุ 30 วัน เซ็นด้วย HMAC-SHA256)
 *  - คำสั่ง report_progress และ login ต้องแนบ token ทุกครั้ง และระบบจะใช้
 *    ชื่อ/อีเมลจาก token เท่านั้น จึงส่งรายงานแทนคนอื่นไม่ได้
 *  - กัน formula injection ในช่องอีเมลด้วย (เดิมกันไว้ทุกช่องยกเว้นอีเมล)
 *  - ไม่ส่ง action มา = error (เดิมจะบันทึกรายงานให้อัตโนมัติ)
 *  - จำกัดค่าตัวเลขในรายงาน (0–60 วัน, 0–100%)
 *  - กรณีไม่พบอีเมล ใช้เวลาตอบใกล้เคียงกับกรณีรหัสผิด (เดาอีเมลจากเวลาไม่ได้)
 *  - ฟังก์ชันที่เรียกจากหน้า editor ไม่ error ตอนแสดงข้อความแจ้งเตือนแล้ว
 *
 * วิธีติดตั้ง / อัปเดต:
 *  1) วางโค้ดนี้แทนของเดิมทั้งหมดในไฟล์ Code.gs แล้วกดบันทึก (Ctrl+S)
 *  2) ถ้าเคย Deploy แล้ว: Deploy > Manage deployments > ไอคอนดินสอ
 *       > Version: New version > Deploy   (ใช้ URL /exec เดิมต่อได้เลย)
 *     ถ้ายังไม่เคย: Deploy > New deployment > Web app
 *       - Execute as: Me
 *       - Who has access: Anyone
 *  3) ถ้าชีตเดิมเคยเก็บรหัสผ่านแบบ plaintext: เปิด Google Sheets
 *       > เมนู "ความปลอดภัย" > "แปลงรหัสผ่านเดิมเป็น Hash"
 *  4) หน้าเว็บต้องเก็บ token ที่ได้ตอนสมัคร/ล็อกอิน แล้วแนบไปกับ
 *     report_progress และ login ทุกครั้ง (ดูไฟล์ frontend-token-patch.js)
 * ====================================================================
 */

var API_VERSION = '2.1.0';

var USERS_SHEET = 'Users';
var LOGINS_SHEET = 'Logins';
var REPORTS_SHEET = 'Progress_Reports';
var ATTEMPTS_SHEET = 'Auth_Attempts';

var USERS_HEADERS = [
  'Timestamp', 'Full Name', 'Email', 'Password Hash',
  'Grade/School', 'Target Goal', 'Last Updated'
];

/** จำนวนรอบการ hash (ยิ่งมากยิ่งปลอดภัยแต่ยิ่งช้า) */
var PASSWORD_ITERATIONS = 1000;
var MIN_PASSWORD_LENGTH = 8;
var MAX_PASSWORD_LENGTH = 128;

var MAX_FAILED_ATTEMPTS = 5;
var ATTEMPT_WINDOW_MINUTES = 15;

/** อายุของ token หลังล็อกอิน (วัน) */
var SESSION_DAYS = 30;
/** ชื่อคีย์ใน Script Properties ที่เก็บกุญแจลับสำหรับเซ็น token (สร้างให้อัตโนมัติ) */
var SESSION_SECRET_KEY = 'SESSION_SECRET';

/** จำนวนวันทั้งหมดของแผน ใช้จำกัดค่าที่ส่งมาในรายงาน */
var TOTAL_DAYS = 60;

/* ------------------------------------------------------------------ *
 * Web app entry points
 * ------------------------------------------------------------------ */

function doGet(e) {
  try {
    var ss = SpreadsheetApp.getActiveSpreadsheet();
    var action = (e && e.parameter && e.parameter.action) ? String(e.parameter.action) : 'ping';

    if (action !== 'ping') {
      // ห้ามส่งรหัสผ่านมากับ URL (จะติดอยู่ใน log) — บังคับใช้ POST เท่านั้น
      return json_({
        status: 'error',
        code: 'METHOD_NOT_ALLOWED',
        message: 'กรุณาใช้ POST สำหรับการเข้าสู่ระบบ/สมัครสมาชิก'
      });
    }

    return json_({
      status: 'success',
      action: 'ping',
      apiVersion: API_VERSION,
      message: 'เชื่อมต่อ Google Sheets สำเร็จเรียบร้อยแล้ว!',
      spreadsheetName: ss.getName(),
      passwordStorage: 'salted-hash',
      timestamp: new Date()
    });
  } catch (error) {
    return json_({ status: 'error', message: 'เกิดข้อผิดพลาดภายในระบบ' });
  }
}

function doPost(e) {
  try {
    var data = parseBody_(e);
    // ไม่มี action = ไม่รู้ว่าจะให้ทำอะไร → ตอบ error (ไม่เดาว่าเป็นการส่งรายงาน)
    var action = String(data.action || '');
    var ss = SpreadsheetApp.getActiveSpreadsheet();

    switch (action) {
      case 'register':
        return json_(registerUser_(ss, data));

      case 'login_auth':
        return json_(authenticateUser_(ss, data));

      case 'login':
        // บันทึกการเข้าใช้งาน (เช่น ตอนเลือกแผน) — ต้องมี token ที่ถูกต้อง
        return json_(withSession_(data, function (session) {
          logLogin_(ss, {
            name: session.name,
            email: session.email,
            plan: data.plan,
            userAgent: data.userAgent
          });
          return { status: 'success' };
        }));

      case 'report_progress':
        // ส่งรายงานความคืบหน้า — ต้องมี token และใช้ชื่อ/อีเมลจาก token เท่านั้น
        return json_(withSession_(data, function (session) {
          saveReport_(ss, session, data);
          return { status: 'success' };
        }));

      case 'ping':
        return doGet(e);

      default:
        return json_(error_('UNKNOWN_ACTION', 'ไม่รู้จักคำสั่งนี้'));
    }
  } catch (error) {
    // ไม่ส่งรายละเอียดข้อผิดพลาดภายในออกไปยัง client
    return json_({ status: 'error', message: 'เกิดข้อผิดพลาดภายในระบบ' });
  }
}

/* ------------------------------------------------------------------ *
 * Authentication
 * ------------------------------------------------------------------ */

function registerUser_(ss, data) {
  var name = String(data.name || '').trim();
  var email = normalizeEmail_(data.email);
  var password = String(data.password || '');
  var grade = String(data.grade || '').trim();
  var target = String(data.target || '').trim();

  if (!name) {
    return error_('NAME_REQUIRED', 'กรุณากรอกชื่อ-นามสกุล');
  }
  if (!isValidEmail_(email)) {
    return error_('INVALID_EMAIL', 'รูปแบบอีเมลไม่ถูกต้อง');
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    return error_('WEAK_PASSWORD', 'รหัสผ่านต้องมีความยาวอย่างน้อย ' + MIN_PASSWORD_LENGTH + ' ตัวอักษร');
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    return error_('WEAK_PASSWORD', 'รหัสผ่านยาวเกินกำหนด');
  }

  var sheet = getUsersSheet_(ss);
  var lock = LockService.getScriptLock();
  try {
    lock.waitLock(30000);
  } catch (lockError) {
    return error_('BUSY', 'ระบบกำลังทำงาน กรุณาลองใหม่อีกครั้ง');
  }

  try {
    var values = sheet.getLastRow() > 1 ? sheet.getDataRange().getValues() : [];
    for (var i = 1; i < values.length; i++) {
      if (normalizeEmail_(values[i][2]) === email) {
        return error_('EMAIL_EXISTS', 'อีเมลนี้ถูกใช้งานแล้ว');
      }
    }

    // เก็บเฉพาะ hash — ไม่มีรหัสผ่านจริงลงในชีต
    sheet.appendRow([
      new Date(),
      sanitizeCell_(name, '-'),
      sanitizeCell_(email, '-'),
      createPasswordHash_(password),
      sanitizeCell_(grade, '-'),
      sanitizeCell_(target, '-'),
      new Date()
    ]);
  } finally {
    lock.releaseLock();
  }

  return {
    status: 'success',
    apiVersion: API_VERSION,
    token: createSessionToken_(email, name),
    user: {
      name: name,
      email: email,
      grade: grade || 'ผู้เรียนทั่วไป',
      target: target || 'เรียนครบ 60 วัน'
    }
  };
}

function authenticateUser_(ss, data) {
  var email = normalizeEmail_(data.email);
  var password = String(data.password || '');
  var genericError = error_('INVALID_CREDENTIALS', 'อีเมลหรือรหัสผ่านไม่ถูกต้อง');

  if (!isValidEmail_(email) || !password || password.length > MAX_PASSWORD_LENGTH) {
    return genericError;
  }

  if (isRateLimited_(ss, email)) {
    return error_('TOO_MANY_ATTEMPTS', 'พยายามเข้าสู่ระบบหลายครั้งเกินไป กรุณารอ ' + ATTEMPT_WINDOW_MINUTES + ' นาที');
  }

  var sheet = getUsersSheet_(ss);
  var values = sheet.getLastRow() > 1 ? sheet.getDataRange().getValues() : [];
  var rowNumber = -1;
  var row = null;

  for (var i = 1; i < values.length; i++) {
    if (normalizeEmail_(values[i][2]) === email) {
      rowNumber = i + 1;
      row = values[i];
      break;
    }
  }

  if (!row) {
    // คำนวณ hash ทิ้งไว้ ให้เวลาตอบใกล้เคียงกับกรณีมีบัญชีแต่รหัสผิด
    hashPassword_(password, Utilities.base64Encode('math60-dummy-salt'), PASSWORD_ITERATIONS);
    recordAttempt_(ss, email, false);
    return genericError;
  }

  var result = verifyPassword_(password, row[3]);
  if (!result.ok) {
    recordAttempt_(ss, email, false);
    return genericError;
  }

  // บัญชีเก่าที่เคยเก็บ plaintext: อัปเกรดเป็น hash ทันทีหลังล็อกอินสำเร็จ
  if (result.legacy) {
    sheet.getRange(rowNumber, 4).setValue(createPasswordHash_(password));
    sheet.getRange(rowNumber, 7).setValue(new Date());
  }

  recordAttempt_(ss, email, true);
  logLogin_(ss, { name: row[1], email: email, plan: data.plan, userAgent: data.userAgent });

  return {
    status: 'success',
    apiVersion: API_VERSION,
    token: createSessionToken_(email, row[1]),
    user: {
      name: row[1],
      email: row[2],
      grade: row[4],
      target: row[5]
    }
  };
}

/* ------------------------------------------------------------------ *
 * Session token (เซ็นด้วย HMAC ไม่ต้องเก็บลงชีต)
 * รูปแบบ: <ข้อมูล base64>.<ลายเซ็น base64>
 * ข้อมูลข้างในคือ { e: อีเมล, n: ชื่อ, x: เวลาหมดอายุ }
 * ใครแก้ข้อมูลใน token ลายเซ็นจะไม่ตรง ระบบจะปฏิเสธทันที
 * ------------------------------------------------------------------ */

function withSession_(data, handler) {
  var session = verifySessionToken_(data.token);
  if (!session) {
    return error_('UNAUTHORIZED', 'เซสชันหมดอายุหรือไม่ถูกต้อง กรุณาเข้าสู่ระบบใหม่');
  }
  return handler(session);
}

function createSessionToken_(email, name) {
  var payload = JSON.stringify({
    e: normalizeEmail_(email),
    n: String(name || ''),
    x: Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000
  });
  var body = Utilities.base64EncodeWebSafe(payload, Utilities.Charset.UTF_8);
  return body + '.' + sign_(body);
}

function verifySessionToken_(token) {
  token = String(token || '');
  var dot = token.indexOf('.');
  if (dot <= 0 || dot === token.length - 1) return null;

  var body = token.slice(0, dot);
  var signature = token.slice(dot + 1);
  if (!safeEquals_(sign_(body), signature)) return null;

  try {
    var json = Utilities.newBlob(Utilities.base64DecodeWebSafe(body)).getDataAsString('UTF-8');
    var payload = JSON.parse(json);
    if (!payload || !payload.e || !(Number(payload.x) > Date.now())) return null;
    return { email: normalizeEmail_(payload.e), name: String(payload.n || '') };
  } catch (err) {
    return null;
  }
}

function sign_(text) {
  return Utilities.base64EncodeWebSafe(
    Utilities.computeHmacSha256Signature(text, getSessionSecret_())
  );
}

function getSessionSecret_() {
  var props = PropertiesService.getScriptProperties();
  var secret = props.getProperty(SESSION_SECRET_KEY);
  if (!secret) {
    secret = Utilities.getUuid() + Utilities.getUuid() + Utilities.getUuid();
    props.setProperty(SESSION_SECRET_KEY, secret);
  }
  return secret;
}

/**
 * บังคับให้ทุกคนออกจากระบบ (เช่น สงสัยว่า token หลุด)
 * เรียกจากเมนู "ความปลอดภัย" ใน Google Sheets หรือรันจาก editor ก็ได้
 */
function resetAllSessions() {
  PropertiesService.getScriptProperties().deleteProperty(SESSION_SECRET_KEY);
  notify_('ล้างเซสชันทั้งหมดแล้ว ผู้ใช้ทุกคนต้องเข้าสู่ระบบใหม่');
}

/* ------------------------------------------------------------------ *
 * Password hashing helpers
 * ------------------------------------------------------------------ */

function createPasswordHash_(password) {
  var salt = Utilities.base64Encode(Utilities.getUuid() + Utilities.getUuid());
  var hash = hashPassword_(password, salt, PASSWORD_ITERATIONS);
  return 'sha256$' + PASSWORD_ITERATIONS + '$' + salt + '$' + hash;
}

function hashPassword_(password, saltBase64, iterations) {
  var salt = Utilities.base64Decode(saltBase64);
  var passwordBytes = Utilities.newBlob(String(password)).getBytes();
  var digest = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    salt.concat(passwordBytes)
  );
  for (var i = 1; i < iterations; i++) {
    digest = Utilities.computeDigest(
      Utilities.DigestAlgorithm.SHA_256,
      digest.concat(salt)
    );
  }
  return Utilities.base64Encode(digest);
}

function verifyPassword_(password, storedValue) {
  var stored = String(storedValue || '');

  if (stored.indexOf('sha256$') === 0) {
    var parts = stored.split('$');
    if (parts.length !== 4) {
      return { ok: false, legacy: false };
    }
    var iterations = parseInt(parts[1], 10) || PASSWORD_ITERATIONS;
    var actual = hashPassword_(password, parts[2], iterations);
    return { ok: safeEquals_(actual, parts[3]), legacy: false };
  }

  // Legacy plaintext (เฉพาะบัญชีที่ยังไม่ได้ migrate)
  if (!stored) {
    return { ok: false, legacy: false };
  }
  return { ok: safeEquals_(String(password), stored), legacy: true };
}

function safeEquals_(a, b) {
  a = String(a || '');
  b = String(b || '');
  if (a.length !== b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/* ------------------------------------------------------------------ *
 * Rate limiting
 * ------------------------------------------------------------------ */

function isRateLimited_(ss, email) {
  var sheet = getAttemptsSheet_(ss);
  if (sheet.getLastRow() <= 1) return false;

  var values = sheet.getDataRange().getValues();
  var cutoff = Date.now() - ATTEMPT_WINDOW_MINUTES * 60 * 1000;
  var failures = 0;

  for (var i = 1; i < values.length; i++) {
    if (normalizeEmail_(values[i][1]) !== email) continue;
    var success = values[i][2] === true || String(values[i][2]).toUpperCase() === 'TRUE';
    if (success) {
      failures = 0;
      continue;
    }
    var when = values[i][0] instanceof Date ? values[i][0].getTime() : new Date(values[i][0]).getTime();
    if (when >= cutoff) failures++;
  }

  return failures >= MAX_FAILED_ATTEMPTS;
}

function recordAttempt_(ss, email, success) {
  var sheet = getAttemptsSheet_(ss);
  sheet.appendRow([new Date(), sanitizeCell_(email, '-'), !!success]);

  // เก็บประวัติไม่ให้ชีตบวมเกินไป
  var lastRow = sheet.getLastRow();
  if (lastRow > 2000) {
    sheet.deleteRows(2, lastRow - 1500);
  }
}

/* ------------------------------------------------------------------ *
 * Logging & reports
 * ------------------------------------------------------------------ */

function logLogin_(ss, data) {
  var sheet = getSheetWithHeaders_(ss, LOGINS_SHEET, [
    'Timestamp', 'Full Name', 'Email', 'Plan', 'User Agent'
  ]);
  sheet.appendRow([
    new Date(),
    sanitizeCell_(data.name, '-'),
    sanitizeCell_(data.email, '-'),
    sanitizeCell_(data.plan, '-'),
    sanitizeCell_(data.userAgent, '-')
  ]);
}

/**
 * session = ข้อมูลจาก token (ชื่อ/อีเมลที่ระบบยืนยันแล้ว)
 * data    = ข้อมูลรายงานที่หน้าเว็บส่งมา (ไม่ใช้ชื่อ/อีเมลจากส่วนนี้)
 */
function saveReport_(ss, session, data) {
  var sheet = getSheetWithHeaders_(ss, REPORTS_SHEET, [
    'Timestamp', 'Full Name', 'Email', 'Plan', 'Completed (Days)',
    'Percentage (%)', 'Completed Days List', 'Last Active'
  ]);
  sheet.appendRow([
    new Date(),
    sanitizeCell_(session.name, '-'),
    sanitizeCell_(session.email, '-'),
    sanitizeCell_(data.plan, '-'),
    clampNumber_(data.completedCount, 0, TOTAL_DAYS),
    clampNumber_(data.percentage, 0, 100),
    sanitizeCell_(data.completedDaysList, '-'),
    sanitizeCell_(data.lastActive || new Date().toISOString(), '-')
  ]);
}

/* ------------------------------------------------------------------ *
 * Sheet helpers
 * ------------------------------------------------------------------ */

function getUsersSheet_(ss) {
  var sheet = ss.getSheetByName(USERS_SHEET);
  if (!sheet) {
    sheet = ss.insertSheet(USERS_SHEET);
    sheet.appendRow(USERS_HEADERS);
    return sheet;
  }

  if (sheet.getMaxColumns() < USERS_HEADERS.length) {
    sheet.insertColumnsAfter(
      sheet.getMaxColumns(),
      USERS_HEADERS.length - sheet.getMaxColumns()
    );
  }

  if (sheet.getLastRow() === 0) {
    sheet.appendRow(USERS_HEADERS);
  } else if (!String(sheet.getRange(1, 7).getDisplayValue()).trim()) {
    sheet.getRange(1, 7).setValue('Last Updated');
  }

  return sheet;
}

function getAttemptsSheet_(ss) {
  return getSheetWithHeaders_(ss, ATTEMPTS_SHEET, ['Timestamp', 'Email', 'Success']);
}

function getSheetWithHeaders_(ss, name, headers) {
  var sheet = ss.getSheetByName(name) || ss.insertSheet(name);
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(headers);
  }
  return sheet;
}

/* ------------------------------------------------------------------ *
 * Migration: plaintext -> hash
 * ------------------------------------------------------------------ */

/**
 * รันครั้งเดียวหลังอัปเดตโค้ด (หรือใช้เมนู "ความปลอดภัย" ใน Google Sheets)
 * ฟังก์ชันนี้จะแปลงรหัสผ่านเดิมทุกแถวให้เป็น hash และเปลี่ยนหัวคอลัมน์ D
 */
function migrateUserPasswordsToHashes() {
  var ss = SpreadsheetApp.getActiveSpreadsheet();
  var sheet = getUsersSheet_(ss);
  var lastRow = sheet.getLastRow();
  if (lastRow <= 1) {
    notify_('ยังไม่มีบัญชีผู้ใช้ในชีต');
    return 0;
  }

  var values = sheet.getRange(2, 1, lastRow - 1, 7).getValues();
  var changed = 0;

  for (var i = 0; i < values.length; i++) {
    var stored = String(values[i][3] || '');
    if (!stored || stored.indexOf('sha256$') === 0) continue;
    sheet.getRange(i + 2, 4).setValue(createPasswordHash_(stored));
    sheet.getRange(i + 2, 7).setValue(new Date());
    changed++;
  }

  sheet.getRange(1, 4).setValue('Password Hash');
  notify_(
    'แปลงรหัสผ่านเป็น hash สำเร็จ ' + changed + ' บัญชี\n' +
    'บัญชีที่เหลือเป็น hash อยู่แล้วจะไม่ถูกแก้ไข'
  );
  return changed;
}

function onOpen() {
  SpreadsheetApp.getUi()
    .createMenu('ความปลอดภัย')
    .addItem('แปลงรหัสผ่านเดิมเป็น Hash', 'migrateUserPasswordsToHashes')
    .addItem('ตรวจสอบสถานะการเข้ารหัส', 'auditPasswordStorage')
    .addSeparator()
    .addItem('บังคับทุกคนออกจากระบบ', 'resetAllSessions')
    .addToUi();
}

function auditPasswordStorage() {
  var ss = SpreadsheetApp.getActiveSpreadsheet();
  var sheet = getUsersSheet_(ss);
  var lastRow = sheet.getLastRow();
  var plaintext = 0;

  if (lastRow > 1) {
    var values = sheet.getRange(2, 4, lastRow - 1, 1).getValues();
    for (var i = 0; i < values.length; i++) {
      var stored = String(values[i][0] || '');
      if (stored && stored.indexOf('sha256$') !== 0) plaintext++;
    }
  }

  notify_(
    plaintext === 0
      ? 'ปลอดภัยดี: บัญชีทั้งหมดเก็บรหัสผ่านเป็น salted hash แล้ว'
      : 'พบรหัสผ่านแบบข้อความธรรมดา ' + plaintext + ' บัญชี\nกรุณารัน "แปลงรหัสผ่านเดิมเป็น Hash"'
  );
}

/* ------------------------------------------------------------------ *
 * Utilities
 * ------------------------------------------------------------------ */

function parseBody_(e) {
  if (e && e.postData && e.postData.contents) {
    try {
      return JSON.parse(e.postData.contents);
    } catch (err) {
      return (e && e.parameter) || {};
    }
  }
  return (e && e.parameter) || {};
}

function normalizeEmail_(value) {
  return String(value || '').toLowerCase().trim();
}

/**
 * รับเฉพาะตัวอักษรที่อีเมลทั่วไปใช้ (a-z 0-9 . _ % + -)
 * ตัด = ( ) " และช่องว่างออก เพื่อไม่ให้กลายเป็นสูตรใน Google Sheets
 */
function isValidEmail_(value) {
  var text = String(value || '');
  if (text.length > 254) return false;
  return /^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(text);
}

/** กัน Formula Injection ใน Google Sheets */
function sanitizeCell_(value, fallback) {
  var text = (value === null || value === undefined) ? '' : String(value);
  text = text.slice(0, 500);
  if (!text) return fallback || '-';
  if (/^[=+\-@]/.test(text)) {
    text = "'" + text;
  }
  return text;
}

/** แปลงเป็นตัวเลขและบีบให้อยู่ในช่วง min–max (ค่าแปลก ๆ จะกลายเป็น min) */
function clampNumber_(value, min, max) {
  var n = Number(value);
  if (!isFinite(n)) return min;
  return Math.min(max, Math.max(min, n));
}

/** แสดงข้อความแจ้งเตือนใน Sheets ถ้าเปิดจากเมนู หรือเขียนลง log ถ้ารันจาก editor */
function notify_(message) {
  try {
    SpreadsheetApp.getUi().alert(message);
  } catch (err) {
    Logger.log(message);
  }
}

function error_(code, message) {
  return { status: 'error', code: code, message: message };
}

function json_(payload) {
  return ContentService
    .createTextOutput(JSON.stringify(payload))
    .setMimeType(ContentService.MimeType.JSON);
}
