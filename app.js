// app.js
const express = require('express');
const bodyParser = require('body-parser');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Algorithm params (match your spec)
const ITERATIONS = 1989;
const KEYLEN = 32; // bytes (256-bit)
const DIGEST = 'sha1';
const SALT_LEN = 32; // bytes
const IV_LEN = 16; // bytes

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(bodyParser.urlencoded({ extended: true, limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function encrypt(plainText, passphrase) {
  if (typeof plainText !== 'string') plainText = String(plainText);
  const salt = crypto.randomBytes(SALT_LEN);
  const iv = crypto.randomBytes(IV_LEN);

  const key = crypto.pbkdf2Sync(passphrase, salt, ITERATIONS, KEYLEN, DIGEST);
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  const encrypted = Buffer.concat([cipher.update(Buffer.from(plainText, 'utf8')), cipher.final()]);
  const cipherBase64 = encrypted.toString('base64');

  return salt.toString('hex').toUpperCase() + iv.toString('hex').toUpperCase() + cipherBase64;
}

function decrypt(combined, passphrase) {
  if (typeof combined !== 'string') combined = String(combined);
  const saltHexLen = SALT_LEN * 2; // 64
  const ivHexLen = IV_LEN * 2; // 32
  if (combined.length <= (saltHexLen + ivHexLen)) {
    throw new Error('Input too short');
  }

  const saltHex = combined.substr(0, saltHexLen);
  const ivHex = combined.substr(saltHexLen, ivHexLen);
  const cipherBase64 = combined.substr(saltHexLen + ivHexLen);

  const salt = Buffer.from(saltHex, 'hex');
  const iv = Buffer.from(ivHex, 'hex');
  const key = crypto.pbkdf2Sync(passphrase, salt, ITERATIONS, KEYLEN, DIGEST);

  const encrypted = Buffer.from(cipherBase64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString('utf8');
}

app.get('/', (req, res) => {
  res.render('index', { result: null, error: null, inputText: '', pass: 'Runsystem!@#2020' });
});

app.post('/process', (req, res) => {
  const { mode, text, passphrase } = req.body;
  let result = null;
  let error = null;
  try {
    if (mode === 'encrypt') {
      result = encrypt(text || '', passphrase || '');
    } else if (mode === 'decrypt') {
      result = decrypt((text || '').trim(), passphrase || '');
    } else {
      error = 'Unknown mode';
    }
  } catch (e) {
    error = e.message || String(e);
  }
  res.render('index', { result, error, inputText: text || '', pass: passphrase || '' });
});

app.listen(PORT, () => {
  console.log(`AES PBKDF2 UI running on http://localhost:${PORT}`);
});


////////smeBIDV

// ===== JWE TOOL SECTION =====
function b64urlEncode(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(String(buf), "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  return Buffer.from(s, "base64");
}

function aesKeyWrap(kek, cek) {
  const n = cek.length / 8;
  let R = [];
  for (let i = 0; i < n; i++) R.push(cek.slice(i * 8, (i + 1) * 8));
  let A = Buffer.alloc(8, 0xa6);
  for (let j = 0; j < 6; j++) {
    for (let i = 0; i < n; i++) {
      const B = crypto.createCipheriv("aes-256-ecb", kek, null).update(Buffer.concat([A, R[i]]));
      const t = Buffer.alloc(8);
      t.writeBigUInt64BE(BigInt(n * j + (i + 1)));
      const Anew = Buffer.alloc(8);
      for (let k = 0; k < 8; k++) Anew[k] = B[k] ^ t[k];
      A = Anew;
      R[i] = B.slice(8);
    }
  }
  return Buffer.concat([A, ...R]);
}

function encryptJWE(obj, kekHex) {
  const kek = Buffer.from(kekHex, "hex");
  const cek = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const protected_header = {
    enc: "A128GCM",
    alg: "A256KW",
    typ: "JOSE",
    kid: "custom-key",
  };
  const protected_b64 = b64urlEncode(Buffer.from(JSON.stringify(protected_header), "utf8"));
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, iv);
  cipher.setAAD(Buffer.from(protected_b64, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(obj)), cipher.final()]);
  const tag = cipher.getAuthTag();
  const wrapped = aesKeyWrap(kek, cek);
  return {
    recipients: [{ header: {}, encrypted_key: b64urlEncode(wrapped) }],
    protected: protected_b64,
    ciphertext: b64urlEncode(ciphertext),
    iv: b64urlEncode(iv),
    tag: b64urlEncode(tag),
  };
}

function decodeJweA128cbcHs256Compact(compactToken, cekBytes) {
  const parts = compactToken.split(".");
  if (parts.length !== 5) throw new Error("Not a 5-part compact JWE");

  const [protected_b64, , iv_b64, ciphertext_b64, tag_b64] = parts;
  const aad = Buffer.from(protected_b64, "ascii");
  const iv = b64urlDecode(iv_b64);
  const ciphertext = b64urlDecode(ciphertext_b64);
  const tag = b64urlDecode(tag_b64);

  const macKey = cekBytes.slice(0, 16);
  const encKey = cekBytes.slice(16);

  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length * 8));

  const hmacInput = Buffer.concat([aad, iv, ciphertext, al]);
  const fullTag = crypto.createHmac("sha256", macKey).update(hmacInput).digest();
  const expectedTag = fullTag.slice(0, 16);
  if (!crypto.timingSafeEqual(expectedTag, tag)) {
    throw new Error("Tag mismatch");
  }

  const decipher = crypto.createDecipheriv("aes-128-cbc", encKey, iv);
  decipher.setAutoPadding(false);
  const padded = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const pad = padded[padded.length - 1];
  const unpadded = padded.slice(0, padded.length - pad);
  return unpadded.toString("utf8");
}

// route JWE
app.get('/jwe', (req, res) => {
  res.render('jwe', { encrypted: null, decrypted: null, key: '', error: null });
});

app.post('/jwe/encrypt', (req, res) => {
  try {
    const { key, jsonData } = req.body;
    const obj = JSON.parse(jsonData);
    const jwe = encryptJWE(obj, key);
    res.render('jwe', {
      encrypted: JSON.stringify(jwe, null, 4),
      decrypted: null,
      key,
      error: null
    });
  } catch (e) {
    res.render('jwe', { encrypted: null, decrypted: null, key: req.body.key, error: e.message });
  }
});

app.post('/jwe/decrypt', (req, res) => {
  try {
    const { key, jwe } = req.body;
    const cek = Buffer.from(key, 'hex');
    const pt = decodeJweA128cbcHs256Compact(jwe, cek);
    res.render('jwe', { encrypted: null, decrypted: pt, key, error: null });
  } catch (e) {
    res.render('jwe', { encrypted: null, decrypted: null, key: req.body.key, error: e.message });
  }
});
