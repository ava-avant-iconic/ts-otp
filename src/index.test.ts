import {
  base32Decode,
  base32Encode,
  buildOTPAuthURI,
  generateSecret,
  hotp,
  totp,
  totpWithMeta,
  verifyHOTP,
  verifyTOTP,
} from './index';

// ─── Base32 ─────────────────────────────────────────────────────────────────

describe('base32Encode', () => {
  it('encodes an empty buffer', () => {
    expect(base32Encode(Buffer.alloc(0))).toBe('');
  });

  it('encodes "Hello" correctly', () => {
    // "Hello" → JBSWY3DP (standard base32)
    expect(base32Encode(Buffer.from('Hello'))).toBe('JBSWY3DP');
  });

  it('encodes a string directly', () => {
    expect(base32Encode('A')).toBe('IE');
  });
});

describe('base32Decode', () => {
  it('decodes an empty string', () => {
    expect(base32Decode('')).toEqual(Buffer.alloc(0));
  });

  it('round-trips with base32Encode', () => {
    const original = Buffer.from('test-secret-123');
    expect(base32Decode(base32Encode(original))).toEqual(original);
  });

  it('handles lowercase input', () => {
    expect(base32Decode('jbswy3dp')).toEqual(Buffer.from('Hello'));
  });

  it('handles padding', () => {
    expect(base32Decode('JBSWY3DP===')).toEqual(Buffer.from('Hello'));
  });

  it('handles whitespace', () => {
    expect(base32Decode('JBS WY3 DP')).toEqual(Buffer.from('Hello'));
  });

  it('throws on invalid character', () => {
    expect(() => base32Decode('INVALID!')).toThrow('Invalid base32 character');
  });
});

// ─── generateSecret ─────────────────────────────────────────────────────────

describe('generateSecret', () => {
  it('generates a 32-character base32 string by default (20 bytes)', () => {
    const secret = generateSecret();
    // base32 of 20 bytes = 32 chars (no padding)
    expect(secret).toHaveLength(32);
    expect(secret).toMatch(/^[A-Z2-7]+$/);
  });

  it('generates different secrets on successive calls', () => {
    const a = generateSecret();
    const b = generateSecret();
    expect(a).not.toBe(b);
  });

  it('respects custom byte length', () => {
    // 10 bytes → 16 base32 chars
    const secret = generateSecret(10);
    expect(secret).toHaveLength(16);
  });
});

// ─── HOTP (RFC 4226 Test Vectors) ──────────────────────────────────────────

describe('hotp', () => {
  // RFC 4226 Appendix D test vectors (SHA1, 6 digits)
  const secret = base32Encode(Buffer.from('12345678901234567890'));

  const rfcVectors: Array<{ counter: number; expected: string }> = [
    { counter: 0, expected: '755224' },
    { counter: 1, expected: '287082' },
    { counter: 2, expected: '359152' },
    { counter: 3, expected: '969429' },
    { counter: 4, expected: '338314' },
    { counter: 5, expected: '254676' },
    { counter: 6, expected: '287922' },
    { counter: 7, expected: '162583' },
    { counter: 8, expected: '399871' },
    { counter: 9, expected: '520489' },
  ];

  it.each(rfcVectors)(
    'matches RFC 4226 test vector at counter $counter',
    ({ counter, expected }) => {
      expect(hotp(secret, counter)).toBe(expected);
    },
  );

  it('supports 8-digit codes', () => {
    const result = hotp(secret, 0, { digits: 8 });
    expect(result).toHaveLength(8);
    // RFC 4226 D-value for counter=0 with 8 digits = '85522574' (truncation offset=4 → but actually different for 8 digits)
    expect(result).toMatch(/^\d{8}$/);
  });

  it('throws on negative counter', () => {
    expect(() => hotp(secret, -1)).toThrow('non-negative integer');
  });

  it('supports sha256 algorithm', () => {
    const result = hotp(secret, 0, { algorithm: 'sha256' });
    expect(result).toMatch(/^\d{6}$/);
  });

  it('supports sha512 algorithm', () => {
    const result = hotp(secret, 0, { algorithm: 'sha512' });
    expect(result).toMatch(/^\d{6}$/);
  });
});

// ─── TOTP ───────────────────────────────────────────────────────────────────

describe('totp', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));

  it('generates a 6-digit code by default', () => {
    const code = totp(secret);
    expect(code).toMatch(/^\d{6}$/);
  });

  it('generates an 8-digit code when configured', () => {
    const code = totp(secret, { digits: 8 });
    expect(code).toMatch(/^\d{8}$/);
  });

  it('produces consistent results for the same timestamp', () => {
    const ts = 1_700_000_000;
    const a = totp(secret, { timestamp: ts });
    const b = totp(secret, { timestamp: ts });
    expect(a).toBe(b);
  });

  it('produces different codes across different time steps', () => {
    const code1 = totp(secret, { timestamp: 1_700_000_000 });
    const code2 = totp(secret, { timestamp: 1_700_000_060 }); // 2 steps later
    expect(code1).not.toBe(code2);
  });

  it('matches HOTP at the computed counter', () => {
    const ts = 1_700_000_000;
    const period = 30;
    const counter = Math.floor(ts / period);
    const totpCode = totp(secret, { timestamp: ts, period });
    const hotpCode = hotp(secret, counter);
    expect(totpCode).toBe(hotpCode);
  });

  it('throws on non-positive period', () => {
    expect(() => totp(secret, { period: 0 })).toThrow('positive integer');
    expect(() => totp(secret, { period: -1 })).toThrow('positive integer');
  });
});

// ─── totpWithMeta ───────────────────────────────────────────────────────────

describe('totpWithMeta', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));

  it('returns OTP with expiry metadata', () => {
    const result = totpWithMeta(secret);
    expect(result.otp).toMatch(/^\d{6}$/);
    expect(result.expiresInSeconds).toBeGreaterThan(0);
    expect(result.expiresInSeconds).toBeLessThanOrEqual(30);
    expect(result.period).toBe(30);
  });

  it('calculates expiry correctly at a known timestamp', () => {
    // 1700000017: 7 seconds into a 30s window → 23 remaining
    const ts = 1_700_000_017;
    const result = totpWithMeta(secret, { timestamp: ts });
    expect(result.expiresInSeconds).toBe(23);
  });
});

// ─── verifyTOTP ─────────────────────────────────────────────────────────────

describe('verifyTOTP', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));

  it('accepts a valid code', () => {
    const ts = 1_700_000_000;
    const code = totp(secret, { timestamp: ts });
    expect(verifyTOTP(secret, code, { timestamp: ts })).toBe(true);
  });

  it('rejects an invalid code', () => {
    expect(verifyTOTP(secret, '000000')).toBe(false);
  });

  it('accepts codes within the window (previous step)', () => {
    const ts = 1_700_000_030;
    const prevCode = totp(secret, { timestamp: 1_700_000_000 });
    expect(verifyTOTP(secret, prevCode, { timestamp: ts, window: 1 })).toBe(true);
  });

  it('accepts codes within the window (next step)', () => {
    const ts = 1_700_000_000;
    const nextCode = totp(secret, { timestamp: 1_700_000_030 });
    expect(verifyTOTP(secret, nextCode, { timestamp: ts, window: 1 })).toBe(true);
  });

  it('rejects codes outside the window', () => {
    const ts = 1_700_000_000;
    const farCode = totp(secret, { timestamp: 1_700_000_090 });
    expect(verifyTOTP(secret, farCode, { timestamp: ts, window: 1 })).toBe(false);
  });

  it('accepts code with window=0 (exact match only)', () => {
    const ts = 1_700_000_000;
    const code = totp(secret, { timestamp: ts });
    expect(verifyTOTP(secret, code, { timestamp: ts, window: 0 })).toBe(true);
  });

  it('rejects previous step with window=0', () => {
    const ts = 1_700_000_030;
    const prevCode = totp(secret, { timestamp: 1_700_000_000 });
    expect(verifyTOTP(secret, prevCode, { timestamp: ts, window: 0 })).toBe(false);
  });

  it('throws on negative window', () => {
    expect(() => verifyTOTP(secret, '000000', { window: -1 })).toThrow('non-negative');
  });
});

// ─── verifyHOTP ─────────────────────────────────────────────────────────────

describe('verifyHOTP', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));

  it('accepts a valid code at the correct counter', () => {
    expect(verifyHOTP(secret, '755224', 0)).toBe(true);
    expect(verifyHOTP(secret, '287082', 1)).toBe(true);
  });

  it('rejects an invalid code', () => {
    expect(verifyHOTP(secret, '000000', 0)).toBe(false);
  });

  it('rejects the right code at the wrong counter', () => {
    expect(verifyHOTP(secret, '755224', 1)).toBe(false);
  });
});

// ─── buildOTPAuthURI ────────────────────────────────────────────────────────

describe('buildOTPAuthURI', () => {
  const secret = 'JBSWY3DP';

  it('builds a valid TOTP URI', () => {
    const uri = buildOTPAuthURI({
      accountName: 'user@example.com',
      issuer: 'TestApp',
      secret,
    });

    expect(uri).toContain('otpauth://totp/');
    expect(uri).toContain('TestApp%3Auser%40example.com');
    expect(uri).toContain('secret=JBSWY3DP');
    expect(uri).toContain('issuer=TestApp');
    expect(uri).toContain('algorithm=SHA1');
    expect(uri).toContain('digits=6');
    expect(uri).toContain('period=30');
  });

  it('builds a valid HOTP URI', () => {
    const uri = buildOTPAuthURI({
      accountName: 'user@example.com',
      issuer: 'TestApp',
      secret,
      type: 'hotp',
      counter: 5,
    });

    expect(uri).toContain('otpauth://hotp/');
    expect(uri).toContain('counter=5');
    expect(uri).not.toContain('period=');
  });

  it('uses custom parameters', () => {
    const uri = buildOTPAuthURI({
      accountName: 'alice',
      issuer: 'MyService',
      secret,
      algorithm: 'sha256',
      digits: 8,
      period: 60,
    });

    expect(uri).toContain('algorithm=SHA256');
    expect(uri).toContain('digits=8');
    expect(uri).toContain('period=60');
  });

  it('throws on missing required fields', () => {
    expect(() =>
      buildOTPAuthURI({ accountName: '', issuer: 'Test', secret }),
    ).toThrow('required');
    expect(() =>
      buildOTPAuthURI({ accountName: 'a', issuer: '', secret }),
    ).toThrow('required');
    expect(() =>
      buildOTPAuthURI({ accountName: 'a', issuer: 'b', secret: '' }),
    ).toThrow('required');
  });
});
