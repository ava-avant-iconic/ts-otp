import { createHmac } from 'crypto';

// ─── Types ──────────────────────────────────────────────────────────────────

/** Supported HMAC algorithms for OTP generation */
export type OTPAlgorithm = 'sha1' | 'sha256' | 'sha512';

/** Configuration options shared by HOTP and TOTP */
export interface OTPBaseOptions {
  /** HMAC algorithm (default: 'sha1') */
  algorithm?: OTPAlgorithm;
  /** Number of digits in the OTP code (6 or 8, default: 6) */
  digits?: 6 | 8;
}

/** Configuration for HOTP (HMAC-based One-Time Password) */
export interface HOTPOptions extends OTPBaseOptions {
  /** Initial counter value (default: 0) */
  counter?: number;
}

/** Configuration for TOTP (Time-based One-Time Password) */
export interface TOTPOptions extends OTPBaseOptions {
  /** Time step in seconds (default: 30) */
  period?: number;
  /** Unix timestamp to use instead of Date.now() (useful for testing) */
  timestamp?: number;
}

/** Result of a TOTP generation with metadata */
export interface TOTPResult {
  /** The generated OTP code */
  otp: string;
  /** Seconds remaining until the code expires */
  expiresInSeconds: number;
  /** The time step period used */
  period: number;
}

/** Parameters for generating an otpauth:// URI */
export interface OTPAuthURIOptions {
  /** Account name (e.g. user@example.com) */
  accountName: string;
  /** Issuer / service name (e.g. 'GitHub') */
  issuer: string;
  /** Shared secret (base32 encoded) */
  secret: string;
  /** OTP type: 'totp' or 'hotp' */
  type?: 'totp' | 'hotp';
  /** HMAC algorithm (default: 'sha1') */
  algorithm?: OTPAlgorithm;
  /** Number of digits (default: 6) */
  digits?: 6 | 8;
  /** Counter value (only for HOTP) */
  counter?: number;
  /** Time step period in seconds (only for TOTP, default: 30) */
  period?: number;
}

// ─── Constants ──────────────────────────────────────────────────────────────

const DEFAULT_DIGITS = 6;
const DEFAULT_ALGORITHM: OTPAlgorithm = 'sha1';
const DEFAULT_PERIOD = 30;
const POWERS_10: Record<number, number> = {
  6: 1_000_000,
  8: 100_000_000,
};

// ─── Encoding Utilities ─────────────────────────────────────────────────────

/**
 * RFC 4648 base32 alphabet (no padding).
 * Used for encoding/decoding shared secrets in authenticator apps.
 */
const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decode a base32-encoded string to a Buffer.
 * Handles lowercase, whitespace, and optional padding.
 */
export function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/\s/g, '').replace(/=+$/, '');
  const buf: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of cleaned) {
    const idx = BASE32_CHARS.indexOf(char);
    if (idx === -1) {
      throw new Error(`Invalid base32 character: "${char}"`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      buf.push((value >>> bits) & 0xff);
    }
  }

  return Buffer.from(buf);
}

/**
 * Encode a Buffer or string to base32 (no padding).
 */
export function base32Encode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf-8') : input;
  if (buf.length === 0) return '';

  let result = '';
  let bits = 0;
  let value = 0;

  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result += BASE32_CHARS[(value >>> bits) & 0x1f];
    }
  }

  if (bits > 0) {
    result += BASE32_CHARS[(value << (5 - bits)) & 0x1f];
  }

  return result;
}

/**
 * Generate a random secret of the specified byte length, returned as base32.
 * Default: 20 bytes (160 bits, same as Google Authenticator).
 */
export function generateSecret(byteLength: number = 20): string {
  const bytes = Buffer.alloc(byteLength);
  for (let i = 0; i < byteLength; i++) {
    bytes[i] = Math.floor(Math.random() * 256);
  }
  return base32Encode(bytes);
}

// ─── Core OTP Engine ────────────────────────────────────────────────────────

/**
 * Generate an HMAC-based OTP for a given counter value.
 * Implements the algorithm described in RFC 4226 §5.3.
 *
 * @param secret - Shared secret (base32 encoded)
 * @param counter - The counter value (8-byte big-endian)
 * @param options - Algorithm and digit count options
 * @returns The OTP code as a zero-padded string
 */
export function hotp(
  secret: string,
  counter: number,
  options: HOTPOptions = {},
): string {
  const algorithm = options.algorithm ?? DEFAULT_ALGORITHM;
  const digits = options.digits ?? DEFAULT_DIGITS;

  if (counter < 0) {
    throw new Error('Counter must be a non-negative integer');
  }

  const secretBuf = base32Decode(secret);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  counterBuf.writeUInt32BE(counter & 0xffffffff, 4);

  const hmac = createHmac(algorithm, secretBuf).update(counterBuf).digest();

  // Dynamic truncation (RFC 4226 §5.3)
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % POWERS_10[digits];
  return otp.toString().padStart(digits, '0');
}

/**
 * Generate a Time-based One-Time Password (RFC 6238).
 *
 * @param secret - Shared secret (base32 encoded)
 * @param options - Period, algorithm, digits, and optional timestamp
 * @returns The OTP code as a zero-padded string
 */
export function totp(secret: string, options: TOTPOptions = {}): string {
  const period = options.period ?? DEFAULT_PERIOD;
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);

  if (period <= 0) {
    throw new Error('Period must be a positive integer');
  }

  const counter = Math.floor(timestamp / period);
  return hotp(secret, counter, {
    algorithm: options.algorithm,
    digits: options.digits,
  });
}

/**
 * Generate a TOTP with additional metadata (expiry time, period).
 *
 * @param secret - Shared secret (base32 encoded)
 * @param options - TOTP options
 * @returns Object with OTP code, seconds until expiry, and period
 */
export function totpWithMeta(secret: string, options: TOTPOptions = {}): TOTPResult {
  const period = options.period ?? DEFAULT_PERIOD;
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);

  if (period <= 0) {
    throw new Error('Period must be a positive integer');
  }

  const otp = totp(secret, options);
  const expiresInSeconds = period - (timestamp % period);

  return { otp, expiresInSeconds, period };
}

/**
 * Verify a TOTP code against the current time, with a configurable
 * window to account for clock drift.
 *
 * @param secret - Shared secret (base32 encoded)
 * @param code - The OTP code to verify
 * @param options - TOTP options plus `window` (number of steps to check before/after)
 * @returns `true` if the code is valid within the window
 */
export function verifyTOTP(
  secret: string,
  code: string,
  options: TOTPOptions & { window?: number } = {},
): boolean {
  const window = options.window ?? 1;
  const period = options.period ?? DEFAULT_PERIOD;
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);

  if (window < 0) {
    throw new Error('Window must be a non-negative integer');
  }

  const currentCounter = Math.floor(timestamp / period);

  for (let i = -window; i <= window; i++) {
    const counter = currentCounter + i;
    if (counter < 0) continue;

    const candidate = hotp(secret, counter, {
      algorithm: options.algorithm,
      digits: options.digits,
    });

    // Constant-time comparison to prevent timing attacks
    if (constantTimeEquals(candidate, code)) {
      return true;
    }
  }

  return false;
}

/**
 * Verify an HOTP code at a specific counter value.
 *
 * @param secret - Shared secret (base32 encoded)
 * @param code - The OTP code to verify
 * @param counter - The expected counter value
 * @param options - Algorithm and digit options
 * @returns `true` if the code matches
 */
export function verifyHOTP(
  secret: string,
  code: string,
  counter: number,
  options: HOTPOptions = {},
): boolean {
  const candidate = hotp(secret, counter, options);
  return constantTimeEquals(candidate, code);
}

// ─── URI Builder ────────────────────────────────────────────────────────────

/**
 * Generate an `otpauth://` URI for use in QR code generators.
 * Compatible with Google Authenticator, Authy, 1Password, etc.
 *
 * @see https://github.com/google/google-authenticator/wiki/Key-UriFormat
 */
export function buildOTPAuthURI(options: OTPAuthURIOptions): string {
  const {
    accountName,
    issuer,
    secret,
    type = 'totp',
    algorithm = DEFAULT_ALGORITHM,
    digits = DEFAULT_DIGITS,
    period = DEFAULT_PERIOD,
    counter,
  } = options;

  if (!accountName || !issuer || !secret) {
    throw new Error('accountName, issuer, and secret are required');
  }

  const label = encodeURIComponent(`${issuer}:${accountName}`);
  const params = new URLSearchParams();
  params.set('secret', secret);
  params.set('issuer', issuer);
  params.set('algorithm', algorithm.toUpperCase());
  params.set('digits', String(digits));

  if (type === 'totp') {
    params.set('period', String(period));
  } else if (type === 'hotp' && counter !== undefined) {
    params.set('counter', String(counter));
  }

  return `otpauth://${type}/${label}?${params.toString()}`;
}

// ─── Internal Utilities ─────────────────────────────────────────────────────

/**
 * Constant-time string comparison to prevent timing attacks.
 */
function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}
