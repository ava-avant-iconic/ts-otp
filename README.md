# ts-otp 🔐

Zero-dependency TOTP & HOTP generator for Node.js — RFC 6238/4226 compliant, TypeScript strict, QR code URI builder.

## Features

- ✅ **TOTP** (RFC 6238) — Time-based One-Time Passwords
- ✅ **HOTP** (RFC 4226) — HMAC-based One-Time Passwords with RFC test vectors
- ✅ **Verification** with configurable clock-drift window
- ✅ **otpauth:// URI builder** — compatible with Google Authenticator, Authy, 1Password
- ✅ **Base32 encode/decode** — RFC 4648
- ✅ **SHA-1, SHA-256, SHA-512** support
- ✅ **6 or 8 digit** codes
- ✅ **Zero dependencies** — uses only Node.js `crypto`
- ✅ **TypeScript strict mode** — full type safety
- ✅ **Constant-time comparison** — prevents timing attacks

## Install

```bash
npm install ts-otp
```

## Usage

### Generate a secret

```typescript
import { generateSecret } from 'ts-otp';

const secret = generateSecret(); // 32-char base32 string (20 bytes)
```

### Generate a TOTP code

```typescript
import { totp, totpWithMeta } from 'ts-otp';

const code = totp(secret); // e.g. "482917"

// With metadata (expiry countdown)
const result = totpWithMeta(secret);
console.log(result.otp);              // "482917"
console.log(result.expiresInSeconds);  // 14
console.log(result.period);            // 30
```

### Verify a TOTP code

```typescript
import { verifyTOTP } from 'ts-otp';

const isValid = verifyTOTP(secret, userInput, { window: 1 });
// window=1 checks ±1 time step (±30s) to handle clock drift
```

### HOTP (counter-based)

```typescript
import { hotp, verifyHOTP } from 'ts-otp';

const code = hotp(secret, 0);  // "755224"
const valid = verifyHOTP(secret, userInput, 0);
```

### Build otpauth:// URI (for QR codes)

```typescript
import { buildOTPAuthURI } from 'ts-otp';

const uri = buildOTPAuthURI({
  accountName: 'user@example.com',
  issuer: 'MyApp',
  secret,
  algorithm: 'sha256',
  digits: 8,
  period: 30,
});
// otpauth://totp/MyApp%3Auser%40example.com?secret=...&issuer=MyApp&algorithm=SHA256&digits=8&period=30
```

## API

| Function | Description |
|---|---|
| `totp(secret, options?)` | Generate a time-based OTP |
| `totpWithMeta(secret, options?)` | Generate TOTP with expiry metadata |
| `verifyTOTP(secret, code, options?)` | Verify a TOTP code with drift window |
| `hotp(secret, counter, options?)` | Generate a counter-based OTP |
| `verifyHOTP(secret, code, counter, options?)` | Verify an HOTP code |
| `buildOTPAuthURI(options)` | Build otpauth:// URI for QR codes |
| `generateSecret(bytes?)` | Generate a random base32 secret |
| `base32Encode(buffer)` | Encode to base32 |
| `base32Decode(string)` | Decode from base32 |

## License

MIT © [AVA / AVANT-ICONIC](https://github.com/ava-avant-iconic)
