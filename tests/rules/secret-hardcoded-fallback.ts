// Opengrep rule test for sh.config.secret-hardcoded-fallback
// Run: opengrep scan --test --config rules tests/rules

declare const configService: any;
declare const config: any;

// ruleid: sh.config.secret-hardcoded-fallback
const key = process.env.PII_ENCRYPTION_KEY_HEX ?? '0123456789abcdef';

// ruleid: sh.config.secret-hardcoded-fallback
const blind = process.env.PII_BLIND_INDEX_SECRET ?? 'dev-blind-index-secret';

// ruleid: sh.config.secret-hardcoded-fallback
const jwt = process.env.JWT_SECRET || "change-me";

// ruleid: sh.config.secret-hardcoded-fallback
const vite = import.meta.env.VITE_API_KEY ?? 'abc123';

// ruleid: sh.config.secret-hardcoded-fallback
const bracket = process.env['STRIPE_SECRET_KEY'] || 'sk_dev';

// ruleid: sh.config.secret-hardcoded-fallback
const nest = configService.get('JWT_SECRET', 'dev-jwt-secret');

// ruleid: sh.config.secret-hardcoded-fallback
const nest2 = config.get('DATABASE_URL') ?? 'postgres://user:pass@localhost/db';

// ok: sh.config.secret-hardcoded-fallback
const port = process.env.PORT ?? '3000';

// ok: sh.config.secret-hardcoded-fallback
const empty = process.env.API_KEY ?? '';

// ok: sh.config.secret-hardcoded-fallback
const required = process.env.JWT_SECRET;

// ok: sh.config.secret-hardcoded-fallback
const region = configService.get('AWS_REGION', 'ap-southeast-1');

// ok: sh.config.secret-hardcoded-fallback
const fromOther = process.env.JWT_SECRET ?? process.env.LEGACY_JWT_SECRET;
