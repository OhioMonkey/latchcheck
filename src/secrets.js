// Patterns for credentials. Only a masked form ever leaves this file. No Node imports: the browser uses it too.
const S = (name, re, level = 'secret') => ({ name, re, level });
const PATTERNS = [
  S('Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----\s*[A-Za-z0-9+/=\\]{20}/g),
  S('AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g),
  S('Stripe live secret key', /\b[rs]k_live_[0-9A-Za-z]{20,}\b/g),
  S('GitHub token', /\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})\b/g),
  S('Anthropic API key', /\bsk-ant-[0-9A-Za-z_-]{30,}/g),
  S('OpenAI API key', /\bsk-(?:proj-|svcacct-)?[0-9A-Za-z_-]{20,}T3BlbkFJ[0-9A-Za-z_-]{20,}/g),
  S('Slack token', /\bxox[abposr]-[0-9A-Za-z-]{20,}/g),
  S('Slack webhook', /https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]+\/B[0-9A-Z]+\/[0-9A-Za-z]{20,}/g),
  S('Discord webhook', /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,}\/[\w-]{50,}/g),
  S('SendGrid key', /\bSG\.[\w-]{20,}\.[\w-]{40,}/g),
  S('npm token', /\bnpm_[0-9A-Za-z]{36}\b/g),
  S('Database address with password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:/"'`<>${}]+:[^\s@/"'`<>${}]{3,}@[^\s"'`<>/]+/g),
  S('Supabase secret key', /\bsb_secret_[0-9A-Za-z_-]{20,}/g),
  S('Google browser key', /\bAIza[0-9A-Za-z_-]{35}\b/g, 'public'),
  S('Stripe publishable key', /\bpk_live_[0-9A-Za-z]{20,}\b/g, 'ok'),
];
const JWT = /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/g;
const EXAMPLE = /example|sample|placeholder|dummy|x{6,}|0{8,}|your[_-]?|changeme|localhost|127\.0\.0\.1|user:pass|username:password/i;

export const mask = (s) => (s.startsWith('-----') ? 'private key block' : s.includes('://') ? s.split('://')[0] + '://' + '•'.repeat(6) : s.slice(0, 6) + '•'.repeat(6));

export function findSecrets(text) {
  const out = [];
  for (const { name, re, level } of PATTERNS) {
    if (level === 'ok') continue;
    for (const m of text.matchAll(re)) if (!EXAMPLE.test(m[0])) out.push({ name, level, masked: mask(m[0]), index: m.index });
  }
  for (const m of text.matchAll(JWT)) {
    try {
      const body = JSON.parse(atob(m[0].split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      if (body.role === 'service_role') out.push({ name: 'Supabase service key (skips every security rule)', level: 'secret', masked: mask(m[0]), index: m.index });
      else if (body.role === 'anon') out.push({ name: 'Supabase public key', level: 'public', masked: mask(m[0]), index: m.index });
    } catch { /* not a readable token */ }
  }
  const seen = new Set();
  return out.filter((s) => !seen.has(s.name + s.masked) && seen.add(s.name + s.masked));
}
