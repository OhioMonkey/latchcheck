import test from 'node:test';
import assert from 'node:assert/strict';
import { checkFile, checkCode, readPackages, wanted } from '../src/code-rules.js';
import { findSecrets } from '../src/secrets.js';
const has = (path, text) => checkFile(path, text).map((x) => x.id);

test('risky code is found', () => {
  const cases = [
    ['a.js', 'db.query(`SELECT * FROM users WHERE id = ${id}`)', 'code-sql'], ['a.js', 'db.query("SELECT * FROM users WHERE id = " + id)', 'code-sql'], ['a.py', 'cur.execute(f"SELECT * FROM t WHERE id={x}")', 'code-sql'], ['a.py', 'cur.execute("SELECT * FROM t WHERE id=%s" % x)', 'code-sql'], ['a.php', '$q = "SELECT * FROM t WHERE id=" . $id;', 'code-sql'],
    ['a.js', 'exec(`convert ${name} out.png`)', 'code-command'], ['a.py', 'os.system("rm " + name)', 'code-command'], ['a.js', 'eval(input)', 'code-eval'], ['a.js', 'el.innerHTML = `<b>${name}</b>`', 'code-html'], ['a.php', 'echo $_GET["q"];', 'code-html'],
    ['a.py', 'pickle.loads(data)', 'code-deserialize'], ['a.js', 'fs.readFile("./x/" + req.query.file, cb)', 'code-path'], ['a.js', 'await fetch(req.query.url)', 'code-ssrf'], ['a.js', 'res.redirect(req.query.next)', 'code-redirect'], ['a.js', 'User.create(req.body)', 'code-mass-assign'],
    ['a.py', 'requests.get(u, verify=False)', 'code-tls-off'], ['a.py', 'hashlib.md5(password.encode())', 'code-weak-hash'], ['a.js', 'const resetToken = Math.random().toString(36)', 'code-weak-random'], ['a.js', 'const u = jwt.decode(t)', 'code-jwt'], ['a.js', 'cors({ origin: true, credentials: true })', 'code-cors'], ['settings.py', 'DEBUG = True', 'code-debug'],
    ['firestore.rules', 'allow read, write: if true;', 'code-open-rules'], ['a.js', 'const apiKey = "9f8e7d6c5b4a39281706"', 'code-password'], ['.github/workflows/x.yml', 'on: pull_request_target\n- uses: actions/checkout@v4\n  ref: ${{ github.event.pull_request.head.sha }}', 'code-workflow'], ['.github/workflows/x.yml', '- uses: someone/thing@v1', 'code-unpinned-action'],
  ];
  for (const [p, t, id] of cases) assert.ok(has(p, t).includes(id), `${id}: ${t}`);
});

test('safe code is left alone', () => {
  for (const [p, t] of [
    ['a.js', 'db.query("SELECT * FROM users WHERE id = $1", [id])'], ['a.js', 'sql`SELECT * FROM users WHERE id = ${id}`'], ['a.py', 'cur.execute("SELECT * FROM t WHERE id=%s", (x,))'], ['a.js', 'execFile("convert", [name])'], ['a.js', 'const m = re.exec(`${a}`)'.replace('`${a}`', 'text')], ['a.js', 'el.innerHTML = ""'], ['a.js', 'el.innerHTML = ICON;'], ['a.js', 'el.innerHTML = DOMPurify.sanitize(x);'],
    ['a.js', '// eval(input)'], ['a.js', 'const color = Math.random()'], ['a.js', 'jwt.verify(t, key)'], ['a.js', 'const password = "changeme123"'], ['a.js', 'const apiKey = process.env.API_KEY'], ['a.js', 'apikey: "e2e-anon-key"'], ['a.js', 'eval(input) // latchcheck-ignore'], ['.github/workflows/x.yml', `- uses: actions/checkout@v4\n- uses: a/b@${'a'.repeat(40)}`], ['a.php', 'echo htmlspecialchars($_GET["q"]);'], ['a.py', 'yaml.load(f, Loader=yaml.SafeLoader)'],
  ]) assert.deepEqual(has(p, t), [], t);
});

test('keys are recognised and always masked', () => {
  const key = 'AKIA' + 'ABCDEFGH12345678', b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url'), jwt = (role) => `${b({ alg: 'HS256', typ: 'JWT' })}.${b({ role, iss: 'supabase' })}.${'s'.repeat(30)}`;
  // latchcheck-ignore: made-up values
  const f = findSecrets(`x="${key}" y="${jwt('service_role')}" z="${jwt('anon')}" p=postgres://admin:s3cr3tpw@db.host.com/x`);
  assert.deepEqual(f.map((x) => x.level).sort(), ['public', 'secret', 'secret', 'secret']); assert.ok(!JSON.stringify(f).includes(key) && !JSON.stringify(f).includes('s3cr3tpw'));
  assert.equal(findSecrets('AKIAIOSFODNN7EXAMPLE postgres://user:password@localhost/db pk_live_' + 'a'.repeat(24)).length, 0);
});

test('whole projects: row security, env files and lock files', async () => {
  const run = (files) => checkCode(Object.entries(files).map(([path, text]) => ({ path, text })), { online: false }).then((r) => r.findings.map((f) => f.id));
  assert.ok((await run({ 'supabase/a.sql': 'create table public.notes (id int);' })).includes('code-rls'));
  assert.ok(!(await run({ 'supabase/a.sql': 'create table public.notes (id int);', 'supabase/b.sql': 'alter table notes enable row level security;' })).includes('code-rls'));
  assert.ok(!(await run({ 'supabase/a.sql': "create table public.notes (id int);\ndo $$ declare t text; begin foreach t in array array['notes'] loop execute format('alter table public.%I enable row level security', t); end loop; end $$;" })).includes('code-rls'));
  assert.ok((await run({ '.env': 'API_KEY=abcdefgh12345' })).includes('code-env-file')); assert.ok(!(await run({ '.env': 'API_KEY=abcdefgh12345', '.gitignore': 'node_modules\n.env' })).includes('code-env-file'));
  assert.ok((await run({ 'package.json': '{"dependencies":{"a":"1"}}' })).includes('code-no-lock')); assert.deepEqual(await run({}), []);
});

test('lock files of each kind are read', () => {
  const n = (p, t) => readPackages(p, t).map((x) => `${x.name}@${x.version}`);
  assert.deepEqual(n('package-lock.json', JSON.stringify({ packages: { '': {}, 'node_modules/a': { version: '1.0.0' }, 'node_modules/a/node_modules/@s/b': { version: '2.0.0' } } })), ['a@1.0.0', '@s/b@2.0.0']);
  assert.deepEqual(n('yarn.lock', '# yarn\n\n"@s/b@^2.0.0":\n  version "2.0.1"\n\na@^1.0.0, a@^1.1.0:\n  version "1.1.0"\n'), ['@s/b@2.0.1', 'a@1.1.0']);
  assert.deepEqual(n('pnpm-lock.yaml', "packages:\n\n  '@s/b@2.0.1':\n    resolution: {}\n\n  a@1.1.0:\n    resolution: {}\n"), ['@s/b@2.0.1', 'a@1.1.0']);
  assert.deepEqual(n('requirements.txt', 'Django==4.2.1\nflask>=2\n'), ['django@4.2.1']); assert.deepEqual(n('package-lock.json', 'broken'), []);
  assert.ok(wanted('src/a.ts') && wanted('.env') && !wanted('node_modules/a/x.js') && !wanted('a.min.js') && !wanted('p.png') && !wanted('big.js', 9e6));
});
