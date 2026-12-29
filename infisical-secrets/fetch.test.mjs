import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  fetchGithubOidcToken,
  fetchPathSecrets,
  formatGithubEnvEntry,
  loginInfisicalOidc,
  maskValue,
  parseFetchSpec,
  resolveExports,
  run,
} from './fetch.mjs';

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('parseFetchSpec parses full paths, whitelists, renames, optional prefix, comments, and blanks', () => {
  const rules = parseFetchSpec(`
    # comment line
    /cloudflare

    /cloudflare/app/ro : CLIENT_ID -> CF_ACCESS_RO_CLIENT_ID
    /apps/demo : FOO, BAR -> BAZ_BAR
    ?/optional/folder
    ?/optional/keys : OPT_A, OPT_B -> ALIAS_B
  `);

  assert.deepEqual(rules, [
    { path: '/cloudflare', mappings: null, optional: false },
    {
      path: '/cloudflare/app/ro',
      mappings: [{ from: 'CLIENT_ID', to: 'CF_ACCESS_RO_CLIENT_ID' }],
      optional: false,
    },
    {
      path: '/apps/demo',
      mappings: [
        { from: 'FOO', to: 'FOO' },
        { from: 'BAR', to: 'BAZ_BAR' },
      ],
      optional: false,
    },
    { path: '/optional/folder', mappings: null, optional: true },
    {
      path: '/optional/keys',
      mappings: [
        { from: 'OPT_A', to: 'OPT_A' },
        { from: 'OPT_B', to: 'ALIAS_B' },
      ],
      optional: true,
    },
  ]);
});

test('parseFetchSpec rejects empty input, relative path, missing mappings, and invalid names', () => {
  assert.throws(() => parseFetchSpec('  \n # only comments \n'), /at least one secret path/);
  assert.throws(() => parseFetchSpec('cloudflare'), /Invalid secret path/);
  assert.throws(() => parseFetchSpec('? relative'), /Invalid secret path/);
  assert.throws(() => parseFetchSpec('/cloudflare : '), /Missing key whitelist/);
  assert.throws(() => parseFetchSpec('/cloudflare : 1BAD'), /Invalid env var name/);
  assert.throws(() => parseFetchSpec('/cloudflare : A -> B -> C'), /Invalid rename mapping/);
});

test('fetchGithubOidcToken builds URL with audience and validates id-token permission', async () => {
  await assert.rejects(
    () => fetchGithubOidcToken({ requestUrl: '', requestToken: '', audience: 'aud' }),
    /id-token: write/,
  );

  let seenUrl;
  let seenAuth;
  const jwt = await fetchGithubOidcToken({
    requestUrl: 'https://oidc.example/token?sig=abc',
    requestToken: 'req-tok',
    audience: 'https://github.com/example-org',
    fetchImpl: async (url, init) => {
      seenUrl = url;
      seenAuth = init.headers.Authorization;
      return jsonResponse({ value: 'gh-oidc-jwt' });
    },
  });

  assert.equal(jwt, 'gh-oidc-jwt');
  const parsed = new URL(seenUrl);
  assert.equal(parsed.searchParams.get('sig'), 'abc');
  assert.equal(parsed.searchParams.get('audience'), 'https://github.com/example-org');
  assert.equal(seenAuth, 'Bearer req-tok');
});

test('loginInfisicalOidc exchanges JWT once and does not leak JWT on error', async () => {
  const token = await loginInfisicalOidc({
    domain: 'https://app.infisical.com/',
    identityId: 'id-123',
    jwt: 'secret-jwt-value',
    fetchImpl: async (url, init) => {
      assert.equal(url, 'https://app.infisical.com/api/v1/auth/oidc-auth/login');
      assert.equal(init.method, 'POST');
      assert.deepEqual(JSON.parse(init.body), {
        identityId: 'id-123',
        jwt: 'secret-jwt-value',
      });
      return jsonResponse({ accessToken: 'infisical-access-token' });
    },
  });
  assert.equal(token, 'infisical-access-token');

  await assert.rejects(
    () =>
      loginInfisicalOidc({
        domain: 'https://app.infisical.com',
        identityId: 'id-123',
        jwt: 'secret-jwt-value',
        fetchImpl: async () => jsonResponse({ message: 'Forbidden: invalid subject' }, 403),
      }),
    (err) => {
      assert.match(err.message, /HTTP 403.*invalid subject/);
      assert.equal(err.message.includes('secret-jwt-value'), false);
      return true;
    },
  );
});

test('fetchPathSecrets merges imports before local secrets and requests expanded references', async () => {
  let requestedUrl;
  const map = await fetchPathSecrets({
    domain: 'https://app.infisical.com',
    accessToken: 'tok-1',
    projectSlug: 'my-project',
    envSlug: 'dev',
    secretPath: '/apps/demo',
    fetchImpl: async (url, init) => {
      requestedUrl = url;
      assert.equal(init.headers.Authorization, 'Bearer tok-1');
      return jsonResponse({
        imports: [
          {
            secrets: [
              { secretKey: 'SHARED_KEY', secretValue: 'from-import' },
              { secretKey: 'OVERRIDE_KEY', secretValue: 'stale-import' },
            ],
          },
        ],
        secrets: [
          { secretKey: 'OVERRIDE_KEY', secretValue: 'local-wins' },
          { secretKey: 'CF_ACCESS_AUD', secretValue: 'aud-tag' },
        ],
      });
    },
  });

  const parsed = new URL(requestedUrl);
  assert.equal(parsed.pathname, '/api/v3/secrets/raw');
  assert.equal(parsed.searchParams.get('workspaceSlug'), 'my-project');
  assert.equal(parsed.searchParams.get('environment'), 'dev');
  assert.equal(parsed.searchParams.get('secretPath'), '/apps/demo');
  assert.equal(parsed.searchParams.get('expandSecretReferences'), 'true');
  assert.equal(parsed.searchParams.get('include_imports'), 'true');

  assert.equal(map.get('SHARED_KEY'), 'from-import');
  assert.equal(map.get('OVERRIDE_KEY'), 'local-wins');
  assert.equal(map.get('CF_ACCESS_AUD'), 'aud-tag');
});

test('fetchPathSecrets handles 404 only when optional while still failing on 403', async () => {
  const empty = await fetchPathSecrets({
    domain: 'https://app.infisical.com',
    accessToken: 'tok-1',
    projectSlug: 'my-project',
    envSlug: 'dev',
    secretPath: '/missing',
    optional: true,
    fetchImpl: async () => jsonResponse({ message: 'Not found' }, 404),
  });
  assert.equal(empty.size, 0);

  await assert.rejects(
    () =>
      fetchPathSecrets({
        domain: 'https://app.infisical.com',
        accessToken: 'tok-1',
        projectSlug: 'my-project',
        envSlug: 'dev',
        secretPath: '/forbidden',
        optional: true,
        fetchImpl: async () => jsonResponse({ message: 'Forbidden' }, 403),
      }),
    /HTTP 403/,
  );

  await assert.rejects(
    () =>
      fetchPathSecrets({
        domain: 'https://app.infisical.com',
        accessToken: 'tok-1',
        projectSlug: 'my-project',
        envSlug: 'dev',
        secretPath: '/missing',
        optional: false,
        fetchImpl: async () => jsonResponse({ message: 'Not found' }, 404),
      }),
    /HTTP 404/,
  );
});

test('resolveExports strictly filters whitelisted keys and supports optional skipping', () => {
  const rules = parseFetchSpec(`
    /shared
    /ro : CLIENT_ID -> CF_ACCESS_RO_CLIENT_ID
    ?/empty-opt
    ?/opt-keys : MISSING_KEY, PRESENT_KEY -> OPT_VALUE
  `);

  const secretsByPath = new Map([
    ['/shared', new Map([['PUBLIC_FLAG', 'enabled']])],
    [
      '/ro',
      new Map([
        ['CLIENT_ID', 'ro-id'],
        ['CLIENT_SECRET', 'must-not-export'],
      ]),
    ],
    ['/empty-opt', new Map()],
    ['/opt-keys', new Map([['PRESENT_KEY', 'yes']])],
  ]);

  const exported = resolveExports(rules, secretsByPath);
  assert.deepEqual(exported, [
    { name: 'PUBLIC_FLAG', value: 'enabled' },
    { name: 'CF_ACCESS_RO_CLIENT_ID', value: 'ro-id' },
    { name: 'OPT_VALUE', value: 'yes' },
  ]);

  assert.equal(
    exported.some((e) => e.name.includes('CLIENT_SECRET') || e.value.includes('must-not-export')),
    false,
  );
});

test('resolveExports rejects empty required paths, empty values, and missing mapped keys', () => {
  assert.throws(
    () => resolveExports(parseFetchSpec('/empty'), new Map([['/empty', new Map()]])),
    /returned no secrets/,
  );
  assert.throws(
    () => resolveExports(parseFetchSpec('/app'), new Map([['/app', new Map([['FOO', '']])]])),
    /has an empty value/,
  );
  assert.throws(
    () =>
      resolveExports(
        parseFetchSpec('/ro : CLIENT_ID -> RO_ID'),
        new Map([['/ro', new Map([['OTHER', 'val']])]]),
      ),
    /Missing or empty secret "CLIENT_ID"/,
  );
});

test('maskValue masks multiline values line by line and formatGithubEnvEntry uses heredoc', () => {
  const lines = [];
  maskValue('line1\n\nline2\r\nline3', (chunk) => lines.push(chunk));
  assert.deepEqual(lines, ['::add-mask::line1\n', '::add-mask::line2\n', '::add-mask::line3\n']);

  const entry = formatGithubEnvEntry('MULTI_LINE', 'hello\nworld');
  const match = entry.match(/^MULTI_LINE<<(INFISICAL_EOF_[0-9a-f]+)\nhello\nworld\n\1\n$/);
  assert.ok(match, `Unexpected heredoc format: ${entry}`);
});

test('run supports GitHub node24 INPUT_* vars, derives default audience, and mixes optional/required paths', async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'infisical-fetch-test-'));
  const envFile = path.join(tmpDir, 'github.env');
  writeFileSync(envFile, '', 'utf8');

  try {
    const calls = [];
    const fetchImpl = async (url) => {
      calls.push(url);
      if (url.startsWith('https://oidc.github.example/token')) {
        const parsed = new URL(url);
        assert.equal(parsed.searchParams.get('audience'), 'https://github.com/example-org');
        return jsonResponse({ value: 'oidc-jwt-secret' });
      }
      if (url === 'https://app.infisical.com/api/v1/auth/oidc-auth/login') {
        return jsonResponse({ accessToken: 'infisical-tok-secret' });
      }
      const parsed = new URL(url);
      const secretPath = parsed.searchParams.get('secretPath');
      if (secretPath === '/pulumi') {
        return jsonResponse({ secrets: [] });
      }
      if (secretPath === '/pulumi/token') {
        return jsonResponse({ secrets: [{ secretKey: 'TOKEN', secretValue: 'pul-tok' }] });
      }
      return jsonResponse({ message: `unexpected path ${secretPath}` }, 404);
    };

    const stdoutChunks = [];
    const exported = await run(
      {
        'INPUT_IDENTITY-ID': 'identity-1',
        'INPUT_PROJECT-SLUG': 'demo-project',
        INPUT_FETCH: ['?/pulumi : PULUMI_CONFIG_PASSPHRASE', '/pulumi/token : TOKEN -> PULUMI_ACCESS_TOKEN'].join(
          '\n',
        ),
        GITHUB_SERVER_URL: 'https://github.com',
        GITHUB_REPOSITORY_OWNER: 'example-org',
        ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.github.example/token?a=1',
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'req-secret',
        GITHUB_ENV: envFile,
      },
      {
        fetchImpl,
        writeStdout: (chunk) => stdoutChunks.push(chunk),
      },
    );

    assert.equal(calls.length, 4);
    assert.deepEqual(exported, [{ name: 'PULUMI_ACCESS_TOKEN', value: 'pul-tok' }]);

    const stdout = stdoutChunks.join('');
    assert.ok(stdout.includes('::add-mask::oidc-jwt-secret\n'));
    assert.ok(stdout.includes('::add-mask::infisical-tok-secret\n'));
    assert.ok(stdout.includes('::add-mask::pul-tok\n'));

    const written = readFileSync(envFile, 'utf8');
    assert.match(written, /PULUMI_ACCESS_TOKEN<<INFISICAL_EOF_[0-9a-f]+\npul-tok\n/);
    assert.equal(written.includes('PULUMI_CONFIG_PASSPHRASE'), false);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('run skips appendEnv when only optional paths return empty', async () => {
  let appended = false;
  const stdoutChunks = [];
  const exported = await run(
    {
      INFISICAL_IDENTITY_ID: 'identity-1',
      INFISICAL_PROJECT_SLUG: 'demo-project',
      INFISICAL_FETCH_SPEC: '?/optional-only',
      ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc.github.example/token',
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'req-secret',
      GITHUB_ENV: '/tmp/unused.env',
    },
    {
      fetchImpl: async (url) => {
        if (url.startsWith('https://oidc.github.example/token')) return jsonResponse({ value: 'jwt' });
        if (url.includes('/oidc-auth/login')) return jsonResponse({ accessToken: 'tok' });
        return jsonResponse({ message: 'Not found' }, 404);
      },
      writeStdout: (chunk) => stdoutChunks.push(chunk),
      appendEnv: () => {
        appended = true;
      },
    },
  );

  assert.deepEqual(exported, []);
  assert.equal(appended, false);
  assert.ok(stdoutChunks.join('').includes('Exported 0 variable(s)'));
});
