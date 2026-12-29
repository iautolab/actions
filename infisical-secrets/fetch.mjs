import { randomBytes } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * Read a GitHub JavaScript Action input (INPUT_<NAME>) with fallback to legacy env vars.
 * Note: GitHub preserves hyphens in INPUT_* variable names (e.g. INPUT_IDENTITY-ID).
 */
export function readInput(env, inputName, legacyEnvName) {
  const githubKey = `INPUT_${inputName.toUpperCase()}`;
  const raw = env[githubKey] ?? (legacyEnvName ? env[legacyEnvName] : undefined);
  return typeof raw === 'string' ? raw : '';
}

/**
 * Validate a secret path: must start with `/` and contain no whitespace.
 */
function assertValidSecretPath(secretPath) {
  if (!secretPath || !secretPath.startsWith('/') || /\s/.test(secretPath)) {
    throw new Error(`Invalid secret path: "${secretPath}" (must start with "/" and contain no whitespace)`);
  }
}

/**
 * Validate an environment variable name against POSIX env var rules.
 */
function assertValidEnvName(name, context) {
  if (!ENV_NAME_RE.test(name)) {
    throw new Error(`Invalid env var name "${name}"${context ? ` in ${context}` : ''}`);
  }
}

/**
 * Parse multiline `fetch` spec into structured path rules.
 *
 * Syntax per non-empty line (lines starting with `#` are ignored):
 *   /path/to/folder
 *   /path/to/folder : KEY1, KEY2 -> ALIAS
 *   ?/optional/path
 *   ?/optional/path : KEY1, KEY2 -> ALIAS
 */
export function parseFetchSpec(raw) {
  const rules = [];
  for (const rawLine of (raw || '').split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    let optional = false;
    if (line.startsWith('?')) {
      optional = true;
      line = line.slice(1).trim();
    }

    const colonIndex = line.indexOf(':');
    if (colonIndex === -1) {
      assertValidSecretPath(line);
      rules.push({ path: line, mappings: null, optional });
      continue;
    }

    const secretPath = line.slice(0, colonIndex).trim();
    const rawMappings = line.slice(colonIndex + 1).trim();
    assertValidSecretPath(secretPath);

    if (!rawMappings) {
      throw new Error(`Missing key whitelist after ":" for path ${secretPath}`);
    }

    const mappings = [];
    for (const part of rawMappings.split(',')) {
      const item = part.trim();
      if (!item) {
        throw new Error(`Empty mapping item in rule for path ${secretPath}`);
      }

      if (item.includes('->')) {
        const segments = item.split('->');
        if (segments.length !== 2) {
          throw new Error(`Invalid rename mapping "${item}" for path ${secretPath} (expected FROM -> TO)`);
        }
        const from = segments[0].trim();
        const to = segments[1].trim();
        assertValidEnvName(from, `rule for ${secretPath}`);
        assertValidEnvName(to, `rule for ${secretPath}`);
        mappings.push({ from, to });
      } else {
        assertValidEnvName(item, `rule for ${secretPath}`);
        mappings.push({ from: item, to: item });
      }
    }

    rules.push({ path: secretPath, mappings, optional });
  }

  if (rules.length === 0) {
    throw new Error('fetch spec must specify at least one secret path');
  }

  return rules;
}

/**
 * Mask every non-empty line of a secret value in GitHub Actions logs.
 */
export function maskValue(value, write = (chunk) => process.stdout.write(chunk)) {
  if (typeof value !== 'string' || value.length === 0) return;
  for (const line of value.split(/\r?\n/)) {
    if (line.length > 0) {
      write(`::add-mask::${line}\n`);
    }
  }
}

/**
 * Format a GITHUB_ENV entry using a randomized heredoc delimiter.
 */
export function formatGithubEnvEntry(name, value) {
  assertValidEnvName(name, 'GITHUB_ENV export');
  const strValue = String(value);
  let delim;
  do {
    delim = `INFISICAL_EOF_${randomBytes(12).toString('hex')}`;
  } while (strValue.includes(delim));

  return `${name}<<${delim}\n${strValue}\n${delim}\n`;
}

/**
 * Extract a concise, safe HTTP error message without echoing credentials or tokens.
 */
async function readSafeErrorDetail(res) {
  try {
    const text = await res.text();
    if (!text) return '';
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.message === 'string' && parsed.message) {
        return `: ${parsed.message}`;
      }
    } catch {
      // Fallback to truncated plain text body when response is not JSON.
    }
    const sanitized = text.replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
    return sanitized ? `: ${sanitized}` : '';
  } catch {
    return '';
  }
}

/**
 * Fetch a short-lived GitHub Actions OIDC JWT from the runner endpoint.
 */
export async function fetchGithubOidcToken({ requestUrl, requestToken, audience, fetchImpl = fetch }) {
  if (!requestUrl || !requestToken) {
    throw new Error(
      'GitHub OIDC environment variables are unavailable (ensure job has `permissions: id-token: write`)',
    );
  }

  const url = new URL(requestUrl);
  if (audience) {
    url.searchParams.set('audience', audience);
  }

  const res = await fetchImpl(url.toString(), {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${requestToken}`,
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
  });

  if (!res.ok) {
    const detail = await readSafeErrorDetail(res);
    throw new Error(`Failed to request GitHub OIDC token (HTTP ${res.status})${detail}`);
  }

  const data = await res.json();
  if (!data || typeof data.value !== 'string' || data.value.length === 0) {
    throw new Error('GitHub OIDC endpoint returned an empty token');
  }

  return data.value;
}

/**
 * Exchange a GitHub OIDC JWT for a temporary Infisical access token.
 */
export async function loginInfisicalOidc({ domain, identityId, jwt, fetchImpl = fetch }) {
  const base = domain.replace(/\/+$/, '');
  const res = await fetchImpl(`${base}/api/v1/auth/oidc-auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({ identityId, jwt }),
    signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
  });

  if (!res.ok) {
    const detail = await readSafeErrorDetail(res);
    throw new Error(`Infisical OIDC login failed (HTTP ${res.status})${detail}`);
  }

  const data = await res.json();
  if (!data || typeof data.accessToken !== 'string' || data.accessToken.length === 0) {
    throw new Error('Infisical OIDC login response did not include an accessToken');
  }

  return data.accessToken;
}

/**
 * Fetch raw secrets for a single Infisical path, merging imported folders before local secrets.
 * When `optional` is true, HTTP 404 returns an empty Map; auth/server errors still throw.
 */
export async function fetchPathSecrets({
  domain,
  accessToken,
  projectSlug,
  envSlug,
  secretPath,
  optional = false,
  fetchImpl = fetch,
}) {
  const base = domain.replace(/\/+$/, '');
  const url = new URL(`${base}/api/v3/secrets/raw`);
  url.searchParams.set('workspaceSlug', projectSlug);
  url.searchParams.set('environment', envSlug);
  url.searchParams.set('secretPath', secretPath);
  url.searchParams.set('expandSecretReferences', 'true');
  url.searchParams.set('include_imports', 'true');

  const res = await fetchImpl(url.toString(), {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
  });

  if (!res.ok) {
    if (optional && res.status === 404) {
      return new Map();
    }
    const detail = await readSafeErrorDetail(res);
    throw new Error(`Failed to fetch Infisical secrets for path "${secretPath}" (HTTP ${res.status})${detail}`);
  }

  const data = await res.json();
  const merged = new Map();

  const imports = Array.isArray(data?.imports) ? data.imports : [];
  for (const imp of imports) {
    const importedSecrets = Array.isArray(imp?.secrets) ? imp.secrets : [];
    for (const item of importedSecrets) {
      if (item && typeof item.secretKey === 'string' && item.secretValue !== undefined && item.secretValue !== null) {
        merged.set(item.secretKey, String(item.secretValue));
      }
    }
  }

  const locals = Array.isArray(data?.secrets) ? data.secrets : [];
  for (const item of locals) {
    if (item && typeof item.secretKey === 'string' && item.secretValue !== undefined && item.secretValue !== null) {
      merged.set(item.secretKey, String(item.secretValue));
    }
  }

  return merged;
}

/**
 * Resolve final env var exports from parsed rules and fetched per-path secret maps.
 * Whitelist rules strictly omit unlisted keys so unrelated secrets never leak into GITHUB_ENV.
 * Optional rules skip empty paths and missing/empty keys.
 */
export function resolveExports(rules, secretsByPath) {
  const exportsMap = new Map();

  for (const rule of rules) {
    const pathSecrets = secretsByPath.get(rule.path);
    if (!pathSecrets) {
      throw new Error(`Missing fetched secrets for path "${rule.path}"`);
    }

    if (rule.mappings === null) {
      if (pathSecrets.size === 0) {
        if (rule.optional) continue;
        throw new Error(`Path "${rule.path}" returned no secrets (check whether the path exists and contains keys)`);
      }
      for (const [key, value] of pathSecrets.entries()) {
        assertValidEnvName(key, `path ${rule.path}`);
        if (value === '') {
          if (rule.optional) continue;
          throw new Error(`Secret "${key}" at path "${rule.path}" has an empty value`);
        }
        exportsMap.set(key, value);
      }
      continue;
    }

    for (const { from, to } of rule.mappings) {
      const value = pathSecrets.get(from);
      if (value === undefined || value === '') {
        if (rule.optional) continue;
        throw new Error(
          `Missing or empty secret "${from}" (mapped to "${to}") at path "${rule.path}"`,
        );
      }
      exportsMap.set(to, value);
    }
  }

  return [...exportsMap.entries()].map(([name, value]) => ({ name, value }));
}

/**
 * Main entrypoint for GitHub Actions execution.
 */
export async function run(env = process.env, deps = {}) {
  const identityId = readInput(env, 'identity-id', 'INFISICAL_IDENTITY_ID').trim();
  if (!identityId) {
    throw new Error(
      "identity-id is required (pass `with.identity-id: ${{ vars.INFISICAL_IDENTITY_ID }}`)",
    );
  }

  const projectSlug = readInput(env, 'project-slug', 'INFISICAL_PROJECT_SLUG').trim();
  if (!projectSlug) {
    throw new Error('project-slug is required');
  }

  const fetchSpec = readInput(env, 'fetch', 'INFISICAL_FETCH_SPEC');
  if (!fetchSpec || !fetchSpec.trim()) {
    throw new Error('fetch spec is required');
  }

  const githubEnvPath = env.GITHUB_ENV;
  if (!githubEnvPath) {
    throw new Error('GITHUB_ENV is required');
  }

  const domain = (readInput(env, 'domain', 'INFISICAL_DOMAIN') || 'https://app.infisical.com').trim();
  const envSlug = (readInput(env, 'env-slug', 'INFISICAL_ENV_SLUG') || 'dev').trim();
  const explicitAudience = readInput(env, 'oidc-audience', 'INFISICAL_OIDC_AUDIENCE').trim();
  const defaultAudience =
    env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY_OWNER
      ? `${env.GITHUB_SERVER_URL.replace(/\/+$/, '')}/${env.GITHUB_REPOSITORY_OWNER}`
      : '';
  const audience = explicitAudience || defaultAudience;

  const fetchImpl = deps.fetchImpl || fetch;
  const writeStdout = deps.writeStdout || ((chunk) => process.stdout.write(chunk));
  const appendEnv = deps.appendEnv || ((filePath, content) => appendFileSync(filePath, content, 'utf8'));

  const rules = parseFetchSpec(fetchSpec);
  // If a path appears in both required and optional rules, fetch strictly as required.
  const pathOptionality = new Map();
  for (const rule of rules) {
    const prev = pathOptionality.get(rule.path);
    pathOptionality.set(rule.path, prev === undefined ? rule.optional : prev && rule.optional);
  }
  const uniquePaths = [...pathOptionality.keys()];

  const jwt = await fetchGithubOidcToken({
    requestUrl: env.ACTIONS_ID_TOKEN_REQUEST_URL,
    requestToken: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
    audience,
    fetchImpl,
  });
  maskValue(jwt, writeStdout);

  const accessToken = await loginInfisicalOidc({
    domain,
    identityId,
    jwt,
    fetchImpl,
  });
  maskValue(accessToken, writeStdout);

  const fetchedEntries = await Promise.all(
    uniquePaths.map(async (secretPath) => {
      const secrets = await fetchPathSecrets({
        domain,
        accessToken,
        projectSlug,
        envSlug,
        secretPath,
        optional: pathOptionality.get(secretPath),
        fetchImpl,
      });
      return [secretPath, secrets];
    }),
  );

  const secretsByPath = new Map(fetchedEntries);
  const exportsList = resolveExports(rules, secretsByPath);

  if (exportsList.length > 0) {
    let envBlock = '';
    for (const { name, value } of exportsList) {
      maskValue(value, writeStdout);
      envBlock += formatGithubEnvEntry(name, value);
    }
    appendEnv(githubEnvPath, envBlock);
    const exportedNames = exportsList.map((e) => e.name).join(', ');
    writeStdout(`Exported ${exportsList.length} variable(s) from ${uniquePaths.length} path(s): ${exportedNames}\n`);
  } else {
    writeStdout(`Exported 0 variable(s) from ${uniquePaths.length} optional path(s).\n`);
  }

  return exportsList;
}

const isMain = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  run().catch((err) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`::error title=Infisical secrets fetch failed::${message}`);
    process.exitCode = 1;
  });
}
