# iautolab/actions

Shared, generic GitHub Actions and reusable workflows for `iautolab` repositories.

This repository is public so both public and private repositories can consume these building blocks on GitHub Free plans. Keep everything strictly generic and parameterized—never commit internal domains, project slugs, IPs, credentials, or repository-specific deployment logic.

## Versioning

Pin consumers to a major tag (`@v1`), an exact release tag (`@v1.0.0`), or a full commit SHA for maximum immutability.

## Available Components

### 1. `infisical-secrets` (Node 24 JavaScript Action)

Exchanges a GitHub Actions OIDC JWT for a short-lived Infisical access token, fetches one or more paths concurrently, masks every exported value (line by line), and writes variables to `$GITHUB_ENV` using randomized heredoc delimiters.

- **Runtime**: `using: 'node24'` (zero external dependencies; runs directly on GitHub-hosted and self-hosted runners without pre-installing Node).
- **Required job permission**: `id-token: write`.
- **Fetch spec syntax**:
  - `/path/to/folder` — export all keys in folder
  - `/path/to/folder : KEY1, KEY2 -> ALIAS` — strict whitelist and rename
  - `?/path/to/folder` or `?/path/to/folder : KEY` — optional path/key (skips empty paths, missing keys, or HTTP 404; HTTP 401/403/500 still fail loudly)

```yaml
- name: Fetch secrets
  uses: iautolab/actions/infisical-secrets@v1
  with:
    identity-id: ${{ vars.INFISICAL_IDENTITY_ID }}
    project-slug: my-project-slug
    fetch: |
      /app/shared
      /app/api : TOKEN -> API_TOKEN
      ?/app/optional : OPTIONAL_FLAG
```

Inputs:

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `identity-id` | Yes | - | Infisical OIDC machine identity ID (non-secret) |
| `project-slug` | Yes | - | Infisical project slug |
| `env-slug` | No | `dev` | Infisical environment slug |
| `domain` | No | `https://app.infisical.com` | Infisical API base URL |
| `oidc-audience` | No | `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY_OWNER}` | GitHub OIDC token audience claim |
| `fetch` | Yes | - | Multiline fetch rules |

### 2. `.github/workflows/actionlint.yml` (Reusable Workflow)

Runs `actionlint` (pinned version) against GitHub Actions workflows and composite actions in the caller repository.

```yaml
name: actionlint
on:
  push:
    branches: [main]
    paths:
      - ".github/workflows/**"
      - ".github/actions/**"
      - ".github/actionlint.yaml"
  pull_request:
    paths:
      - ".github/workflows/**"
      - ".github/actions/**"
      - ".github/actionlint.yaml"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: actionlint-${{ github.head_ref || github.run_id }}
  cancel-in-progress: true

jobs:
  actionlint:
    uses: iautolab/actions/.github/workflows/actionlint.yml@v1
```

Inputs:

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `version` | No | `1.7.12` | `actionlint` release version |
| `args` | No | `-color` | Space-separated CLI flags passed to `actionlint` |
| `working-directory` | No | `.` | Directory to run `actionlint` in |

## Development

```bash
node --check infisical-secrets/fetch.mjs
node --test infisical-secrets/fetch.test.mjs
```
