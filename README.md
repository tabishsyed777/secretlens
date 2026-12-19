# SecretLens

SecretLens is a local-first defensive tool for finding likely credentials in source files, configuration, and notes before they reach a repository. The browser dashboard runs entirely on the client and redacts matched values in its report. The Docker CLI scans an authorized local file or directory.

## Browser dashboard and GitHub Pages

Open `index.html` locally or publish this directory as a GitHub Pages repository. The included `.github/workflows/pages.yml` deploys the static dashboard from the `main` branch when GitHub Pages is configured to use GitHub Actions.

1. Drop one or more text files into the dashboard, or paste content.
2. Choose **Run secret scan**.
3. Review the redacted findings and remediation path.
4. Export the JSON report if needed.

No file contents are sent to a server. The static page has no backend.

## Docker CLI

Build from this directory:

```sh
docker build -t secretlens .
```

Scan a local directory read-only and write the report to the host:

```sh
mkdir -p reports
docker run --rm \
  -v "$PWD/samples:/data:ro" \
  -v "$PWD/reports:/reports" \
  secretlens /data --output /reports/report.json
```

The included sample contains synthetic values only. Never paste a live credential into a public issue, chat, or repository. Scan only files you are authorized to inspect. A match is a review signal, not proof that a credential is active.

## Detectors

The initial detectors cover private-key headers, AWS access keys, GitHub tokens, Slack tokens, JWT-shaped tokens, and named long-value assignments such as `API_KEY` or `PASSWORD`. Detection is heuristic and can miss provider-specific formats or produce false positives.

## License

MIT. See [LICENSE](LICENSE).

---

## Architecture & Repository Map

```mermaid
flowchart TD
    root["secretlens"]
    root --> n0[".github/ (1 files): GitHub Actions workflows"]
    root --> n1["reports/ (1 files): Evaluation"]
    root --> n2["samples/ (1 files): Project file"]
    root --> n3[".dockerignore: Project file"]
    root --> n4[".nojekyll: Project file"]
    root --> n5["app.js: JavaScript module"]
    root --> ci[".github Workflows (CI)"]
```

## Project Overview

| Attribute | Details |
| --- | --- |
| **Repository** | `secretlens` |
| **Status** | Active repository |
| **Files (tracked scope)** | 13 |
| **Primary Languages** | HTML (1), CSS (1), JavaScript (1), Python (1) |
| **Tests** | None detected |
| **CI / Workflows** | GitHub Actions |
| **License** | Present (`LICENSE`) |

## Repository Structure

| Path | Type | Files | Purpose |
| --- | --- | ---: | --- |
| `.github/` | Directory | 1 | GitHub Actions workflows and templates |
| `reports/` | Directory | 1 | Evaluation and audit reports |
| `samples/` | Directory | 1 | Project directory |
| `.dockerignore` | File | 1 | Project file |
| `.gitignore` | File | 1 | Git ignore rules |
| `.nojekyll` | File | 1 | Project file |
| `app.js` | File | 1 | JavaScript module |
| `Dockerfile` | File | 1 | Container image definition |
| `index.html` | File | 1 | Web application entry page |
| `LICENSE` | File | 1 | License terms |
| `README.md` | File | 1 | Project documentation |
| `secretlens.py` | File | 1 | Python source module |
| `styles.css` | File | 1 | Stylesheet |

## Quick Reference Commands

| Task | Command |
| --- | --- |
| **Local preview** | `python3 -m http.server 8000` |
