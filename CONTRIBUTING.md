# Contributing

Thanks for considering a contribution to **Defense Panel**.

## Ground rules

- Keep the project **local-only**: no telemetry, no network calls except the
  documented read-only update checks.
- Every change must come with tests (backend) or a type-checked build
  (frontend) and a short explanation in the pull request.
- UI text is Arabic (RTL). Keep strings consistent with the existing pages.

## Development setup

```bash
# Backend
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q

# Frontend
cd ../frontend
npm install
npm run build        # tsc -b && vite build
```

Local smoke test without sudo:

```bash
bash install/smoke_local.sh
```

## Checks before opening a PR

```bash
make lint-sh        # bash -n for every install/*.sh
make test           # backend pytest suite
make verify         # lint-sh + test + bundle
```

For UI changes also run, in `frontend/`:

```bash
./node_modules/.bin/tsc --noEmit -p tsconfig.json
./node_modules/.bin/vite build
```

## Commit style

- Imperative subject, short body explaining *why*.
- Reference the affected area (`backend:`, `frontend:`, `install:`).

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues for vulnerabilities.
