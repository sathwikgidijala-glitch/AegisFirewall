# Deploying AEGIS to Vercel

## Required project settings

- **Root Directory:** the directory containing `vercel.json`, `requirements.txt`, `firewall/`, and `app/`.
- **Framework Preset:** Other.
- **Build Command:** leave empty (Vercel's Python runtime installs `requirements.txt`).
- **Output Directory:** leave empty.
- **Python:** 3.12 (declared in `.python-version`).

`api/index.py` exports the FastAPI instance as `app`. `vercel.json` rewrites incoming paths to that function, so `/`, `/api/health`, and the other FastAPI routes are handled by the same application.

## Serverless storage limitation

Vercel Functions have an ephemeral filesystem and may start multiple isolated instances. The demo SQLite database and audit JSONL are therefore stored under `/tmp` when `VERCEL=1`. They can disappear between cold starts and are not shared between instances. Approval requests are held in process memory. This is suitable for a demo, not durable multi-user production use. Use managed storage for persistent audit and approval state.

## Deploy

1. Commit and push `api/index.py`, `vercel.json`, `.python-version`, and the updated Python files.
2. Set Vercel's Root Directory to the folder containing those files if the repository has a parent folder.
3. Redeploy with **Clear build cache** enabled.
4. Visit `/api/health`; it should return `{"ok": true, ...}`.
