🌐 **English** | [Tiếng Việt](../vi/AI_SETUP_GUIDE.md) · [← Back to README](../../README.md)

# AI-Assisted Setup Guide (For Non-Technical Users)

You do **not** need to know how to code or memorize terminal commands to run **Hugo Password Manager**.
Any AI coding assistant can clone the project, configure Cloudflare, run checks, deploy your private server, and walk you through connecting your Google Sheet and Bitwarden app step by step.

---

## Which AI Tools Work Best?

Pick any AI tool that can run terminal commands on your computer:
- **Google Antigravity** (recommended)
- **Cursor** / **Windsurf**
- **Claude Code** / **OpenAI Codex CLI** / **GitHub Copilot (Agent Mode)**

---

## Before You Start (Free Accounts Only)

Prepare these two free accounts before asking the AI:
1. **A free Cloudflare account** ([dash.cloudflare.com](https://dash.cloudflare.com)) — hosts your serverless backend & D1 database at **$0/month** on Cloudflare's Free Tier.
2. **A Google account** — stores your encrypted vault inside a private Google Sheet on your own Google Drive.

*(No credit card is required for either Cloudflare Free Tier or Google Drive. If Node.js 22+ or Git is missing on your Windows/Mac computer, the AI can install them for you.)*

---

## Option A — Let AI Deploy Your Own Private Worker (100% Independent)

Choose this option if you want **your very own Cloudflare Worker URL** that only you control.

1. Open an empty workspace folder on your computer inside your AI coding assistant.
2. Copy and paste the entire prompt below into the AI chat:

```text
Please help me install and deploy Hugo Password Manager from this open-source repository:
https://github.com/iDMA-dev/SheetWarden

I am not a technical user, so please run commands on my behalf and explain any browser clicks clearly one step at a time.

Please do the following in order:
1. Check if Node.js (>= 22), Git, and npm are installed on my computer; if anything is missing, help me install it.
2. Clone https://github.com/iDMA-dev/SheetWarden (if not already in the folder), run `npm install`, `npm run typecheck`, and `npm test`, and confirm all tests pass.
3. Move into `apps/bitwarden-worker`, copy `wrangler.toml` to `wrangler.local.toml`, and verify via `git check-ignore` that `wrangler.local.toml` is ignored by Git so none of my IDs or secrets can ever leak.
4. Help me log in to Cloudflare (`npx wrangler login`), then create a D1 database (`npx wrangler d1 create sheetwarden-db`), update `database_id` inside `wrangler.local.toml`, and apply the remote D1 migration (`npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml`).
5. Guide me step-by-step through Google Cloud Console to:
   - Create a project and enable **Google Drive API** + **Google Sheets API**.
   - Configure OAuth Consent Screen with scopes `openid`, `email`, and `https://www.googleapis.com/auth/drive.file` (and add my email to Test Users if in Testing mode).
   - Create an OAuth 2.0 Web Client ID with Redirect URI:
     `https://<my-worker-subdomain>.workers.dev/portal/auth/google/callback`
6. Generate random `JWT_SECRET` (48 bytes) and `SERVER_ENC_KEY` (32 bytes) without printing them in chat, and upload them safely via `npx wrangler secret put --config wrangler.local.toml`. (`GOOGLE_OAUTH_CLIENT_ID` and `GOOGLE_OAUTH_CLIENT_SECRET` are optional if using Per-User BYO Google OAuth directly in the Web Portal; optionally set `BACKUP_SERVER_URL` if attaching a backup custom domain.)
7. Deploy the Worker (`npx wrangler deploy --config wrangler.local.toml`), verify `/health`, `/api/config`, and `/` return HTTP 200, and give me clear instructions to connect my Google Sheet on the Web Portal (entering my own OAuth Client ID & Secret if BYO OAuth is enabled) and sign in with the official Bitwarden browser extension / app.

Strict rule: Never store my secrets, Cloudflare account_id, database_id, or OAuth secret in any tracked Git file, and never echo secrets back to chat.
```

3. When the AI pauses and asks you to click **"Allow"** in the Cloudflare browser login tab or paste your Google OAuth Client ID/Secret into the terminal prompt, follow its exact instructions.

---

## Option B — Connect to an Existing Shared Worker URL (1 Minute)

If you want to connect to the public instance (**`https://pass.idma.dev`**, Cloudflare `workers.dev` backup: **`https://sheetwarden.gafaba.workers.dev`**) or another shared **Hugo Password Manager** server URL, you do **not** need to deploy Cloudflare infrastructure! Just paste this short prompt so your AI walks you through creating your own Google OAuth Client ID & connecting Bitwarden:

```text
I want to connect to Hugo Password Manager at: https://pass.idma.dev (backup: https://sheetwarden.gafaba.workers.dev)
# Or replace with my team's shared server URL
Reference docs: https://github.com/iDMA-dev/SheetWarden/blob/main/docs/en/CONNECT_BITWARDEN_CLIENTS.md

Please walk me through:
1. Creating my own Google Cloud OAuth 2.0 Web Client (with drive.file scope and Authorized Redirect URIs for both primary and backup URLs shown on the portal), entering my Client ID & Secret in the portal, and creating a dedicated folder + Google Sheet on my personal Google Drive.
2. Installing the official Bitwarden browser extension (Chrome/Edge/Firefox) and desktop app (Windows/macOS), switching it to Self-hosted with the primary Server URL, and creating my account using the same Google email.
3. Switching KDF algorithm to Argon2id and optionally enabling 2FA TOTP for extra security (plus how to switch to the Backup Server URL if needed).
```

---

## Safety Checklist (Read Before Starting)

Even when an AI sets everything up for you, keep these rules in mind:

- **Never share your Bitwarden Master Password** with any AI, friend, or server admin — your Bitwarden app encrypts everything locally before it reaches the network.
- **Never commit or upload** `apps/bitwarden-worker/wrangler.local.toml` or `.dev.vars` to any public repository.
- **Check the Google consent screen:** Verify it only asks for `openid`, `email`, and `drive.file` (*See, edit, create, and delete only the specific Google Drive files you use with this app*), **not** full Drive access.
- **Save your Google Sheet & 2FA Recovery Code:** Back up your Bitwarden TOTP Recovery Code offline so you never lock yourself out.
