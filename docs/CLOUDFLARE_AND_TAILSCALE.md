# Cloudflare & Tailscale Dual-Path Security Architecture

## Separation of Responsibilities
| Plane | Technology | Purpose | Public Exposure |
|-------|------------|---------|-----------------|
| **Private Admin Plane** | **Tailscale** (`tailscale0`) | SSH emergency maintenance, direct host debugging | **Never exposed publicly** |
| **Public App & Gateway Plane** | **Cloudflare Tunnel + Access + Workers + WAF** | Web Dashboard, Workers API, protected public services (e.g., Immich) | Protected by Cloudflare Edge |

Do NOT expose SSH (`22/tcp`) or the Python Agent Local API (`127.0.0.1:8787`) directly to the public internet.

---

## 1. Tailscale Setup (Private Admin Network)
1. Install and authenticate Tailscale on Debian 13:
   ```bash
   tailscale up --ssh
   tailscale ip -4
   ```
2. Restrict SSH to Tailscale interface / subnet via UFW (verify before enabling to avoid lockout!):
   ```bash
   sudo ufw allow in on tailscale0 to any port 22 proto tcp
   sudo ufw deny 22/tcp
   ```
3. Keep `PermitRootLogin prohibit-password` and `PasswordAuthentication no` in `/etc/ssh/sshd_config`.

---

## 2. Cloudflare Workers API & D1 Setup
```bash
cd workers
npm ci
npx wrangler d1 create server_master_db
# Update database_id in workers/wrangler.toml
npx wrangler d1 migrations apply server_master_db --remote
npx wrangler secret put AGENT_SHARED_SECRET
npx wrangler secret put DASHBOARD_AUTH_TOKEN
npx wrangler deploy
```
Set `CLOUDFLARE_API_URL` and matching `AGENT_SHARED_SECRET` in the server `.env`. The Python agent initiates outbound HTTPS requests only, signing payloads with HMAC-SHA256 + timestamp + nonce.

---

## 3. Cloudflare Tunnel & Access (Dashboard Protection)
1. Install `cloudflared` and create a tunnel routing `dashboard.yourdomain.com` -> `http://127.0.0.1:8787` (or static Pages + Workers API).
2. Enable **Cloudflare Access** Zero Trust policy requiring owner email/OTP/IdP authentication before requests reach the Dashboard or Workers API.
3. Enable **Cloudflare WAF & Rate Limiting Rules**:
   - Managed WAF rulesets + Bot Fight Mode
   - Edge rate limiting on `/api/*` endpoints
   - Note: Local `ufw`/`nftables` rules alone cannot stop volumetric DDoS attacks; volumetric mitigation must happen upstream at Cloudflare's edge.
