# Introduction

This PAM module integrates SSH certificate-based authentication with Secuird for fine-grained sudo access control. It validates SSH certificates against a trusted CA, then queries Secuird to determine if the user has sudo privileges based on their department and organization membership.

**How it works:**
1. User logs in via SSH using an SSH certificate (signed by trusted CA)
2. User runs `sudo` command
3. PAM module intercepts the sudo request and:
   - Extracts the SSH certificate from the forwarded ssh-agent
   - Validates the certificate against `/etc/ssh/trusted_user_ca`
   - Sends certificate serial to Secuird API
   - Secuird returns whether user can sudo
4. If authorized, sudo proceeds without password
5. If not authorized, falls back to password prompt (via `pam_unix.so`)

---
## Setup Instructions

### Step 1: Get the Trusted CA Public Key

Option A: **From Secuird Dashboard**
- Navigate to Settings → SSH CA
- Copy the CA public key
- Save it to `/etc/ssh/trusted_user_ca`:
  ```bash
  echo "ssh-ed25519 AAAAC3NzaC1..." | sudo tee /etc/ssh/trusted_user_ca
  sudo chmod 644 /etc/ssh/trusted_user_ca
  ```

Option B: **Via Secuird API**
```bash
TOKEN=$(cat ~/.secuird/token_cache.json | python3 -c "import sys,json;print(json.load(sys.stdin)['token'])")
curl -s http://SECUIRD_API/api/v1/ssh/ca/public-key \
  -H "Authorization: Bearer $TOKEN" | \
  python3 -c "import sys,json;print(json.load(sys.stdin)['data']['public_key'].strip())" \
  | sudo tee /etc/ssh/trusted_user_ca
sudo chmod 644 /etc/ssh/trusted_user_ca
```

### Step 2: Configure SSHD

Add to `/etc/ssh/sshd_config`:

```
TrustedUserCAKeys /etc/ssh/trusted_user_ca
```

Reload sshd:
```bash
sudo systemctl reload sshd
```

### Step 3: Build PAM Module


```bash
docker run --rm -v "$(pwd):/workspace" -w /workspace golang:1.20 bash -c "apt-get update && apt-get install -y libpam0g-dev && go build -buildmode=c-shared -buildvcs=false -o pam_ussh.so"
```

The binary `pam_ussh.so` will appear in your current directory.
### Step 4: Install PAM Module

```bash
sudo cp pam_ussh.so /usr/lib/x86_64-linux-gnu/security/pam_ussh.so
```

**Note:** Location varies by OS:
- Ubuntu/Debian: `/usr/lib/x86_64-linux-gnu/security/`
- RHEL/CentOS: `/lib64/security/`
- macOS: `/usr/local/lib/pam/`

Verify:
```bash
ls -l /usr/lib/x86_64-linux-gnu/security/pam_ussh.so
```

### Step 5: Install PAM Runtime

```bash
sudo apt install -y libpam-runtime
```

### Step 6: Configure PAM for Sudo

Replace `/etc/pam.d/sudo` with:

```
#%PAM-1.0
auth    sufficient    pam_ussh.so ca_file=/etc/ssh/trusted_user_ca
auth    required      pam_unix.so
@include common-account
@include common-session-noninteractive
```

This means:
- `pam_ussh.so` with `sufficient` → if cert validates and user is authorized, grant sudo
- `pam_unix.so` with `required` → fallback to password if pam_ussh fails

### Step 7: Configure Sudoers

Allow sudo to preserve SSH_AUTH_SOCK and Secuird credentials:

```bash
echo 'Defaults    env_keep += "SSH_AUTH_SOCK SSH_AGENT_PID SECUIRD_API_URL SECUIRD_API_KEY"' | sudo tee -a /etc/sudoers
echo 'Defaults    timestamp_timeout=0' | sudo tee -a /etc/sudoers
```
The Line `timestamp_timeout=0` enforces to call SECUIRD for checking sudo access everytime instead of 15 min PAM Cache

### Step 8: Set Environment Variables

Add to `/etc/environment`:

```bash
echo "SECUIRD_API_URL=http://10.254.0.1:5000" | sudo tee -a /etc/environment
echo "SECUIRD_API_KEY=YOUR_API_KEY_HERE" | sudo tee -a /etc/environment
```

Or export in your shell before running sudo:
```bash
export SECUIRD_API_URL=http://10.254.0.1:5000
export SECUIRD_API_KEY=YOUR_API_KEY_HERE
ssh -A user@host "sudo whoami"
```

---

## Signing SSH Certificates

Before you can use sudo with this PAM module, you need to have a valid SSH certificate signed by Secuird's CA.

### Option 1: Via Secuird Dashboard

1. Log into Secuird Dashboard
2. Navigate to SSH Keys → My Keys
3. Add your SSH public key (if not already added)
4. Click "Request Certificate"
5. Select principals and expiry
6. Download the certificate or copy to your machine

### Option 2: Via Secuird CLI

Use the provided CLI tool to automatically request and sign a certificate:

**Initial setup:**
```bash
# Navigate to your Secuird API directory
cd /path/to/secuird-api
python3 client/secuird-cli.py -r  # Request cert (will open browser for login)
```

**Refresh certificate (every 5 hours):**
```bash
python3 client/secuird-cli.py -r -f  # Force renewal
```

This automatically:
- Signs a new cert from Secuird API
- Writes to `/tmp/ssh-cert` for SSH logins
- Writes to `~/.ssh/id_ed25519-cert.pub` for agent forwarding
- Reloads the SSH agent with the new cert

**Verify certificate is loaded:**
```bash
ssh-add -L | grep -i cert
```

---

## Troubleshooting

### Debug Logging

The PAM module logs detailed info to `/tmp/pam_ussh.log`:

```bash
ssh -A user@host "sudo whoami"
sudo tail -f /tmp/pam_ussh.log
```

Look for:
- `certificate signed by unrecognized authority` → CA mismatch (update `/etc/ssh/trusted_user_ca`)
- `no valid certs found` → cert validation failed (check principals, expiry, signature)
- `Sudo verification failed` → Gatehouse API error (check credentials, network)
- `Sudo check passed` → Success!


---

## Architecture


### Flow Diagram

```
sudo whoami
    ↓
PAM intercepts (pam_ussh.so)
    ↓
authenticate()
    ├─ Connect to SSH_AUTH_SOCK
    ├─ List keys from agent
    ├─ Extract SSH certificate
    ├─ Validate cert against /etc/ssh/trusted_user_ca
    └─ auth_via_gh()
         ↓
    VerifySudoWithSecuird()
         ↓
    POST /api/v1/sudo/check
    {cert_serial: 1772801191487}
         ↓
    Secuird checks user's dept
         ↓
    Returns {can_sudo: true}
         ↓
    PAM_SUCCESS → sudo executes
```

---

### API Reference

### Secuird Endpoint: `/api/v1/sudo/check`

**Request:**
```bash
POST http://SECUIRD_API/api/v1/sudo/check
Content-Type: application/json
Authorization: Bearer <API_KEY>

{
  "api_key": "YOUR_API_KEY",
  "certificate_serial": "1772801191487"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "can_sudo": true,
    "user_id": "4dc72d8f-71b4-4b26-8c53-e546f6540ee9"
  }
}
```

---