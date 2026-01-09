# CloudGuard WAF Tools - Sharing & Setup Guide

## Tools Included

1. **autowaf.py** - Main CLI automation tool for asset management
2. **discover_asset.py** - Asset discovery and details tool
3. **clear_locks.py** - Session lock management tool

## Dependencies

### Python Version
- **Python 3.7+** (tested on 3.9+)

### Required Python Packages
```
requests>=2.28.0
urllib3>=1.26.0
python-dotenv>=0.21.0  (optional, for .env file support)
```

### Installation
```bash
pip install requests urllib3 python-dotenv
```

### External Dependencies
- **None** - All tools are self-contained Python scripts
- No database required
- No system packages needed

## Required Files & Structure

Minimal directory structure:
```
.
├── .env                    # Credentials file (you create this)
├── autowaf.py
├── discover_asset.py
├── clear_locks.py
└── src/
    ├── waf_client.py
    └── waf_asset_manager.py
```

## Setup Instructions

### 1. Create .env Credentials File

In the same directory as the scripts, create `.env`:

```bash
cat > .env << 'EOF'
WAF_CLIENT_ID=your_client_id_here
WAF_CLIENT_SECRET=your_client_secret_here
EOF

chmod 600 .env  # Restrict file permissions
```

**Get your credentials from CloudGuard Portal:**
- Log in → Settings → API Clients
- Create/copy your Client ID and Secret
- Store securely - never commit to version control

### 2. Install Dependencies

```bash
pip install requests urllib3 python-dotenv
```

Or use requirements.txt:
```bash
# Create requirements.txt
cat > requirements.txt << 'EOF'
requests>=2.28.0
urllib3>=1.26.0
python-dotenv>=0.21.0
EOF

pip install -r requirements.txt
```

### 3. Make Scripts Executable

```bash
chmod +x autowaf.py discover_asset.py clear_locks.py
```

## Quick Start

### Discover an Asset
```bash
python3 discover_asset.py "asset-name"
```
Shows all details, URLs, profiles, and configuration for an asset.

### List All Assets
```bash
python3 autowaf.py list
```
Shows all managed WAF assets with their status.

### Delete an Asset
```bash
python3 autowaf.py delete --name "asset-name"
```
Removes an asset from CloudGuard WAF.

### Enforce Profile
```bash
python3 autowaf.py enforce
```
Publishes all pending changes to the WAF profile.

### Clear Locked Assets
```bash
python3 clear_locks.py --confirm
```
Forcefully unlocks any stuck assets (affects all sessions).

## Minimal Documentation Template

**For your team:**

---

## CloudGuard WAF Automation Tools

### Prerequisites
- Python 3.7+
- Network access to Infinity Portal (api.infinity.checkpoint.com)
- Valid CloudGuard API credentials

### Setup (5 minutes)
1. Install Python packages: `pip install requests urllib3 python-dotenv`
2. Create `.env` file with credentials:
   ```
   WAF_CLIENT_ID=your_id
   WAF_CLIENT_SECRET=your_secret
   ```
3. Make scripts executable: `chmod +x *.py`

### Usage
```bash
# View asset details
python3 discover_asset.py "app-name"

# List all assets
python3 autowaf.py list

# Delete asset
python3 autowaf.py delete --name "app-name"

# Clear locks
python3 clear_locks.py --confirm
```

### Troubleshooting
- **"Missing environment variables"** → Check `.env` file exists and has correct credentials
- **"Asset not found"** → Use `autowaf.py list` to see available assets
- **"Request failed: 401"** → Credentials are invalid or expired

---

## File Manifest for Sharing

**Required to include:**
- ✅ autowaf.py
- ✅ discover_asset.py
- ✅ clear_locks.py
- ✅ src/waf_client.py
- ✅ src/waf_asset_manager.py

**Optional but helpful:**
- 📄 TOOL_SHARING_GUIDE.md (this file)
- 📄 requirements.txt (pip dependencies)
- 📄 .env.example (template for credentials)

**Do NOT include:**
- ❌ .env (contains real credentials)
- ❌ __pycache__/ (Python cache)
- ❌ .git/ (version control)
- ❌ *.pyc (compiled Python)

## Environment Variables

The tools use these environment variables (via .env or system):

| Variable | Required | Source |
|----------|----------|--------|
| `WAF_CLIENT_ID` | Yes | CloudGuard Portal Settings → API Clients |
| `WAF_CLIENT_SECRET` | Yes | CloudGuard Portal Settings → API Clients |

The API endpoint is automatically configured for CloudGuard SaaS:
- **API Host:** api.infinity.checkpoint.com (hardcoded)
- **GraphQL Endpoint:** /app/waf/graphql/v1
- **Auth Endpoint:** /auth/external

## Deployment Checklist

- [ ] Python 3.7+ installed
- [ ] Dependencies installed: `pip install -r requirements.txt`
- [ ] `.env` file created with valid credentials
- [ ] Scripts are executable (`chmod +x *.py`)
- [ ] Test basic connection: `python3 discover_asset.py "any-asset-name"`
- [ ] All 5 files present (3 scripts + 2 src modules)

## Support & Troubleshooting

**Script fails to run:**
```bash
# Check Python version
python3 --version

# Check imports are available
python3 -c "import requests; print('OK')"

# Check credentials are readable
cat .env
```

**API connection issues:**
```bash
# Verify network access
curl -I https://api.infinity.checkpoint.com/auth/external

# Check credentials validity in Portal
# Settings → API Clients → Verify client exists
```

**Asset not found:**
```bash
python3 autowaf.py list  # See all available assets
python3 discover_asset.py "asset-name"  # Check exact name
```
