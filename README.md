# CloudGuard WAF Automation Tools

Standalone CLI tools for managing CloudGuard WAF assets via the GraphQL API.

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Credentials
```bash
cp .env.example .env
# Edit .env with your CloudGuard API Client ID & Secret
```

### 3. Test Connection
```bash
python3 discover_asset.py "app-seekout-io"
```

## Tools

**autowaf.py** - Main asset management
- `list` - Show all assets
- `delete --name ASSET` - Delete asset
- `enforce` - Publish changes

**discover_asset.py** - Asset details
- Shows configuration, URLs, profiles, policies

**clear_locks.py** - Lock management
- `--confirm` - Clear all locked assets

## Documentation

- `TOOL_SHARING_GUIDE.md` - Complete setup guide
- `SHARING_CHECKLIST.md` - Quick reference
- `requirements.txt` - Dependencies

## Requirements

- Python 3.7+
- Network access to api.infinity.checkpoint.com
- Valid CloudGuard API credentials
