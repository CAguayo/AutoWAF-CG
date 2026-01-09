#!/usr/bin/env python3
"""
Clear Locked Objects - CloudGuard WAF Session Management Tool

Clears locked objects by discarding all active sessions.
This forcefully unlocks all assets that may be stuck in a locked state.

WARNING: This affects ALL active administrator sessions. Use with caution.
         Only use when you know there are stuck locks from abandoned sessions.

Usage:
    python3 clear_locks.py              # Discard all sessions
    python3 clear_locks.py --confirm    # Skip confirmation prompt
"""

import argparse
import os
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from waf_client import CloudGuardWAFClient


def load_credentials():
    """Load CloudGuard credentials from .env file or environment."""
    # Try .env file first
    env_file = Path('.env')
    if env_file.exists():
        with open(env_file) as f:
            for line in f:
                if '=' in line and not line.startswith('#'):
                    key, val = line.strip().split('=', 1)
                    os.environ[key] = val
    
    client_id = os.getenv('WAF_CLIENT_ID')
    client_secret = os.getenv('WAF_CLIENT_SECRET')
    
    if not client_id or not client_secret:
        print("❌ Error: WAF_CLIENT_ID and WAF_CLIENT_SECRET not found")
        print("\nSet them via:")
        print("  1. .env file (WAF_CLIENT_ID=... WAF_CLIENT_SECRET=...)")
        print("  2. Environment variables (export WAF_CLIENT_ID=...)")
        sys.exit(1)
    
    return client_id, client_secret


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Clear locked objects in CloudGuard WAF by discarding all sessions',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 clear_locks.py
    Shows locked assets and asks for confirmation before clearing
  
  python3 clear_locks.py --confirm
    Clears all locks without asking for confirmation
  
  python3 clear_locks.py --show-only
    Shows locked assets without clearing them
        """
    )
    
    parser.add_argument(
        '--confirm',
        action='store_true',
        help='Skip confirmation prompt'
    )
    
    parser.add_argument(
        '--show-only',
        action='store_true',
        help='Show locked assets without clearing them'
    )
    
    args = parser.parse_args()
    
    try:
        # Load credentials
        client_id, client_secret = load_credentials()
        
        # Initialize client
        client = CloudGuardWAFClient(
            client_id=client_id,
            client_secret=client_secret
        )
        
        print("🔌 Connecting to Infinity Portal...")
        client.authenticate()
        print("✅ Authentication successful\n")
        
        # Get all assets (including locked ones)
        print("📋 Fetching assets...")
        all_assets = client.get_assets(include_locked=True)
        
        # Find locked assets
        locked_assets = [a for a in all_assets if a.get('objectStatus') == 'Locked']
        
        if not locked_assets:
            print("\n✅ No locked assets found - everything is clean!")
            return 0
        
        # Show locked assets
        print(f"\n🔒 Found {len(locked_assets)} locked asset(s):\n")
        for asset in locked_assets:
            print(f"   • {asset.get('name')}")
            print(f"     ID: {asset.get('id')}")
            print(f"     Type: {asset.get('assetType')}")
            print()
        
        # If show-only, stop here
        if args.show_only:
            print("(Use 'python3 clear_locks.py' to clear these locks)")
            return 0
        
        # Ask for confirmation
        if not args.confirm:
            print("⚠️  This will discard all active administrator sessions!")
            print("    (Affects ALL users currently making changes)\n")
            response = input("Clear all locks? (yes/no): ").strip().lower()
            if response != 'yes':
                print("\n✋ Cancelled - no changes made")
                return 0
        
        # Discard all sessions
        print("\n🔓 Clearing locks...")
        result = client.discard_all_sessions()
        
        if result:
            print("✅ All locks cleared successfully!")
            print("\n📝 Summary:")
            print(f"   • {len(locked_assets)} locked asset(s) were unlocked")
            print("   • All active sessions were discarded")
            print("   • Administrators may need to refresh their portals")
            return 0
        else:
            print("❌ Failed to clear locks")
            return 1
    
    except Exception as e:
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
