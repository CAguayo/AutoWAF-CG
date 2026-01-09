#!/usr/bin/env python3
"""
CloudGuard WAF Asset Discovery Tool

Discovers configuration details for a CloudGuard WAF asset by name.
Shows basic info, associated profiles/agents, exposed URLs, upstream/backend configuration,
proxy & connection settings (timeouts, host headers), and associated policies.

The PROXY & CONNECTION SETTINGS section displays all modifiable properties that can be
updated using the update_asset_properties.py script, including:
  • connectTimeout (connection timeout in seconds)
  • readTimeout (read timeout in seconds)
  • proxySendTimeout (proxy send timeout in seconds)
  • isSetHeader (whether Host header override is enabled)
  • setHeader (custom Host header value)

Usage:
    python3 discover_asset.py <asset_name>
    
Example:
    python3 discover_asset.py "app-dev-seekout-io"
"""

import sys
import os
import json
from src.waf_client import CloudGuardWAFClient


def load_credentials():
    """Load CloudGuard credentials from .env file."""
    with open('.env') as f:
        for line in f:
            if '=' in line and not line.startswith('#'):
                key, val = line.strip().split('=', 1)
                os.environ[key] = val
    
    client_id = os.getenv('WAF_CLIENT_ID')
    client_secret = os.getenv('WAF_CLIENT_SECRET')
    
    if not client_id or not client_secret:
        print("❌ Error: WAF_CLIENT_ID and WAF_CLIENT_SECRET not found in .env")
        sys.exit(1)
    
    return client_id, client_secret


def discover_asset(client, asset_name):
    """Discover detailed configuration for an asset."""
    
    # Find the asset (includes locked assets by default)
    asset = client.get_asset_by_name(asset_name, include_locked=True)
    if not asset:
        print(f"❌ Asset '{asset_name}' not found")
        print()
        print("Available assets:")
        all_assets = client.get_assets(include_locked=True)
        for a in all_assets:
            lock_status = " 🔒" if a.get('objectStatus') == 'Locked' else ""
            print(f"  • {a.get('name')}{lock_status}")
        return False
    
    asset_id = asset.get('id')
    
    # Print discovery results
    print("=" * 80)
    print(f"CLOUDGUARD WAF ASSET DISCOVERY: {asset_name}")
    print("=" * 80)
    print()
    
    # Basic information
    print("📋 BASIC INFORMATION")
    print("-" * 80)
    print(f"Name:           {asset.get('name')}")
    print(f"Asset ID:       {asset_id}")
    print(f"Asset Type:     {asset.get('assetType')}")
    
    # Profiles/Agents
    profiles = asset.get('profiles', [])
    if profiles:
        profile_names = [p.get('name') for p in profiles]
        print(f"Profiles:       {', '.join(profile_names)}")
    else:
        print(f"Profiles:       (none)")
    print()
    
    # Exposed URLs
    print("🌐 EXPOSED URLs")
    print("-" * 80)
    urls = asset.get('URLs', [])
    if urls:
        for url_obj in urls:
            print(f"  • {url_obj.get('URL')}")
    else:
        print("  (None)")
    print()
    
    # Upstream/Backend
    print("⚙️  UPSTREAM/BACKEND CONFIGURATION")
    print("-" * 80)
    upstream = asset.get('upstreamURL')
    if upstream:
        print(f"  Upstream URL:   {upstream}")
    else:
        print("  (No upstream URL configured)")
    print()
    
    # Proxy Settings (Connection/Read Timeouts, Host Header)
    print("🔧 PROXY & CONNECTION SETTINGS")
    print("-" * 80)
    proxy_settings = asset.get('proxySetting', [])
    if proxy_settings:
        # Group by key to show current values
        settings_dict = {}
        for setting in proxy_settings:
            key = setting.get('key')
            value = setting.get('value')
            if key not in settings_dict:
                settings_dict[key] = value
        
        for key in sorted(settings_dict.keys()):
            print(f"  {key}: {settings_dict[key]}")
        
        print()
        print("  💡 These settings can be modified via update_asset_properties.py:")
        print(f"     python3 update_asset_properties.py '{asset_name}' \\")
        print(f"       --connect-timeout 180 \\")
        print(f"       --read-timeout 180 \\")
        print(f"       --proxy-send-timeout 180 \\")
        print(f"       --host-header 'backend.example.com'")
    else:
        print("  (No proxy settings configured)")
        print()
        print("  💡 Configure proxy settings via update_asset_properties.py:")
        print(f"     python3 update_asset_properties.py '{asset_name}' \\")
        print(f"       --connect-timeout 180 \\")
        print(f"       --read-timeout 180")
    print()
    
    # Trusted Sources / Source Identifiers
    print("🔐 TRUSTED SOURCES")
    print("-" * 80)
    print("  Note: Shows API-accessible trusted sources (TrustedSourceBehavior).")
    print("        UI-configured trusted sources may not be visible here.")
    print()
    
    # Get behaviors (includes TrustedSourceBehavior with IP whitelist)
    behaviors = client.get_behaviors_for_asset(asset_id)
    trusted_source_behaviors = [b for b in behaviors if b.get('name') == 'Trusted Sources']
    
    if trusted_source_behaviors:
        for behavior in trusted_source_behaviors:
            sources = behavior.get('sourcesIdentifiers', [])
            if sources:
                print("  API-Managed IP Whitelist:")
                for source in sources:
                    print(f"    • {source}")
            else:
                print("  (No IP sources configured)")
        print()
        print("  💡 Manage trusted sources via update_asset_properties.py:")
        print(f"     python3 update_asset_properties.py '{asset_name}' \\")
        print(f"       --add-source-ip '192.168.1.100' \\")
        print(f"       --add-source-ip '10.0.0.0/8'")
    else:
        # Fall back to showing source identifiers (user ID method)
        source_identifiers = asset.get('sourceIdentifiers', [])
        if source_identifiers:
            for identifier in source_identifiers:
                identifier_type = identifier.get('sourceIdentifier', 'Unknown')
                values = identifier.get('values', [])
                
                print(f"  User ID Method: {identifier_type}")
                if values:
                    print("    Values:")
                    for val in values:
                        identifier_value = val.get('IdentifierValue', '')
                        if identifier_value:
                            print(f"      • {identifier_value}")
                else:
                    print(f"    (no custom values)")
            print()
            print("  💡 Configure trusted sources via update_asset_properties.py:")
            print(f"     python3 update_asset_properties.py '{asset_name}' \\")
            print(f"       --add-source-ip '192.168.1.100'")
        else:
            print("  (No trusted sources configured)")
            print()
            print("  💡 Configure trusted sources via update_asset_properties.py:")
            print(f"     python3 update_asset_properties.py '{asset_name}' \\")
            print(f"       --add-source-ip '192.168.1.100'")
    print()
    
    # Try to discover security policies
    print()
    
    # Full JSON representation
    print("=" * 80)
    print("FULL ASSET CONFIGURATION (JSON)")
    print("=" * 80)
    print(json.dumps(asset, indent=2))
    print()
    
    return True


def main():
    """Main entry point."""
    if len(sys.argv) < 2:
        print("Usage: python3 discover_asset.py <asset_name>")
        print()
        print("Example:")
        print("  python3 discover_asset.py 'app-dev-seekout-io'")
        sys.exit(1)
    
    asset_name = sys.argv[1]
    
    # Load credentials
    client_id, client_secret = load_credentials()
    
    # Create client and authenticate
    client = CloudGuardWAFClient(client_id, client_secret)
    try:
        client.authenticate()
    except Exception as e:
        print(f"❌ Authentication failed: {e}")
        sys.exit(1)
    
    # Discover asset
    if discover_asset(client, asset_name):
        print("✅ Discovery complete")
    else:
        sys.exit(1)


if __name__ == '__main__':
    main()
