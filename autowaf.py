#!/usr/bin/env python3
"""
AutoWAF - CloudGuard WAF Automation Tool

Automate CloudGuard WAF asset creation and management via CLI.
Supports individual asset creation, bulk import, and configuration management.
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, Any

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from waf_client import CloudGuardWAFClient
from waf_asset_manager import WAFAssetManager


def load_config() -> Dict[str, Any]:
    """Load configuration from environment variables."""
    config = {
        'client_id': os.getenv('WAF_CLIENT_ID'),
        'client_secret': os.getenv('WAF_CLIENT_SECRET'),
    }
    
    # Validate required config
    missing = [k for k, v in config.items() if not v]
    if missing:
        print(f"Error: Missing environment variables: {', '.join(missing)}")
        print("\nRequired environment variables:")
        print("  WAF_CLIENT_ID - Your Infinity Portal Client ID")
        print("  WAF_CLIENT_SECRET - Your Infinity Portal Client Secret")
        print("\nTip: Create a .env file with these variables")
        print("\nNote: The API automatically connects to Infinity Portal infrastructure")
        sys.exit(1)
    
    return config


def cmd_create(args) -> None:
    """Create a new asset."""
    config = load_config()
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Prepare asset data (urls is required instead of address)
        asset_data = {
            'name': args.name,
            'urls': [f'https://{args.incoming_hostname}'],  # Expand to https://hostname
            'assetType': args.type,
            'upstreamURL': f'https://{args.backend_hostname}',  # Backend hostname as upstream URL
            'profile': args.profile,  # WAF SaaS Profile
            'region': args.region,  # US East (or other region)
            'connectTimeout': args.connect_timeout,  # 180s default
            'readTimeout': args.read_timeout  # 180s default
        }
        
        if args.comment:
            asset_data['comment'] = args.comment
        
        # Create asset (with upsert support)
        manager = WAFAssetManager(client)
        
        # Determine if this is a dry-run
        if args.dry_run:
            print(f"[DRY RUN] Would create/update asset: {args.name}")
            print(f"  Incoming Hostname: https://{args.incoming_hostname}")
            print(f"  Backend Hostname: https://{args.backend_hostname}")
            print(f"  Profile: {args.profile}")
            print(f"  Region: {args.region}")
            print(f"  Connect Timeout: {args.connect_timeout}s")
            print(f"  Read Timeout: {args.read_timeout}s")
            print(f"  Type: {args.type}")
            if args.comment:
                print(f"  Comment: {args.comment}")
            print("\n✓ Dry run completed (no changes made)")
            return
        
        # Use upsert mode (idempotent by default)
        print(f"{'Creating' if not args.upsert else 'Creating or updating'} asset: {args.name}")
        
        # Create or update with upsert support
        if args.upsert:
            # Use create_or_update_asset for idempotency
            client.authenticate()  # Ensure authenticated
            result = client.create_or_update_asset(
                name=asset_data['name'],
                urls=asset_data['urls'],
                upstream_url=asset_data.get('upstreamURL'),
                asset_type=asset_data['assetType'],
                profile=asset_data.get('profile'),
                region=asset_data.get('region'),
                connect_timeout=asset_data.get('connectTimeout'),
                read_timeout=asset_data.get('readTimeout')
            )
        else:
            # Use legacy create_asset (may create duplicates)
            result = manager.create_asset(asset_data, publish=False, upsert=False)
        
        # Associate profile with asset
        asset_id = result.get('id')
        if asset_id and args.profile:
            try:
                client.add_profile_to_asset(asset_id, args.profile)
                print(f"✓ Associated profile: {args.profile}")
            except Exception as e:
                print(f"⚠ Warning: Could not associate profile: {str(e)}")
        
        print(f"✓ Asset {'updated' if args.upsert else 'created'} successfully!")
        print(f"\nAsset Details:")
        print(f"  ID: {result.get('id')}")
        print(f"  Name: {result.get('name')}")
        print(f"  Incoming Hostname: https://{args.incoming_hostname}")
        print(f"  Backend Hostname: https://{args.backend_hostname}")
        print(f"  Profile: {args.profile}")
        print(f"  Region: {args.region}")
        print(f"  Connect Timeout: {args.connect_timeout}s")
        print(f"  Read Timeout: {args.read_timeout}s")
        
        # Publish changes
        if args.publish:
            client.publish_changes(
                description=f"Asset {'updated' if args.upsert else 'created'}: {args.name}"
            )
            print(f"\n✓ Changes published successfully")
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_list(args) -> None:
    """List all assets."""
    config = load_config()
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Get assets, filtered by profile if specified
        manager = WAFAssetManager(client)
        print("Fetching assets...")
        
        # Build profile filter list
        profiles = None
        if hasattr(args, 'profile') and args.profile:
            profiles = [args.profile]
            print(f"Filtering by profile: '{args.profile}'")
        
        assets = manager.list_assets(profiles=profiles)
        
        if not assets:
            print("No assets found")
            return
        
        # Apply name filter if specified
        if hasattr(args, 'name') and args.name:
            assets = manager.filter_assets(assets, name=args.name)
            print(f"Filtering by name: '{args.name}'")
        
        print(f"\nFound {len(assets)} asset(s):\n")
        
        for asset in assets:
            print(f"  ID: {asset.get('id')}")
            print(f"  Name: {asset.get('name')}")
            print(f"  Type: {asset.get('assetType')}")
            
            # Show status if present (indicates if visible in UI or not)
            status = asset.get('objectStatus')
            state = asset.get('state')
            if status or state:
                status_str = f"{status}" if status else ""
                state_str = f"{state}" if state else ""
                combined = ", ".join(filter(None, [status_str, state_str]))
                print(f"  Status: {combined}")
            print()
        
        # Save to file if requested
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(assets, f, indent=2)
            print(f"✓ Assets saved to {args.output}")
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_import(args) -> None:
    """Import assets from JSON file."""
    config = load_config()
    
    if not os.path.exists(args.file):
        print(f"✗ File not found: {args.file}", file=sys.stderr)
        sys.exit(1)
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Import assets
        manager = WAFAssetManager(client)
        
        # Determine operation mode
        mode_str = "Importing"
        if args.dry_run:
            mode_str += " (DRY RUN - no changes)"
        elif args.upsert:
            mode_str += " (UPSERT - idempotent, safe to rerun)"
        else:
            mode_str += " (CREATE - may create duplicates)"
        
        print(f"{mode_str}...")
        print(f"File: {args.file}")
        if args.upsert and not args.dry_run:
            print("⚠️  Idempotent mode: Existing assets will be updated, not duplicated\n")
        elif not args.upsert and not args.dry_run:
            print("⚠️  WARNING: Non-idempotent mode - may create duplicates if run again\n")
        
        results = manager.import_from_json(
            args.file, 
            publish=args.publish and not args.dry_run,
            dry_run=args.dry_run,
            upsert=args.upsert
        )
        
        print(f"\n✓ Import completed!")
        print(f"  Total assets in file: {results['total']}")
        print(f"  Created: {len(results['created'])}")
        if results.get('updated'):
            print(f"  Updated: {len(results['updated'])}")
        print(f"  Errors: {len(results['errors'])}")
        
        if results['created']:
            print(f"\n{'Created' if not args.dry_run else 'Would create'} assets:")
            for asset in results['created'][:5]:  # Show first 5
                name = asset.get('name') or asset.get('mode', 'N/A')
                asset_id = asset.get('id', 'N/A')
                print(f"  - {name} ({asset_id})")
            if len(results['created']) > 5:
                print(f"  ... and {len(results['created']) - 5} more")
        
        if results.get('updated'):
            print(f"\n{'Updated' if not args.dry_run else 'Would update'} assets:")
            for asset in results['updated'][:5]:  # Show first 5
                print(f"  - {asset.get('name')} ({asset.get('id')})")
            if len(results['updated']) > 5:
                print(f"  ... and {len(results['updated']) - 5} more")
        
        # Show proxy settings that were applied
        if results.get('proxy_settings_applied'):
            print(f"\n✓ Proxy settings applied:")
            for setting in results['proxy_settings_applied']:
                asset_name = setting['asset_name']
                settings = setting['settings']
                print(f"  - {asset_name}:")
                for key, value in settings.items():
                    print(f"      {key}: {value}")
        
        # Show source identifiers that were applied
        if results.get('source_identifiers_applied'):
            print(f"\n✓ Source identifiers applied:")
            for setting in results['source_identifiers_applied']:
                asset_name = setting['asset_name']
                identifiers = setting['identifiers']
                print(f"  - {asset_name}:")
                for identifier in identifiers:
                    src_id = identifier.get('sourceIdentifier', 'Unknown')
                    values = identifier.get('values', [])
                    values_str = f" ({', '.join(values)})" if values else ""
                    print(f"      {src_id}{values_str}")
        
        # Show trusted sources that were applied
        if results.get('trusted_sources_applied'):
            print(f"\n✓ Trusted sources applied:")
            for setting in results['trusted_sources_applied']:
                asset_name = setting['asset_name']
                sources = setting['sources']
                print(f"  - {asset_name}:")
                for source in sources:
                    print(f"      {source}")
        
        # Show practices that were applied
        if results.get('practices_applied'):
            print(f"\n✓ Practices applied:")
            for setting in results['practices_applied']:
                asset_name = setting['asset_name']
                practices = setting['practices']
                print(f"  - {asset_name}:")
                for practice in practices:
                    name = practice.get('name', 'Unknown')
                    mode = practice.get('mainMode', 'Unknown')
                    print(f"      {name} (Mode: {mode})")
        
        if results['errors']:
            print(f"\nErrors:")
            for error in results['errors'][:5]:  # Show first 5 errors
                print(f"  - {error['name']}: {error['error']}")
            if len(results['errors']) > 5:
                print(f"  ... and {len(results['errors']) - 5} more errors")
        
        if args.dry_run:
            print(f"\n✓ Dry run completed - no changes made")
            print(f"  Run again without --dry-run to apply changes")
        elif results['errors']:
            # There were errors, just publish normally
            if results.get('publish_success'):
                print(f"\n⚠ Changes published (with errors - see above)")
            elif results.get('publish_error'):
                print(f"\n✗ Publish failed: {results['publish_error']}")
                print(f"  Assets were created but not published")
            else:
                print(f"\n⚠ Publish validation failed - assets created but NOT published")
                print(f"  Check the validation errors above and fix the issues before publishing")
                print(f"  Use the CloudGuard portal UI to fix configuration issues and publish manually")
        else:
            # No errors - enforce instead of just publish
            if results.get('publish_success'):
                print(f"\n✓ Changes published successfully")
                print(f"\nEnforcing policy...")
                try:
                    enforce_result = client.enforce_policy()
                    if enforce_result:
                        print(f"✓ Policy enforced successfully")
                    else:
                        print(f"⚠ Policy enforcement initiated (check CloudGuard portal for status)")
                except Exception as e:
                    print(f"⚠ Policy enforcement failed: {str(e)}")
                    print(f"  Changes were published but enforcement may need manual action")
            elif results.get('publish_error'):
                print(f"\n✗ Publish failed: {results['publish_error']}")
                print(f"  Assets were created but not published")
            else:
                print(f"\n⚠ Publish validation failed - assets created but NOT published")
                print(f"  Check the validation errors above and fix the issues before publishing")
                print(f"  Use the CloudGuard portal UI to fix configuration issues and publish manually")
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_export(args) -> None:
    """Export assets to JSON file, optionally filtered by profile and/or name."""
    config = load_config()
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Export assets
        manager = WAFAssetManager(client)
        print(f"Exporting assets to {args.output}...")
        
        # Build profile filter list
        profiles = None
        if hasattr(args, 'profile') and args.profile:
            profiles = [args.profile]
            print(f"Filtering by profile: '{args.profile}'")
        
        # Get assets, filtered by profile if specified
        assets = manager.list_assets(profiles=profiles)
        
        # Apply name filter if specified
        if hasattr(args, 'name') and args.name:
            assets = manager.filter_assets(assets, name=args.name)
            print(f"Filtering by name: '{args.name}'")
        
        # Format assets for export
        export_format = getattr(args, 'format', 'import')
        if export_format == 'import':
            assets = manager.format_for_export(assets)
            print(f"Using import-compatible format")
        
        # Write to file
        with open(args.output, 'w') as f:
            json.dump(assets, f, indent=2)
        
        print(f"✓ Export completed! ({len(assets)} assets saved)")
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_delete(args) -> None:
    """Delete an asset."""
    config = load_config()
    
    # Get asset ID from either --id or --name
    asset_id = args.id
    
    if not asset_id and not args.name:
        print("✗ Either --id or --name is required", file=sys.stderr)
        sys.exit(1)
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # If name provided, look up the asset ID
        if args.name:
            asset = client.get_asset_by_name(args.name, include_locked=True)
            if not asset:
                print(f"✗ Asset not found: {args.name}", file=sys.stderr)
                print("\nAvailable assets:")
                all_assets = client.get_assets(include_locked=True)
                for a in all_assets:
                    lock_status = " 🔒 LOCKED" if a.get('objectStatus') == 'Locked' else ""
                    print(f"  • {a.get('name')}{lock_status}")
                sys.exit(1)
            asset_id = asset.get('id')
            print(f"Found asset: {args.name} ({asset_id})")
        
        # Delete asset
        manager = WAFAssetManager(client)
        print(f"Deleting asset: {asset_id}")
        
        if args.confirm or input("Are you sure? (yes/no): ").lower() == 'yes':
            result = manager.delete_asset(asset_id, publish=args.publish)
            if result:
                print(f"✓ Asset deleted successfully")
            else:
                print(f"✗ Failed to delete asset", file=sys.stderr)
                sys.exit(1)
        else:
            print("Cancelled")
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_enforce(args) -> None:
    """Enforce policy to unlock locked assets."""
    config = load_config()
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Enforce policy
        print("Enforcing policy to unlock assets and apply changes...")
        result = client.enforce_policy()
        if result:
            print("\n✓ Policy enforcement initiated")
            print("  This process runs asynchronously. Locked assets will be released")
            print("  and pending configuration changes will be applied to managed infrastructure.")
        else:
            print(f"✗ Failed to enforce policy", file=sys.stderr)
            sys.exit(1)
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_discard(args) -> None:
    """Discard pending changes from current session."""
    config = load_config()
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Discard changes
        print("Discarding all pending changes in current session...")
        result = client.discard_changes()
        if result:
            print("\n✓ Changes discarded successfully")
            print("  All pending changes have been abandoned")
            print("  Session locks have been released")
        else:
            print(f"✗ Failed to discard changes", file=sys.stderr)
            sys.exit(1)
    
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_discard_all(args) -> None:
    """Discard pending changes from ALL sessions (use with caution!)."""
    config = load_config()
    
    # Add confirmation prompt
    print("⚠️  WARNING: This will discard changes from ALL administrators' sessions!")
    print("This should only be used when necessary to clear stuck locks.")
    response = input("Are you sure? (type 'yes' to confirm): ")
    
    if response.lower() != 'yes':
        print("Operation cancelled.")
        sys.exit(0)
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Discard all sessions
        print("Discarding pending changes from ALL sessions...")
        result = client.discard_all_sessions()
        if result:
            print("\n✓ All sessions cleared successfully")
            print("  All pending changes from all administrators have been abandoned")
            print("  All locks have been released")
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def cmd_complete(args) -> None:
    """Complete asset configuration by applying practice settings.
    
    NOTE: Practices must be manually added to assets via portal UI first.
    This command applies practice configuration (IPS, WebAttacks settings) via API.
    
    Usage:
      # Complete configuration for all assets in a file
      ./autowaf.py complete --file skills-dev.json
      
      # Complete configuration for a specific asset
      ./autowaf.py complete --name "skills-dev-seekout-io"
    """
    config = load_config()
    
    try:
        # Initialize client and authenticate
        client = CloudGuardWAFClient(
            client_id=config['client_id'],
            client_secret=config['client_secret']
        )
        
        print("Authenticating with Infinity Portal...")
        client.authenticate()
        print("✓ Authentication successful\n")
        
        # Determine source of asset configuration
        assets_to_complete = []
        
        if args.file:
            # Load from JSON file
            if not os.path.exists(args.file):
                print(f"Error: File not found: {args.file}", file=sys.stderr)
                sys.exit(1)
            
            try:
                with open(args.file, 'r') as f:
                    data = json.load(f)
                
                # Handle both array and single object
                if isinstance(data, list):
                    assets_to_complete = data
                elif isinstance(data, dict) and 'assets' in data:
                    assets_to_complete = data['assets']
                else:
                    assets_to_complete = [data]
                
                print(f"Loaded {len(assets_to_complete)} asset(s) from {args.file}\n")
            except json.JSONDecodeError as e:
                print(f"Error: Invalid JSON in {args.file}: {e}", file=sys.stderr)
                sys.exit(1)
        
        elif args.name:
            # Fetch specific asset
            print(f"Fetching asset: {args.name}")
            asset = client.get_asset_by_name(args.name)
            if asset:
                assets_to_complete = [asset]
                print(f"✓ Found asset\n")
            else:
                print(f"Error: Asset not found: {args.name}", file=sys.stderr)
                sys.exit(1)
        
        else:
            print("Error: Must provide --file or --name", file=sys.stderr)
            sys.exit(1)
        
        # Process each asset's practices
        success_count = 0
        skipped_count = 0
        
        for asset_config in assets_to_complete:
            asset_name = asset_config.get('name')
            practices = asset_config.get('practices', [])
            
            if not practices:
                print(f"⊘ {asset_name}: No practices defined in config (skipped)")
                skipped_count += 1
                continue
            
            # Get the asset ID
            asset = client.get_asset_by_name(asset_name)
            if not asset:
                print(f"✗ {asset_name}: Asset not found")
                continue
            
            asset_id = asset.get('id')
            
            # Get all available practices for this asset
            available_practices = client.get_practices()
            
            print(f"\n📋 Configuring: {asset_name}")
            
            for practice_config in practices:
                practice_name = practice_config.get('name')
                
                # Find practice ID
                matching_practices = [p for p in available_practices if p['name'] == practice_name]
                if not matching_practices:
                    print(f"  ⊘ Practice not found: {practice_name}")
                    continue
                
                practice = matching_practices[0]
                practice_id = practice.get('id')
                
                # First, ensure the practice is added to the asset (idempotent)
                print(f"  ➕ Associating practice: {practice_name}")
                mode = practice_config.get('mode', 'Detect')
                
                add_result = client.add_practice_to_asset(
                    asset_id=asset_id,
                    practice_name=practice_name,
                    main_mode=mode
                )
                
                if add_result:
                    print(f"     ✓ Practice associated")
                else:
                    print(f"     ⚠️  Could not associate practice (may already exist)")
                
                # Update practice mode if specified
                if 'mode' in practice_config:
                    mode = practice_config['mode']
                    print(f"  🔧 Setting mode: {practice_name} → {mode}")
                    
                    result = client.update_practice_mode_for_asset(
                        asset_id=asset_id,
                        practice_id=practice_id,
                        main_mode=mode
                    )
                    
                    if result:
                        print(f"     ✓ Mode updated")
                    else:
                        print(f"     ✗ Failed to update mode")
                
                # Update practice settings if specified
                if 'settings' in practice_config:
                    settings = practice_config['settings']
                    
                    ips_settings = settings.get('IPS')
                    web_attacks_settings = settings.get('WebAttacks')
                    file_security_settings = settings.get('FileSecurity')
                    
                    if ips_settings or web_attacks_settings or file_security_settings:
                        print(f"  🔧 Updating settings: {practice_name}")
                        print(f"     ℹ️  Note: Built-in practices cannot be updated globally. Use portal UI for practice customization.")
                        # Practice settings updates are not supported for built-in practices
                        # This is a backend limitation - built-in practices are immutable at global level
            
            success_count += 1
        
        # Publish changes
        if success_count > 0 and args.publish:
            print(f"\n📤 Publishing {success_count} asset(s)...")
            if client.publish_changes():
                print("✓ Changes published successfully\n")
            else:
                print("✗ Failed to publish changes\n")
        
        # Summary
        print("\n" + "="*80)
        print("COMPLETION SUMMARY")
        print("="*80)
        print(f"Completed: {success_count}")
        if skipped_count > 0:
            print(f"Skipped: {skipped_count}")
        print()
        
    except Exception as e:
        print(f"✗ Error: {str(e)}", file=sys.stderr)
        sys.exit(1)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='AutoWAF - CloudGuard WAF Automation Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create a new asset with default WAF SaaS Profile
  ./autowaf.py create \
    --name "My App" \
    --incoming-hostname "app.example.com" \
    --backend-hostname "backend-app.internal" \
    --type WebApplication

  # Create with custom profile
  ./autowaf.py create \
    --name "My API" \
    --incoming-hostname "api.example.com" \
    --backend-hostname "backend-api.internal" \
    --type WebAPI \
    --profile "Kubernetes Agents"

  # Create with custom timeouts
  ./autowaf.py create \
    --name "My API" \
    --incoming-hostname "api.example.com" \
    --backend-hostname "backend-api.internal" \
    --type WebAPI \
    --connect-timeout 180 \
    --read-timeout 180

  # List all assets
  ./autowaf.py list --output assets.json

  # Import assets from JSON
  ./autowaf.py import --file assets.json

  # Export all assets
  ./autowaf.py export --output backup.json

  # Delete an asset
  ./autowaf.py delete --id "asset-id-123"

  # Enforce policy to unlock locked assets
  ./autowaf.py enforce

  # Complete asset configuration with practice settings
  # (Practices must be manually added via portal UI first)
  ./autowaf.py complete --file assets.json
  
  # Complete configuration for specific asset
  ./autowaf.py complete --name "skills-dev-seekout-io"

Configuration:
  Set these environment variables or create a .env file:
    WAF_CLIENT_ID - Infinity Portal Client ID
    WAF_CLIENT_SECRET - Infinity Portal Client Secret
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Create command
    create_parser = subparsers.add_parser('create', help='Create a new asset')
    create_parser.add_argument('--name', required=True, help='Asset name')
    create_parser.add_argument('--incoming-hostname', required=True, help='Incoming hostname (will be expanded to https://hostname)')
    create_parser.add_argument('--backend-hostname', required=True, help='Backend hostname (will be expanded to https://backend-hostname and used in Host header)')
    create_parser.add_argument('--type', required=True, 
                              choices=['WebApplication', 'WebAPI', 'WebServiceFlow'],
                              help='Asset type')
    create_parser.add_argument('--profile', default='WAF SaaS Profile', help='WAF profile (default: WAF SaaS Profile)')
    create_parser.add_argument('--region', default='US East', help='Region (default: US East)')
    create_parser.add_argument('--connect-timeout', type=int, default=180, help='Connection timeout in seconds (default: 180)')
    create_parser.add_argument('--read-timeout', type=int, default=180, help='Read timeout in seconds (default: 180)')
    create_parser.add_argument('--comment', help='Asset comment/description')
    create_parser.add_argument('--upsert', action='store_true', default=True,
                              help='Idempotent mode: update if exists, create if not (default: true)')
    create_parser.add_argument('--force-new', dest='upsert', action='store_false',
                              help='Force create new asset (disables idempotency, may create duplicates)')
    create_parser.add_argument('--dry-run', action='store_true',
                              help='Preview action without making changes')
    create_parser.add_argument('--publish', action='store_true', default=True,
                              help='Publish changes (default: true)')
    create_parser.add_argument('--no-publish', dest='publish', action='store_false',
                              help='Do not publish changes')
    create_parser.set_defaults(func=cmd_create)
    
    # List command
    list_parser = subparsers.add_parser('list', help='List all assets')
    list_parser.add_argument('--output', help='Save output to JSON file')
    list_parser.add_argument('--profile', help='Filter by WAF profile name')
    list_parser.add_argument('--name', help='Filter by asset name (partial match, case-insensitive)')
    list_parser.set_defaults(func=cmd_list)
    
    # Import command
    import_parser = subparsers.add_parser('import', help='Import assets from JSON file')
    import_parser.add_argument('--file', required=True, help='JSON file to import')
    import_parser.add_argument('--upsert', action='store_true', default=True,
                              help='Idempotent mode: create or update by name (default: true)')
    import_parser.add_argument('--force-new', dest='upsert', action='store_false',
                              help='Force create mode (disables idempotency, may create duplicates)')
    import_parser.add_argument('--dry-run', action='store_true',
                              help='Preview import without making changes')
    import_parser.add_argument('--publish', action='store_true', default=True,
                              help='Publish changes (default: true)')
    import_parser.add_argument('--no-publish', dest='publish', action='store_false',
                              help='Do not publish changes')
    import_parser.set_defaults(func=cmd_import)
    
    # Export command
    export_parser = subparsers.add_parser('export', help='Export assets to JSON file')
    export_parser.add_argument('--output', required=True, help='Output JSON file path')
    export_parser.add_argument('--profile', help='Filter by WAF profile name')
    export_parser.add_argument('--name', help='Filter by asset name (partial match, case-insensitive)')
    export_parser.add_argument('--format', choices=['import', 'raw'], default='import',
                              help='Export format: import (compatible with import command) or raw (GraphQL response)')
    export_parser.set_defaults(func=cmd_export)
    
    # Delete command
    delete_parser = subparsers.add_parser('delete', help='Delete an asset')
    delete_group = delete_parser.add_mutually_exclusive_group(required=True)
    delete_group.add_argument('--id', help='Asset ID to delete')
    delete_group.add_argument('--name', help='Asset name to delete')
    delete_parser.add_argument('--confirm', action='store_true',
                              help='Skip confirmation prompt')
    delete_parser.add_argument('--publish', action='store_true', default=True,
                              help='Publish changes (default: true)')
    delete_parser.add_argument('--no-publish', dest='publish', action='store_false',
                              help='Do not publish changes')
    delete_parser.set_defaults(func=cmd_delete)
    
    # Enforce command
    enforce_parser = subparsers.add_parser('enforce', help='Enforce policy to unlock locked assets')
    enforce_parser.set_defaults(func=cmd_enforce)
    
    # Discard command (discard current session changes)
    discard_parser = subparsers.add_parser('discard', help='Discard pending changes from current session')
    discard_parser.set_defaults(func=cmd_discard)
    
    # Discard all sessions command (force clear all locks)
    discard_all_parser = subparsers.add_parser('discard-all', help='⚠️  Discard pending changes from ALL sessions (use with caution!)')
    discard_all_parser.set_defaults(func=cmd_discard_all)
    
    # Complete command (apply practice settings after manual portal setup)
    complete_parser = subparsers.add_parser('complete', help='Complete asset configuration by applying practice settings')
    complete_parser_group = complete_parser.add_mutually_exclusive_group(required=True)
    complete_parser_group.add_argument('--file', help='JSON file with assets to complete')
    complete_parser_group.add_argument('--name', help='Specific asset name to complete')
    complete_parser.add_argument('--publish', action='store_true', default=True,
                                help='Publish changes (default: true)')
    complete_parser.add_argument('--no-publish', dest='publish', action='store_false',
                                help='Do not publish changes')
    complete_parser.set_defaults(func=cmd_complete)
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(0)
    
    # Load environment
    from dotenv import load_dotenv
    load_dotenv()
    
    # Execute command
    args.func(args)


if __name__ == '__main__':
    main()
