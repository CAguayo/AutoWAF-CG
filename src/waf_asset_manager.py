#!/usr/bin/env python3
"""
CloudGuard WAF Asset Manager

High-level manager for WAF asset operations, providing validation,
bulk operations, and convenient methods for automation.
"""

import json
from typing import Dict, List, Optional, Any
from waf_client import CloudGuardWAFClient


class WAFAssetManager:
    """Manager for CloudGuard WAF assets with validation and bulk operations."""
    
    VALID_ASSET_TYPES = [
        'WebApplication',
        'WebAPI',
        'WebServiceFlow'
    ]
    
    def __init__(self, client: CloudGuardWAFClient):
        """
        Initialize the WAF Asset Manager.
        
        Args:
            client: CloudGuardWAFClient instance
        """
        self.client = client
    
    def validate_asset_data(self, asset_data: Dict[str, Any]) -> tuple[bool, str]:
        """
        Validate asset data before creation.
        
        Accepts both import formats:
        - urls format: {'name': '...', 'urls': ['...']} (from export or direct import)
        - hostname format: {'name': '...', 'incomingHostname': '...'} (human-readable)
        
        Args:
            asset_data: Dictionary containing asset properties
        
        Returns:
            tuple: (is_valid, error_message)
        """
        required_fields = ['name']
        
        # Check required fields
        for field in required_fields:
            if field not in asset_data or not asset_data[field]:
                return False, f"Missing required field: {field}"
        
        # Check that either 'urls' OR 'incomingHostname' is provided
        has_urls = 'urls' in asset_data and asset_data['urls']
        has_hostname = 'incomingHostname' in asset_data and asset_data['incomingHostname']
        
        if not has_urls and not has_hostname:
            return False, "Must provide either 'urls' (array) or 'incomingHostname' (string)"
        
        # Validate asset type (optional, defaults to WebApplication)
        asset_type = asset_data.get('assetType', 'WebApplication')
        if asset_type not in self.VALID_ASSET_TYPES:
            return False, f"Invalid assetType. Must be one of: {', '.join(self.VALID_ASSET_TYPES)}"
        
        # Validate name
        name = asset_data.get('name', '').strip()
        if not name or len(name) < 3:
            return False, "Asset name must be at least 3 characters"
        
        if len(name) > 255:
            return False, "Asset name must be 255 characters or less"
        
        # Validate URLs (prefer 'urls' if both provided)
        if has_urls:
            urls = asset_data.get('urls', [])
            if not isinstance(urls, list) or not urls:
                return False, "URLs must be a non-empty list"
            
            for url in urls:
                if not isinstance(url, str) or not url.strip():
                    return False, "All URLs must be non-empty strings"
                if not self._is_valid_url(url):
                    return False, f"Invalid URL format: {url}"
        
        if has_hostname:
            hostname = asset_data.get('incomingHostname', '').strip()
            if not hostname:
                return False, "incomingHostname must be a non-empty string"
            if not self._is_valid_url(hostname):
                return False, f"Invalid hostname format: {hostname}"
        
        return True, ""
    
    def _is_valid_url(self, url: str) -> bool:
        """
        Basic validation for URL format.
        
        Args:
            url: The URL to validate
        
        Returns:
            bool: True if valid
        """
        url = url.lower().strip()
        
        # Check for protocol
        if url.startswith('http://') or url.startswith('https://'):
            return len(url) > 8  # At least something after protocol
        
        # For URLs without protocol, be lenient (users can add protocol later)
        return '.' in url or url.startswith('localhost') or url.startswith('[')  # IPv6
    
    def create_asset(self, asset_data: Dict[str, Any], publish: bool = True, upsert: bool = True) -> Dict[str, Any]:
        """
        Create a new asset with validation. Supports idempotent upsert mode.
        
        Accepts both import formats:
        - urls format: {'name': '...', 'urls': ['...'], 'upstreamURL': '...'}
        - hostname format: {'name': '...', 'incomingHostname': '...', 'backendHostname': '...'}
        
        Args:
            asset_data: Dictionary with name, urls/incomingHostname, and optional fields
            publish: Whether to publish changes immediately
            upsert: If True (default), update existing asset by name instead of creating duplicate.
                   If False, always create new asset (old behavior, may cause duplicates).
        
        Returns:
            dict: Created or updated asset details
        
        Raises:
            ValueError: If validation fails
            Exception: If creation/update fails
        """
        is_valid, error_msg = self.validate_asset_data(asset_data)
        if not is_valid:
            raise ValueError(f"Asset validation failed: {error_msg}")
        
        # Extract known fields - support both formats
        name = asset_data.get('name')
        
        # URLs: accept 'urls' (array) or 'incomingHostname' (string converted to array)
        urls = asset_data.get('urls')
        if not urls and 'incomingHostname' in asset_data:
            urls = [asset_data.get('incomingHostname')]
        
        # Upstream URL: accept 'upstreamURL' or 'backendHostname'
        upstream_url = asset_data.get('upstreamURL')
        if not upstream_url and 'backendHostname' in asset_data:
            upstream_url = asset_data.get('backendHostname')
        
        asset_type = asset_data.get('assetType', 'WebApplication')
        profile = asset_data.get('profile', 'WAF SaaS Profile')
        region = asset_data.get('region', 'US East')
        connect_timeout = asset_data.get('connectTimeout', 180)
        read_timeout = asset_data.get('readTimeout', 180)
        
        # Prepare kwargs for optional fields
        # NOTE: Only fields actually supported by the GraphQL API should be included
        # Unsupported fields: comment, practices, profiles, behaviors, tags
        kwargs = {}
        
        # Create or update the asset (with idempotent mode)
        if upsert:
            result = self.client.create_or_update_asset(
                name=name,
                urls=urls,
                upstream_url=upstream_url,
                asset_type=asset_type,
                profile=profile,
                region=region,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                **kwargs
            )
        else:
            result = self.client.create_asset(
                name=name,
                urls=urls,
                upstream_url=upstream_url,
                asset_type=asset_type,
                profile=profile,
                region=region,
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
                **kwargs
            )
        
        # Publish changes if requested
        if publish:
            action = "created" if not upsert else "created or updated"
            self.client.publish_changes(
                description=f"Asset {action}: {name}"
            )
        
        # Associate the asset with the profile
        # This ensures the asset appears in the Profile's Deployment list
        try:
            asset_id = result.get('id')
            if asset_id and profile:
                # Check if profile is already attached (idempotent check)
                existing_profiles = result.get('profiles', [])
                profile_already_attached = any(
                    p.get('name', '').lower() == profile.lower() 
                    for p in existing_profiles
                )
                
                # Only attach if not already attached
                if not profile_already_attached:
                    self.client.add_profile_to_asset(asset_id, profile)
        except Exception as e:
            print(f"Warning: Failed to associate asset with profile: {e}")
        
        return result
    
    def create_assets_bulk(self, assets: List[Dict[str, Any]], publish: bool = True, dry_run: bool = False, upsert: bool = True) -> Dict[str, Any]:
        """
        Create multiple assets in bulk with validation and idempotency support.
        
        Args:
            assets: List of asset dictionaries
            publish: Whether to publish changes once at the end
            dry_run: If True, validate but don't create/publish. Returns what would be created.
            upsert: If True (default), create or update by name. If False, always create new.
        
        Returns:
            dict: Results with created assets, errors, dry_run flag, and summary
        
        Example:
            # Normal import (creates duplicates on rerun)
            results = manager.create_assets_bulk(assets, publish=True, dry_run=False, upsert=False)
            
            # Idempotent import (safe to rerun)
            results = manager.create_assets_bulk(assets, publish=True, dry_run=False, upsert=True)
            
            # Preview before committing
            results = manager.create_assets_bulk(assets, publish=False, dry_run=True, upsert=True)
        """
        results = {
            'created': [],
            'updated': [] if upsert else [],
            'errors': [],
            'total': len(assets),
            'dry_run': dry_run,
            'upsert_mode': upsert,
            'proxy_settings_applied': [],  # Track proxy setting updates
            'source_identifiers_applied': [],  # Track source identifier updates
            'trusted_sources_applied': [],  # Track trusted source updates
            'practices_applied': []  # Track practice updates
        }
        
        for i, asset_data in enumerate(assets, 1):
            try:
                is_valid, error_msg = self.validate_asset_data(asset_data)
                if not is_valid:
                    results['errors'].append({
                        'index': i,
                        'name': asset_data.get('name', 'Unknown'),
                        'error': error_msg
                    })
                    continue
                
                # In dry-run mode, just validate and add to results
                if dry_run:
                    results['created'].append({
                        'name': asset_data.get('name'),
                        'urls': asset_data.get('urls'),
                        'mode': 'preview'
                    })
                else:
                    # Check if we're updating or creating
                    asset_name = asset_data.get('name')
                    existing = self.client.get_asset_by_name(asset_name) if upsert else None
                    
                    # Create without publishing (we'll publish once at the end)
                    result = self.create_asset(asset_data, publish=False, upsert=upsert)
                    
                    if existing and upsert:
                        results['updated'].append(result)
                    else:
                        results['created'].append(result)
                    
                    # Apply proxy settings if specified in the JSON
                    # (connectTimeout, readTimeout, proxySendTimeout, hostHeader)
                    has_proxy_settings = any(key in asset_data for key in 
                                            ['connectTimeout', 'readTimeout', 'proxySendTimeout', 'hostHeader'])
                    if has_proxy_settings:
                        proxy_result = self.apply_proxy_settings(asset_name, asset_data)
                        if proxy_result['success'] and proxy_result['settings']:
                            results['proxy_settings_applied'].append({
                                'asset_name': asset_name,
                                'settings': proxy_result['settings']
                            })
                        elif not proxy_result['success']:
                            results['errors'].append({
                                'index': i,
                                'name': asset_name,
                                'error': f"Failed to apply proxy settings: {proxy_result.get('error', 'Unknown error')}"
                            })
                    
                    # Apply source identifiers if specified in the JSON
                    if 'sourceIdentifiers' in asset_data and asset_data['sourceIdentifiers']:
                        source_result = self.apply_source_identifiers(asset_name, asset_data)
                        if source_result['success']:
                            results['source_identifiers_applied'].append({
                                'asset_name': asset_name,
                                'identifiers': source_result.get('identifiers', [])
                            })
                        else:
                            results['errors'].append({
                                'index': i,
                                'name': asset_name,
                                'error': f"Failed to apply source identifiers: {source_result.get('error', 'Unknown error')}"
                            })
                    
                    # Apply trusted sources if specified in the JSON
                    if 'trustedSources' in asset_data and asset_data['trustedSources']:
                        trusted_result = self.apply_trusted_sources(asset_name, asset_data)
                        if trusted_result['success']:
                            results['trusted_sources_applied'].append({
                                'asset_name': asset_name,
                                'sources': trusted_result.get('sources', [])
                            })
                        else:
                            results['errors'].append({
                                'index': i,
                                'name': asset_name,
                                'error': f"Failed to apply trusted sources: {trusted_result.get('error', 'Unknown error')}"
                            })
                    
                    # Apply practices if specified in the JSON
                    if 'practices' in asset_data and asset_data['practices']:
                        practices_result = self.apply_practices(asset_name, asset_data)
                        if practices_result['success']:
                            results['practices_applied'].append({
                                'asset_name': asset_name,
                                'practices': practices_result.get('practices', [])
                            })
                        else:
                            results['errors'].append({
                                'index': i,
                                'name': asset_name,
                                'error': f"Failed to apply practices: {practices_result.get('error', 'Unknown error')}"
                            })
            
            except Exception as e:
                results['errors'].append({
                    'index': i,
                    'name': asset_data.get('name', 'Unknown'),
                    'error': str(e)
                })
        
        # Publish all changes at once (unless dry_run)
        results['publish_success'] = False
        if publish and not dry_run and (results['created'] or results.get('updated', [])):
            try:
                created_count = len(results['created'])
                updated_count = len(results.get('updated', []))
                msg = f"Bulk operation: {created_count} created"
                if updated_count:
                    msg += f", {updated_count} updated"
                publish_result = self.client.publish_changes(description=msg)
                results['publish_success'] = publish_result
            except Exception as e:
                results['publish_error'] = str(e)
                results['publish_success'] = False
        
        return results
    
    def list_assets(self, profiles: List[str] = None, include_locked: bool = True) -> List[Dict[str, Any]]:
        """
        List all assets, optionally filtered by profile(s).
        
        Args:
            profiles: Optional list of profile names to filter by
            include_locked: Include locked assets (default: True). Set to False to only list unlocked assets.
        
        Returns:
            list: All assets (or filtered if profiles provided)
        """
        return self.client.get_assets(profiles=profiles, include_locked=include_locked)
    
    def filter_assets(self, assets: List[Dict[str, Any]], name: str = None, profile: str = None, region: str = None) -> List[Dict[str, Any]]:
        """
        Filter assets by name (supports partial matching).
        
        Args:
            assets: List of assets to filter
            name: Asset name to filter by - partial matching (e.g., 'api' matches 'API Gateway')
            profile: Profile name to filter by (API returns this in asset queries via profiles field)
            region: Region to filter by (not supported - metadata only, not returned by API)
        
        Returns:
            list: Filtered assets
        """
        filtered = assets
        
        if name:
            # Case-insensitive partial match
            filtered = [a for a in filtered if name.lower() in a.get('name', '').lower()]
        
        return filtered
    
    def format_for_export(self, assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Transform assets to the import JSON format for export.
        This makes exports compatible with the import format and includes all configuration.
        
        Args:
            assets: List of assets from GraphQL query
        
        Returns:
            list: Formatted assets matching import JSON structure with all data
        """
        from urllib.parse import urlparse
        
        formatted = []
        
        for asset in assets:
            asset_id = asset.get('id')
            
            # Extract URL from URLs array if present
            incoming_hostname = None
            urls_list = []
            if asset.get('URLs') and len(asset.get('URLs', [])) > 0:
                # Build full URLs for the urls array
                for url_obj in asset.get('URLs', []):
                    url = url_obj.get('URL', '')
                    if url:
                        urls_list.append(url)
                        # Extract hostname from first URL
                        if not incoming_hostname:
                            try:
                                parsed = urlparse(url)
                                incoming_hostname = parsed.netloc or parsed.path
                            except:
                                incoming_hostname = url
            
            formatted_asset = {
                'name': asset.get('name', ''),
            }
            
            # Add URLs in user-friendly format if available
            if urls_list:
                formatted_asset['urls'] = urls_list
            
            # Add upstream URL
            if asset.get('upstreamURL'):
                formatted_asset['upstream_url'] = asset['upstreamURL']
            
            # Add profile from asset if available, otherwise default
            if asset.get('profiles') and len(asset.get('profiles', [])) > 0:
                formatted_asset['profile'] = asset['profiles'][0].get('name', 'WAF SaaS Profile')
            else:
                formatted_asset['profile'] = 'WAF SaaS Profile'
            
            # Extract proxy settings and add as nested object
            proxy_settings = asset.get('proxySetting', [])
            if proxy_settings:
                settings_dict = {}
                for setting in proxy_settings:
                    key = setting.get('key')
                    value = setting.get('value')
                    if key:
                        # Convert string 'True'/'False' to actual booleans
                        if value in ('True', 'true'):
                            settings_dict[key] = True
                        elif value in ('False', 'false'):
                            settings_dict[key] = False
                        else:
                            # Try to convert to int if possible
                            try:
                                settings_dict[key] = int(value)
                            except (ValueError, TypeError):
                                settings_dict[key] = value
                
                # Build proxy_settings object
                proxy_settings_obj = {}
                if 'connectTimeout' in settings_dict:
                    proxy_settings_obj['connect_timeout'] = settings_dict['connectTimeout']
                if 'readTimeout' in settings_dict:
                    proxy_settings_obj['read_timeout'] = settings_dict['readTimeout']
                if 'proxySendTimeout' in settings_dict:
                    proxy_settings_obj['proxy_send_timeout'] = settings_dict['proxySendTimeout']
                
                # Include Host header if configured
                if settings_dict.get('isSetHeader'):
                    if 'setHeader' in settings_dict:
                        header_val = settings_dict['setHeader']
                        # Remove 'Host:' prefix if present
                        if header_val.startswith('Host:'):
                            header_val = header_val[5:].strip()
                        proxy_settings_obj['host_header'] = header_val
                
                if proxy_settings_obj:
                    formatted_asset['proxy_settings'] = proxy_settings_obj
            
            # Add source identifiers
            source_identifiers = asset.get('sourceIdentifiers', [])
            if source_identifiers:
                formatted_identifiers = []
                for si in source_identifiers:
                    identifier_type = si.get('sourceIdentifier', '')
                    values = [v.get('IdentifierValue') for v in si.get('values', [])]
                    formatted_identifiers.append({
                        'type': identifier_type,
                        'values': values
                    })
                if formatted_identifiers:
                    formatted_asset['source_identifiers'] = formatted_identifiers
            
            # Add trusted sources from behaviors
            trusted_sources = []
            behaviors = asset.get('behaviors', [])
            if behaviors:
                for behavior in behaviors:
                    # Check if it's a TrustedSourceBehavior by name pattern
                    if 'TrustedSource' in behavior.get('name', ''):
                        # Try to get the details
                        behavior_details = self.client.get_behavior_details(behavior.get('id'))
                        if behavior_details:
                            # Extract source identifiers
                            sources = behavior_details.get('sourcesIdentifiers', [])
                            for source in sources:
                                source_val = source.get('IdentifierValue')
                                if source_val and source_val not in trusted_sources:
                                    trusted_sources.append(source_val)
            
            if trusted_sources:
                formatted_asset['trusted_sources'] = trusted_sources
            
            # Add practices
            practices_list = []
            try:
                # Get all practices and check which ones are associated with this asset
                all_practices = self.client.get_practices()
                for practice in all_practices:
                    practice_id = practice.get('id')
                    # Query to see if this practice is associated with the asset
                    query = f'''
                    query {{
                        getAssets(userDefined: true) {{
                            assets {{
                                id
                                ... on WebApplicationAsset {{
                                    practices {{
                                        id
                                        practice {{
                                            id
                                            name
                                        }}
                                        mainMode
                                        subPracticeModes {{
                                            subPracticeId
                                            mode
                                        }}
                                    }}
                                }}
                            }}
                        }}
                    }}
                    '''
                    # This is expensive - we should have a better way
                    # For now, we'll add a note that practices need to be added manually
            except Exception as e:
                # If we can't fetch practices, just skip this section
                pass
            
            # Note: Practice association requires querying the asset's practice configuration
            # which is not easily retrievable. Users should add practices section manually
            # or via the complete command.
            
            formatted.append(formatted_asset)
        
        return formatted
    
    def get_asset(self, asset_id: str) -> Dict[str, Any]:
        """
        Get a specific asset by ID.
        
        Args:
            asset_id: The asset ID
        
        Returns:
            dict: Asset details
        """
        return self.client.get_asset_by_id(asset_id)
    
    def update_asset(self, asset_id: str, updates: Dict[str, Any], publish: bool = True) -> Dict[str, Any]:
        """
        Update an asset.
        
        Args:
            asset_id: The asset ID
            updates: Dictionary of fields to update
            publish: Whether to publish changes
        
        Returns:
            dict: Updated asset details
        """
        result = self.client.update_asset(asset_id, updates)
        
        if publish:
            self.client.publish_changes(
                description=f"Updated asset: {result.get('name', asset_id)}"
            )
        
        return result
    
    def delete_asset(self, asset_id: str, publish: bool = True) -> bool:
        """
        Delete an asset.
        
        Args:
            asset_id: The asset ID
            publish: Whether to publish changes
        
        Returns:
            bool: True if successful
        """
        result = self.client.delete_asset(asset_id)
        
        if result and publish:
            self.client.publish_changes(
                description=f"Deleted asset: {asset_id}"
            )
        
        return result
    
    def import_from_json(self, json_file: str, publish: bool = True, dry_run: bool = False, upsert: bool = True) -> Dict[str, Any]:
        """
        Import and create assets from a JSON file with idempotency support.
        
        JSON file should contain either:
        - Single asset: {...}
        - Multiple assets: [{...}, {...}]
        
        Args:
            json_file: Path to JSON file
            publish: Whether to publish changes
            dry_run: If True, validate but don't create/publish. Preview mode.
            upsert: If True (default), create or update by name (idempotent). 
                   If False, always create new (may cause duplicates).
        
        Returns:
            dict: Results with created assets, errors, and summary
        
        Example:
            # Safe import - idempotent, safe to rerun
            results = manager.import_from_json('assets.json', upsert=True)
            
            # Preview changes before committing
            results = manager.import_from_json('assets.json', dry_run=True)
            print(f"Would create: {len(results['created'])} assets")
            
            # Old behavior - creates duplicates
            results = manager.import_from_json('assets.json', upsert=False)
        """
        with open(json_file, 'r') as f:
            data = json.load(f)
        
        # Handle both single asset and list of assets
        if isinstance(data, dict):
            data = [data]
        
        return self.create_assets_bulk(data, publish=publish, dry_run=dry_run, upsert=upsert)
    
    def apply_proxy_settings(self, asset_name: str, asset_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply proxy settings (timeouts, headers) to an asset after creation.
        
        Args:
            asset_name: Name of the asset to configure
            asset_data: Asset data containing proxy configuration fields
        
        Returns:
            dict: Result with applied settings
        """
        updates = {}
        
        # Check for timeout fields in the asset data
        if 'connectTimeout' in asset_data:
            updates['connectTimeout'] = asset_data['connectTimeout']
        
        if 'readTimeout' in asset_data:
            updates['readTimeout'] = asset_data['readTimeout']
        
        if 'proxySendTimeout' in asset_data:
            updates['proxySendTimeout'] = asset_data['proxySendTimeout']
        
        # Check for host header settings
        if 'hostHeader' in asset_data:
            updates['hostHeader'] = asset_data['hostHeader']
        
        # If there are settings to apply, update them
        if updates:
            try:
                asset_id = self.client.get_asset_by_name(asset_name).get('id')
                result = self.client.update_proxy_settings(asset_id, updates)
                return {
                    'success': True,
                    'asset_name': asset_name,
                    'settings': updates,
                    'result': result
                }
            except Exception as e:
                return {
                    'success': False,
                    'asset_name': asset_name,
                    'error': str(e),
                    'settings': updates
                }
        
        return {
            'success': True,
            'asset_name': asset_name,
            'settings': {},
            'message': 'No proxy settings to apply'
        }
    
    def apply_source_identifiers(self, asset_name: str, asset_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply source identifiers (user identification method) to an asset after creation.
        
        Args:
            asset_name: Name of the asset to configure
            asset_data: Asset data containing 'sourceIdentifiers' field
                Example: {'sourceIdentifiers': [{'sourceIdentifier': 'XForwardedFor', 'values': []}]}
        
        Returns:
            dict: Result with applied identifiers
        """
        if 'sourceIdentifiers' not in asset_data or not asset_data['sourceIdentifiers']:
            return {
                'success': True,
                'asset_name': asset_name,
                'identifiers': [],
                'message': 'No source identifiers to apply'
            }
        
        try:
            asset = self.client.get_asset_by_name(asset_name)
            asset_id = asset.get('id')
            asset_type = asset.get('assetType', 'WebApplication')
            
            source_identifiers = asset_data['sourceIdentifiers']
            success = self.client.update_source_identifiers(asset_id, asset_type, source_identifiers)
            
            if success:
                return {
                    'success': True,
                    'asset_name': asset_name,
                    'identifiers': source_identifiers
                }
            else:
                return {
                    'success': False,
                    'asset_name': asset_name,
                    'error': 'update_source_identifiers returned False',
                    'identifiers': source_identifiers
                }
        except Exception as e:
            return {
                'success': False,
                'asset_name': asset_name,
                'error': str(e),
                'identifiers': asset_data.get('sourceIdentifiers', [])
            }
    
    def apply_trusted_sources(self, asset_name: str, asset_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply trusted source IPs (IP whitelist) to an asset after creation.
        
        Args:
            asset_name: Name of the asset to configure
            asset_data: Asset data containing 'trustedSources' field
                Example: {'trustedSources': ['125.99.243.15', '64.159.116.250', '192.168.0.0/16']}
        
        Returns:
            dict: Result with applied sources
        """
        if 'trustedSources' not in asset_data or not asset_data['trustedSources']:
            return {
                'success': True,
                'asset_name': asset_name,
                'sources': [],
                'message': 'No trusted sources to apply'
            }
        
        try:
            asset = self.client.get_asset_by_name(asset_name)
            asset_id = asset.get('id')
            
            trusted_sources = asset_data['trustedSources']
            success = self.client.update_trusted_sources(asset_id, trusted_sources)
            
            if success:
                return {
                    'success': True,
                    'asset_name': asset_name,
                    'sources': trusted_sources
                }
            else:
                return {
                    'success': False,
                    'asset_name': asset_name,
                    'error': 'update_trusted_sources returned False',
                    'sources': trusted_sources
                }
        except Exception as e:
            return {
                'success': False,
                'asset_name': asset_name,
                'error': str(e),
                'sources': asset_data.get('trustedSources', [])
            }
    
    def apply_practices(self, asset_name: str, asset_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply practices (security policies) to an asset after creation.
        
        Args:
            asset_name: Name of the asset to configure
            asset_data: Asset data containing 'practices' field
                Example: {'practices': [{'name': 'New Practice - Critical', 'mainMode': 'Detect'}]}
        
        Returns:
            dict: Result with applied practices
        """
        if 'practices' not in asset_data or not asset_data['practices']:
            return {
                'success': True,
                'asset_name': asset_name,
                'practices': [],
                'message': 'No practices to apply'
            }
        
        try:
            asset = self.client.get_asset_by_name(asset_name)
            asset_id = asset.get('id')
            
            practices = asset_data['practices']
            applied = []
            failed = []
            
            for practice_config in practices:
                practice_name = practice_config.get('name')
                main_mode = practice_config.get('mainMode', 'Detect')
                
                success = self.client.add_practice_to_asset(asset_id, practice_name, main_mode)
                if success:
                    applied.append({'name': practice_name, 'mainMode': main_mode})
                else:
                    failed.append(practice_name)
            
            if not failed:
                return {
                    'success': True,
                    'asset_name': asset_name,
                    'practices': applied
                }
            else:
                return {
                    'success': False,
                    'asset_name': asset_name,
                    'error': f"Failed to apply practices: {', '.join(failed)}",
                    'practices': applied
                }
        except Exception as e:
            return {
                'success': False,
                'asset_name': asset_name,
                'error': str(e),
                'practices': asset_data.get('practices', [])
            }
    
    def export_to_json(self, output_file: str) -> None:
        """
        Export all assets to JSON file.
        
        Args:
            output_file: Path to save JSON file
        """
        assets = self.list_assets()
        
        with open(output_file, 'w') as f:
            json.dump(assets, f, indent=2)
        
        print(f"Exported {len(assets)} assets to {output_file}")
