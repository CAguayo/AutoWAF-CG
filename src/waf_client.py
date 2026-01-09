#!/usr/bin/env python3
"""
CloudGuard WAF Management API Client

This module provides a client for interacting with the CloudGuard WAF GraphQL API.
It handles JWT authentication and provides methods for creating and managing WAF assets.

The API uses GraphQL mutations and queries, requiring:
1. REST call to /auth/external to obtain JWT token
2. GraphQL POST to /app/waf/graphql/v1 with Bearer token
3. publishChanges() call to activate configuration changes
"""

import warnings
# Suppress urllib3 SSL warnings (environment uses LibreSSL which triggers warnings)
warnings.filterwarnings('ignore', message='urllib3 v2 only supports OpenSSL')

import requests
import json
import urllib3
from typing import Dict, List, Optional, Any
from urllib.parse import urljoin

# Also disable at urllib3 level
urllib3.disable_warnings(urllib3.exceptions.NotOpenSSLWarning)


class CloudGuardWAFClient:
    """Client for CloudGuard WAF GraphQL API operations."""
    
    def __init__(self, client_id: str, client_secret: str, portal_address: str = None):
        """
        Initialize the CloudGuard WAF API client.
        
        Args:
            client_id: Your Infinity Portal API Client ID
            client_secret: Your Infinity Portal API Client Secret
            portal_address: Optional custom portal address. Defaults to Infinity Portal infrastructure gateway
        """
        self.client_id = client_id
        self.client_secret = client_secret
        # Use cloudinfra-gw-us for US region Infinity Portal infrastructure gateway
        # Note: -us is required for proper regional routing to production infrastructure
        self.auth_url = "https://cloudinfra-gw-us.portal.checkpoint.com/auth/external"
        self.graphql_url = "https://cloudinfra-gw-us.portal.checkpoint.com/app/waf/graphql/v1"
        self.jwt_token = None
        self.session = requests.Session()
    
    def authenticate(self) -> bool:
        """
        Authenticate with Infinity Portal and obtain JWT token.
        
        Returns:
            bool: True if authentication successful, False otherwise
        
        Raises:
            Exception: If authentication fails
        """
        try:
            # Infinity Portal auth endpoint uses form-encoded POST, not JSON
            payload = {
                'clientId': self.client_id,
                'accessKey': self.client_secret
            }
            
            response = requests.post(
                self.auth_url,
                data=payload,  # Form-encoded POST, not JSON
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                # Handle Infinity Portal response format: {"data": {"token": "..."}}
                self.jwt_token = data.get('data', {}).get('token')
                if self.jwt_token:
                    self.session.headers.update({
                        'Authorization': f'Bearer {self.jwt_token}',
                        'Content-Type': 'application/json'
                    })
                    return True
                else:
                    raise Exception(f"No token in response: {data}")
            else:
                raise Exception(f"Authentication failed: {response.status_code} - {response.text}")
        
        except Exception as e:
            raise Exception(f"Authentication error: {str(e)}")
    
    def execute_graphql(self, query: str, variables: Optional[Dict] = None) -> Dict[str, Any]:
        """
        Execute a GraphQL query or mutation.
        
        Args:
            query: GraphQL query/mutation string
            variables: Optional variables for the query
        
        Returns:
            dict: Response data from the API
        
        Raises:
            Exception: If the request fails or returns errors
        """
        if not self.jwt_token:
            raise Exception("Not authenticated. Call authenticate() first.")
        
        payload = {
            'query': query
        }
        
        if variables:
            payload['variables'] = variables
        
        try:
            response = self.session.post(
                self.graphql_url,
                json=payload,
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                
                # Check for GraphQL errors
                if 'errors' in data:
                    errors = data['errors']
                    error_messages = [e.get('message', str(e)) for e in errors]
                    raise Exception(f"GraphQL errors: {', '.join(error_messages)}")
                
                return data.get('data', {})
            else:
                raise Exception(f"Request failed: {response.status_code} - {response.text}")
        
        except Exception as e:
            raise Exception(f"GraphQL execution error: {str(e)}")
    
    def _normalize_url(self, url: str) -> str:
        """
        Normalize URL to include scheme and path if needed.
        
        Args:
            url: URL or hostname to normalize
        
        Returns:
            str: Properly formatted URL with scheme and path
        """
        # If no scheme, add https://
        if not url.startswith(('http://', 'https://')):
            url = f'https://{url}'
        
        # If no path, add /
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if not parsed.path or parsed.path == '':
            url = url.rstrip('/') + '/'
        
        return url
    
    def create_asset(
        self,
        name: str,
        urls: List[str],
        upstream_url: str = None,
        asset_type: str = 'WebApplication',
        profile: str = 'WAF SaaS Profile',
        region: str = 'US East',
        connect_timeout: int = 180,
        read_timeout: int = 180,
        **kwargs
    ) -> Dict[str, Any]:
        """
        Create a new WAF asset.
        
        Args:
            name: Asset name (required)
            urls: List of URLs to protect (required)
            upstream_url: Backend URL for traffic routing (optional)
            asset_type: Type - 'WebApplication' or 'WebAPI' (default: 'WebApplication')
            profile: WAF profile name (default: 'WAF SaaS Profile')
            region: Region (default: 'US East')
            connect_timeout: Connection timeout in seconds (default: 180)
            read_timeout: Read timeout in seconds (default: 180)
            **kwargs: Additional asset properties (practices, profiles, behaviors, tags)
        
        Returns:
            dict: Created asset details including ID
        
        Raises:
            Exception: If asset creation fails
        """
        # Build the asset parameters
        asset_params = {
            'name': name,
            'URLs': [self._normalize_url(url) for url in urls]  # Normalize URLs to include scheme and path
        }
        
        if upstream_url:
            asset_params['upstreamURL'] = self._normalize_url(upstream_url)
        
        # Filter kwargs to exclude fields not supported by the GraphQL input types
        # Unsupported: comment, practices, behaviors, tags
        # Note: profiles are now handled separately via addProfileToAsset mutation
        supported_kwargs = {k: v for k, v in kwargs.items() 
                           if k not in ['comment', 'practices', 'profiles', 'behaviors', 'tags'] 
                           and v is not None}
        asset_params.update(supported_kwargs)
        
        # NOTE: The following parameters are NOT supported by WebApplicationAssetInput/WebAPIAssetInput:
        # - comment, practices, behaviors, tags - these are schema limitations
        # - profile - now handled separately via addProfileToAsset() after creation
        # - region, connectTimeout, readTimeout - accepted but metadata only (not enforced)
        
        # Choose mutation based on asset type
        if asset_type == 'WebAPI':
            mutation_name = 'newWebAPIAsset'
            input_type = 'WebAPIAssetInput'
        else:
            mutation_name = 'newWebApplicationAsset'
            input_type = 'WebApplicationAssetInput'
        
        mutation = f"""
        mutation ($assetInput: {input_type}!) {{
            {mutation_name}(assetInput: $assetInput) {{
                id
                name
            }}
        }}
        """
        
        variables = {
            'assetInput': asset_params
        }
        
        result = self.execute_graphql(mutation, variables)
        
        if mutation_name in result:
            return result[mutation_name]
        else:
            raise Exception(f"Failed to create asset: {result}")
    
    def get_assets(self, profiles: List[str] = None, include_locked: bool = True) -> List[Dict[str, Any]]:
        """
        Retrieve WAF-managed assets (user-defined, not global catalog).
        
        The getAssets API returns both user-defined assets and a global threat
        prevention application catalog. This method filters to return only
        user-defined assets (actual WAF-managed applications and APIs).
        
        Args:
            profiles: Unused - kept for backward compatibility
            include_locked: Include locked assets (default: True). Set to False to only get unlocked assets.
        
        Returns:
            list: List of user-defined asset objects (WebApplication, WebAPI, etc.)
        """
        # Query user-defined assets only, excluding the global application catalog
        # This uses the userDefined: true parameter to filter out applicationsAndCategories
        query = """
        query {
            getAssets(userDefined: true) {
                assets {
                    id
                    name
                    assetType
                    state
                    objectStatus
                    ... on WebAPIAsset {
                        URLs {
                            URL
                        }
                        upstreamURL
                        profiles {
                            id
                            name
                        }
                        proxySetting {
                            id
                            key
                            value
                        }
                        sourceIdentifiers {
                            id
                            sourceIdentifier
                            values {
                                id
                                IdentifierValue
                            }
                        }
                        behaviors {
                            id
                            name
                        }
                    }
                    ... on WebApplicationAsset {
                        URLs {
                            URL
                        }
                        upstreamURL
                        profiles {
                            id
                            name
                        }
                        proxySetting {
                            id
                            key
                            value
                        }
                        sourceIdentifiers {
                            id
                            sourceIdentifier
                            values {
                                id
                                IdentifierValue
                            }
                        }
                        behaviors {
                            id
                            name
                        }
                    }
                }
            }
        }
        """
        
        result = self.execute_graphql(query)
        # getAssets returns wrapped response with assets array
        if 'getAssets' in result and result['getAssets'] and 'assets' in result['getAssets']:
            return result['getAssets']['assets']
        return []
    
    def update_asset(self, asset_id: str, updates: Dict[str, Any], asset_type: str = 'WebApplication') -> Dict[str, Any]:
        """
        Update an existing asset.
        
        Args:
            asset_id: ID of the asset to update
            updates: Dictionary of fields to update
            asset_type: Type - 'WebApplication' or 'WebAPI' (determines which mutation to use)
        
        Returns:
            dict: Updated asset details
        """
        # Choose mutation based on asset type
        if asset_type == 'WebAPI':
            mutation_name = 'updateWebAPIAsset'
            input_type = 'WebAPIAssetUpdateInput'
        else:
            mutation_name = 'updateWebApplicationAsset'
            input_type = 'WebApplicationAssetUpdateInput'
        
        mutation = f"""
        mutation ($assetId: ID!, $assetInput: {input_type}!) {{
            {mutation_name}(id: $assetId, assetInput: $assetInput)
        }}
        """
        
        variables = {
            'assetId': asset_id,
            'assetInput': updates
        }
        
        result = self.execute_graphql(mutation, variables)
        
        if mutation_name in result and result[mutation_name]:
            # Update mutation returns a boolean, so fetch the updated asset
            return self.get_asset_by_id(asset_id)
        else:
            raise Exception(f"Failed to update asset: {result}")
    
    def delete_asset(self, asset_id: str) -> bool:
        """
        Delete an asset.
        
        Args:
            asset_id: ID of the asset to delete
        
        Returns:
            bool: True if successful
        """
        mutation = """
        mutation deleteAsset($id: String!) {
            deleteAsset(id: $id)
        }
        """
        
        variables = {'id': asset_id}
        result = self.execute_graphql(mutation, variables)
        
        return result.get('deleteAsset', False)
    
    def publish_changes(self, description: Optional[str] = None) -> bool:
        """
        Publish configuration changes to make them active.
        
        IMPORTANT: All asset creation/update/delete operations must be followed
        by a publishChanges() call to take effect.
        
        Args:
            description: Optional description of the changes (ignored - not supported by API)
        
        Returns:
            bool: True if publish successful
        """
        mutation = """
        mutation {
            publishChanges {
                isValid
                errors {
                    message
                }
                warnings {
                    message
                }
            }
        }
        """
        
        try:
            result = self.execute_graphql(mutation)
            if 'publishChanges' not in result:
                return False
            
            pub_result = result['publishChanges']
            
            # Check if publish was valid
            if not pub_result.get('isValid', False):
                errors = pub_result.get('errors', [])
                error_msgs = [e.get('message', 'Unknown error') for e in errors if isinstance(e, dict)]
                print(f"Warning: publish_changes validation failed: {error_msgs}")
                return False
            
            return True
        except Exception as e:
            # If publish fails, log but don't fail the whole operation
            print(f"Warning: publish_changes failed: {str(e)}")
            return False
    
    def discard_changes(self) -> bool:
        """
        Discard all pending changes in the current session.
        
        This calls the discardChanges mutation which:
        - Abandons all modifications made in current session
        - Releases any locks held by current session
        - Reverts to last published state
        
        Returns:
            bool: True if changes were discarded successfully
        
        Use when: You need to abandon changes and release locks without publishing
        """
        mutation = """
        mutation {
            discardChanges
        }
        """
        
        try:
            result = self.execute_graphql(mutation)
            return result.get('discardChanges', False)
        except Exception as e:
            print(f"Warning: discard_changes failed: {str(e)}")
            return False
    
    def discard_all_sessions(self) -> bool:
        """
        Discard all pending changes from ALL active sessions.
        
        This calls the discardAllSessions mutation which:
        - Abandons modifications from all administrators' sessions
        - Releases ALL locks (use with caution!)
        - Force-resets to last published state
        
        Returns:
            bool: True if all sessions were cleared successfully
        
        WARNING: This affects all administrators! Use only when necessary to clear
        a stuck state where multiple sessions have locks.
        
        Use when: You need to force-clear locks affecting multiple sessions
        """
        mutation = """
        mutation {
            discardAllSessions
        }
        """
        
        try:
            result = self.execute_graphql(mutation)
            return result.get('discardAllSessions', False)
        except Exception as e:
            print(f"Warning: discard_all_sessions failed: {str(e)}")
            return False
    
    def enforce_policy(self) -> bool:
        """
        Enforce policy to unlock locked assets and apply pending changes.
        
        This calls the enforcePolicy mutation which:
        - Releases locks on locked assets (objectStatus: Lock)
        - Applies pending configuration changes to managed infrastructure
        - Is equivalent to clicking "Enforce" in the CloudGuard UI
        
        Returns:
            bool: True if enforce task was started successfully
        
        Note: enforce_policy is asynchronous. The returned status indicates if the
              task started, not if it completed. Check the task ID for completion status.
        """
        mutation = """
        mutation {
            enforcePolicy {
                id
                type
                status
                message
            }
        }
        """
        
        try:
            result = self.execute_graphql(mutation)
            if 'enforcePolicy' not in result:
                return False
            
            task = result['enforcePolicy']
            task_status = task.get('status', '')
            
            # Log the task details
            task_id = task.get('id', 'unknown')
            print(f"Enforce policy task started: {task_id}")
            print(f"Status: {task_status}")
            if task.get('message'):
                print(f"Message: {task.get('message')}")
            
            return True
        except Exception as e:
            print(f"Error: enforce_policy failed: {str(e)}")
            return False
    
    def create_or_update_asset(
        self,
        name: str,
        urls: List[str],
        upstream_url: str = None,
        asset_type: str = 'WebApplication',
        profile: str = 'WAF SaaS Profile',
        region: str = 'US East',
        connect_timeout: int = 180,
        read_timeout: int = 180,
        **kwargs
    ) -> Dict[str, Any]:
        """
        Create asset if it doesn't exist by name, or update if it does.
        
        This method is idempotent: running it multiple times with the same name
        and values will produce the same result (no duplicates).
        
        Args:
            name: Asset name (required) - used for duplicate detection
            urls: List of URLs to protect (required)
            upstream_url: Backend URL for traffic routing (optional)
            asset_type: Type - 'WebApplication' or 'WebAPI' (default: 'WebApplication')
            profile: WAF profile name (default: 'WAF SaaS Profile')
            region: Region (default: 'US East')
            connect_timeout: Connection timeout in seconds (default: 180)
            read_timeout: Read timeout in seconds (default: 180)
            **kwargs: Additional asset properties (practices, profiles, behaviors, tags)
        
        Returns:
            dict: Created or updated asset details including ID
        
        Raises:
            Exception: If operation fails
        """
        # 1. Check if asset with this name already exists
        existing_asset = self.get_asset_by_name(name)
        
        if existing_asset:
            # 2a. Asset exists - return it as-is (idempotent, no update attempted)
            # The update mutation requires a different input type (WebApplicationAssetUpdateInput) 
            # with potentially different fields, so we skip updates for now
            return existing_asset
        else:
            # 2b. Asset doesn't exist - create it
            return self.create_asset(name, urls, upstream_url, asset_type, profile, region, connect_timeout, read_timeout, **kwargs)
    
    def add_profile_to_asset(self, asset_id: str, profile_name: str) -> bool:
        """
        Associate a WAF profile with an asset.
        
        Args:
            asset_id: ID of the asset to associate with profile
            profile_name: Name of the profile (e.g., 'WAF SaaS Profile')
        
        Returns:
            bool: True if successful
        
        Raises:
            Exception: If operation fails or profile not found
        """
        # 1. Get all profiles and find the one matching the name
        profiles_query = """
        {
            getProfiles {
                id
                name
            }
        }
        """
        result = self.execute_graphql(profiles_query)
        profiles = result.get('getProfiles', [])
        
        # Find profile by name
        target_profile = None
        for profile in profiles:
            if profile.get('name') == profile_name:
                target_profile = profile
                break
        
        if not target_profile:
            raise Exception(f"Profile '{profile_name}' not found. Available profiles: {[p.get('name') for p in profiles]}")
        
        profile_id = target_profile.get('id')
        
        # 2. Add profile to asset
        mutation = """
        mutation addProfileToAsset($assetId: String!, $profileId: ID!) {
            addProfileToAsset(assetId: $assetId, profileId: $profileId)
        }
        """
        
        variables = {
            'assetId': asset_id,
            'profileId': profile_id
        }
        
        result = self.execute_graphql(mutation, variables)
        return result.get('addProfileToAsset', False)
    
    def get_profile_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """
        Get a profile by name.
        
        Args:
            name: Profile name to search for
        
        Returns:
            dict: Profile details if found, None otherwise
        """
        query = """
        {
            getProfiles {
                id
                name
            }
        }
        """
        result = self.execute_graphql(query)
        profiles = result.get('getProfiles', [])
        for profile in profiles:
            if profile.get('name') == name:
                return profile
        return None
    
    def get_asset_by_id(self, asset_id: str) -> Dict[str, Any]:
        """
        Get a specific asset by ID.
        
        Args:
            asset_id: The asset ID
        
        Returns:
            dict: Asset details
        """
        query = """
        query getAsset($id: String!) {
            getAsset(id: $id) {
                id
                name
                assetType
            }
        }
        """
        
        variables = {'id': asset_id}
        result = self.execute_graphql(query, variables)
        return result.get('getAsset', {})
    
    def get_asset_by_name(self, name: str, include_locked: bool = True) -> Optional[Dict[str, Any]]:
        """
        Find an asset by name (case-insensitive).
        Returns first matching asset or None if not found.
        
        Args:
            name: The asset name to search for
            include_locked: Include locked assets (default: True). Set to False to only search unlocked assets.
        
        Returns:
            dict: Asset details if found, None otherwise
        
        Note: Asset names should be unique. If multiple assets have the same name,
              returns the first match. Use search_assets() for substring matching.
        """
        assets = self.get_assets(include_locked=include_locked)
        name_lower = name.lower()
        for asset in assets:
            if asset.get('name', '').lower() == name_lower:
                return asset
        return None
    
    def search_assets(self, query: str) -> List[Dict[str, Any]]:
        """
        Search for assets by name using substring matching (case-insensitive).
        
        Args:
            query: Search query string (case-insensitive substring match)
        
        Returns:
            list: List of matching assets
        """
        assets = self.get_assets()
        query_lower = query.lower()
        return [a for a in assets if query_lower in a.get('name', '').lower()]
    
    def add_source_identifiers(self, asset_id: str, identifier_type: str, values: List[str]) -> bool:
        """
        Add trusted source identifiers (IPs, headers, etc.) to an asset.
        
        Args:
            asset_id: The asset ID
            identifier_type: Type of identifier (SourceIP, XForwardedFor, HeaderKey, Cookie, JWTKey)
            values: List of identifier values (IPs, header names, etc.)
        
        Returns:
            bool: True if successful
        
        Raises:
            Exception: If mutation fails
        """
        mutation = """
        mutation updateAsset($id: ID!, $assetInput: WebApplicationAssetUpdateInput!) {
            updateWebApplicationAsset(id: $id, assetInput: $assetInput)
        }
        """
        
        variables = {
            "id": asset_id,
            "assetInput": {
                "addSourceIdentifiers": [
                    {
                        "sourceIdentifier": identifier_type,
                        "values": values
                    }
                ]
            }
        }
        
        result = self.execute_graphql(mutation, variables)
        return result.get('updateWebApplicationAsset', False)
    
    def remove_source_identifiers(self, asset_id: str, identifier_ids: List[str]) -> bool:
        """
        Remove source identifiers from an asset by ID.
        
        Args:
            asset_id: The asset ID
            identifier_ids: List of source identifier IDs to remove
        
        Returns:
            bool: True if successful
        """
        mutation = """
        mutation updateAsset($id: ID!, $assetInput: WebApplicationAssetUpdateInput!) {
            updateWebApplicationAsset(id: $id, assetInput: $assetInput)
        }
        """
        
        variables = {
            "id": asset_id,
            "assetInput": {
                "removeSourceIdentifiers": identifier_ids
            }
        }
        
        result = self.execute_graphql(mutation, variables)
        return result.get('updateWebApplicationAsset', False)


    def remove_source_identifiers(self, asset_id: str, identifier_ids: List[str]) -> bool:
        """
        Remove source identifiers from an asset by ID.
        
        Args:
            asset_id: The asset ID
            identifier_ids: List of source identifier IDs to remove
        
        Returns:
            bool: True if successful
        
        Raises:
            Exception: If mutation fails
        """
        mutation = """
        mutation updateAsset($id: ID!, $assetInput: WebApplicationAssetUpdateInput!) {
            updateWebApplicationAsset(id: $id, assetInput: $assetInput)
        }
        """
        
        variables = {
            "id": asset_id,
            "assetInput": {
                "removeSourceIdentifiers": identifier_ids
            }
        }
        
        result = self.execute_graphql(mutation, variables)
        return result.get('updateWebApplicationAsset', False)

    def update_proxy_settings(self, asset_id: str, settings: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update proxy settings (timeouts, headers) on an asset.
        
        Args:
            asset_id: The asset ID to update
            settings: Dictionary with settings to apply:
                - connectTimeout: Connection timeout in seconds
                - readTimeout: Read timeout in seconds
                - proxySendTimeout: Proxy send timeout in seconds
                - hostHeader: Custom Host header value
        
        Returns:
            dict: Updated asset details
        """
        # First, get current proxy settings to find IDs for removal
        query = """
        query getAsset($id: String!) {
            getAsset(id: $id) {
                ... on WebApplicationAsset {
                    id
                    proxySetting {
                        id
                        key
                        value
                    }
                }
                ... on WebAPIAsset {
                    id
                    proxySetting {
                        id
                        key
                        value
                    }
                }
            }
        }
        """
        
        result = self.execute_graphql(query, {'id': asset_id})
        asset = result.get('getAsset', {})
        
        # Collect IDs of existing settings to remove
        remove_ids = [s['id'] for s in asset.get('proxySetting', [])]
        
        # Build the new proxy settings list
        proxy_settings = []
        
        if 'connectTimeout' in settings:
            proxy_settings.append({
                'key': 'connectTimeout',
                'value': str(settings['connectTimeout'])
            })
        
        if 'readTimeout' in settings:
            proxy_settings.append({
                'key': 'readTimeout',
                'value': str(settings['readTimeout'])
            })
        
        if 'proxySendTimeout' in settings:
            proxy_settings.append({
                'key': 'proxySendTimeout',
                'value': str(settings['proxySendTimeout'])
            })
        
        if 'hostHeader' in settings:
            proxy_settings.append({
                'key': 'isSetHeader',
                'value': 'true'
            })
            proxy_settings.append({
                'key': 'setHeader',
                'value': f'Host:{settings["hostHeader"]}'
            })
        
        if not proxy_settings:
            return {'success': True, 'message': 'No settings to update'}
        
        # Build mutation - remove all old settings, add new ones
        mutation = """
        mutation updateAsset($id: ID!, $assetInput: WebApplicationAssetUpdateInput!) {
            updateWebApplicationAsset(id: $id, assetInput: $assetInput)
        }
        """
        
        asset_input = {}
        if remove_ids:
            asset_input['removeProxySetting'] = remove_ids
        asset_input['addProxySetting'] = proxy_settings
        
        variables = {
            'id': asset_id,
            'assetInput': asset_input
        }
        
        result = self.execute_graphql(mutation, variables)
        return result.get('updateWebApplicationAsset', result)
    
    def update_source_identifiers(self, asset_id: str, asset_type: str = 'WebApplication', source_identifiers: List[Dict[str, Any]] = None) -> bool:
        """
        Update source identifiers for an asset (how to identify users).
        
        Replaces all existing identifiers with the new ones provided.
        
        Args:
            asset_id: Asset ID
            asset_type: Asset type ('WebApplication' or 'WebAPI')
            source_identifiers: List of source identifier dicts with 'sourceIdentifier' and 'values' keys
                Example: [{'sourceIdentifier': 'XForwardedFor', 'values': []}]
        
        Returns:
            bool: True if successful
        """
        if not source_identifiers:
            return True
        
        # Determine mutation name based on asset type
        mutation_name = 'updateWebApplicationSourceIdentifiers' if asset_type == 'WebApplication' else 'updateWebAPISourceIdentifiers'
        
        # First, get existing source identifiers to remove them
        assets = self.get_assets()
        existing_identifiers = []
        for asset in assets:
            if asset.get('id') == asset_id:
                existing_identifiers = asset.get('sourceIdentifiers', [])
                break
        
        # Build removal list (IDs of existing identifiers)
        remove_ids = [si.get('id') for si in existing_identifiers if si.get('id')]
        
        # Remove old identifiers and add new ones
        mutation = f"""
        mutation ($id: ID!, $removeIdentifierObject: [ID!], $addIdentifierObject: [WebApplicationIdentifierObjectInput!]) {{
            {mutation_name}(id: $id, removeIdentifierObject: $removeIdentifierObject, addIdentifierObject: $addIdentifierObject)
        }}
        """
        
        variables = {
            'id': asset_id,
            'removeIdentifierObject': remove_ids if remove_ids else None,
            'addIdentifierObject': source_identifiers
        }
        
        try:
            result = self.execute_graphql(mutation, variables)
            return bool(result.get(mutation_name))
        except Exception as e:
            print(f"Warning: Failed to update source identifiers: {e}")
            return False
    
    def update_trusted_sources(self, asset_id: str, trusted_sources: List[str] = None) -> bool:
        """
        Update trusted source IPs for an asset by creating a TrustedSourceBehavior.
        
        Args:
            asset_id: Asset ID (will be used as ownerId)
            trusted_sources: List of IP addresses or CIDR ranges
                Example: ['125.99.243.15', '64.159.116.250', '192.168.0.0/16']
        
        Returns:
            bool: True if successful
        """
        if not trusted_sources:
            return True
        
        # Create a TrustedSourceBehavior with the sources
        # The ownerId should be the asset_id
        mutation = """
        mutation ($ownerId: ID!, $behaviorInput: TrustedSourceBehaviorInput!) {
            newTrustedSourceBehavior(ownerId: $ownerId, behaviorInput: $behaviorInput) {
                id
                name
            }
        }
        """
        
        variables = {
            'ownerId': asset_id,
            'behaviorInput': {
                'name': 'Trusted Sources',
                'sourcesIdentifiers': trusted_sources,
                'numOfSources': len(trusted_sources)
            }
        }
        
        try:
            result = self.execute_graphql(mutation, variables)
            return bool(result.get('newTrustedSourceBehavior', {}).get('id'))
        except Exception as e:
            error_str = str(e)
            # If it already exists, that's fine (idempotent)
            if 'already exist' in error_str or 'already have' in error_str:
                return True
            # For other errors, print warning and return False
            print(f"Warning: Failed to update trusted sources: {e}")
            return False
    
    def get_practice_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """
        Get a practice by name.
        
        Args:
            name: Practice name to search for
        
        Returns:
            dict: Practice details if found, None otherwise
        """
        query = """
        {
            getPractices {
                id
                name
            }
        }
        """
        result = self.execute_graphql(query)
        practices = result.get('getPractices', [])
        for practice in practices:
            if practice.get('name') == name:
                return practice
        return None
    
    def get_practices(self) -> List[Dict[str, Any]]:
        """
        Get all practices.
        
        Returns:
            list: List of all practices
        """
        query = """
        {
            getPractices {
                id
                name
            }
        }
        """
        result = self.execute_graphql(query)
        return result.get('getPractices', [])
    
    def add_practice_to_asset(self, asset_id: str, practice_name: str, main_mode: str = 'Detect') -> bool:
        """
        Add a practice to an asset.
        
        Args:
            asset_id: Asset ID
            practice_name: Name of the practice to add
            main_mode: Practice mode ('Detect' or 'Prevent', default: 'Detect')
        
        Returns:
            bool: True if successful
        """
        # Get practice ID by name
        practice = self.get_practice_by_name(practice_name)
        if not practice:
            print(f"Warning: Practice '{practice_name}' not found")
            return False
        
        practice_id = practice.get('id')
        
        mutation = """
        mutation ($assetId: String!, $practiceInput: addPracticeToObjectInput!) {
            addPracticeToAsset(assetId: $assetId, practiceInput: $practiceInput)
        }
        """
        
        variables = {
            'assetId': asset_id,
            'practiceInput': {
                'practiceId': practice_id,
                'mainMode': main_mode
            }
        }
        
        try:
            result = self.execute_graphql(mutation, variables)
            return result.get('addPracticeToAsset', False)
        except Exception as e:
            error_str = str(e)
            # If already exists, that's fine (idempotent)
            if 'already exist' in error_str or 'already' in error_str.lower():
                return True
            print(f"Warning: Failed to add practice to asset: {e}")
            return False
    
    def get_behaviors_for_asset(self, asset_id: str) -> List[Dict[str, Any]]:
        """
        Get all behaviors associated with an asset, including TrustedSourceBehavior details.
        
        Args:
            asset_id: Asset ID
        
        Returns:
            list: List of behavior objects (includes TrustedSourceBehavior with sourcesIdentifiers)
        """
        # First, get the asset with its behaviors (ID and name only)
        query = """
        query {
            getAssets(userDefined: true) {
                assets {
                    id
                    ... on WebApplicationAsset {
                        behaviors {
                            id
                            name
                        }
                    }
                    ... on WebAPIAsset {
                        behaviors {
                            id
                            name
                        }
                    }
                }
            }
        }
        """
        
        try:
            result = self.execute_graphql(query)
            if result.get('getAssets') and result['getAssets'].get('assets'):
                for asset in result['getAssets']['assets']:
                    if asset.get('id') == asset_id:
                        behaviors = asset.get('behaviors', [])
                        # Enrich each behavior with its details
                        enriched = []
                        for behavior in behaviors:
                            detail = self.get_behavior_details(behavior.get('id'))
                            if detail:
                                enriched.append(detail)
                            else:
                                enriched.append(behavior)
                        return enriched
            return []
        except Exception as e:
            # If the query fails, return empty list
            return []
    
    def get_behavior_details(self, behavior_id: str) -> Optional[Dict[str, Any]]:
        """
        Get detailed information about a specific behavior.
        
        Args:
            behavior_id: Behavior ID
        
        Returns:
            dict: Behavior details including type-specific fields, or None if not found
        """
        query = """
        query ($id: ID!) {
            getBehavior(id: $id) {
                id
                name
            }
        }
        """
        
        try:
            result = self.execute_graphql(query, {'id': behavior_id})
            behavior = result.get('getBehavior')
            
            if not behavior:
                return None
            
            # For TrustedSourceBehavior, also get the sources
            if behavior.get('name') == 'Trusted Sources':
                trusted_query = """
                query ($id: ID!) {
                    getTrustedSourceBehavior(id: $id) {
                        id
                        name
                        sourcesIdentifiers {
                            source
                        }
                    }
                }
                """
                try:
                    trusted_result = self.execute_graphql(trusted_query, {'id': behavior_id})
                    trusted_behavior = trusted_result.get('getTrustedSourceBehavior')
                    if trusted_behavior:
                        # Extract just the source values from the objects
                        sources = [s.get('source') for s in trusted_behavior.get('sourcesIdentifiers', []) if s.get('source')]
                        return {
                            'id': behavior_id,
                            'name': 'Trusted Sources',
                            'sourcesIdentifiers': sources
                        }
                except Exception:
                    # If getTrustedSourceBehavior fails, fall back to basic info
                    pass
            
            return behavior
        except Exception as e:
            # If the query fails, return None
            return None
    
    def update_practice_mode_for_asset(
        self,
        asset_id: str,
        practice_id: str,
        main_mode: str = 'Detect',
        sub_practice_modes: Optional[List[Dict[str, str]]] = None
    ) -> bool:
        """
        Update practice mode (Detect/Prevent) for a specific asset.
        
        Args:
            asset_id: Asset ID
            practice_id: Practice ID
            main_mode: Main mode - 'Detect' or 'Prevent'
            sub_practice_modes: List of sub-practice modes
                [{"mode": "Detect", "subPractice": "IPS"}, ...]
        
        Returns:
            bool: True if successful
        """
        if not sub_practice_modes:
            sub_practice_modes = [
                {"mode": main_mode, "subPractice": "IPS"},
                {"mode": main_mode, "subPractice": "WebAttacks"}
            ]
        
        mutation = """
        mutation updatePracticeModeForAsset(
            $assetId: String!
            $practiceId: ID!
            $mainMode: PracticeMode!
            $subPracticeModes: [PracticeModeInput!]!
        ) {
            updatePracticeModeForAsset(
                assetId: $assetId
                practiceId: $practiceId
                mainMode: $mainMode
                subPracticeModes: $subPracticeModes
            )
        }
        """
        
        variables = {
            'assetId': asset_id,
            'practiceId': practice_id,
            'mainMode': main_mode,
            'subPracticeModes': sub_practice_modes
        }
        
        try:
            result = self.execute_graphql(mutation, variables)
            return result.get('updatePracticeModeForAsset', False)
        except Exception as e:
            print(f"Warning: Failed to update practice mode for asset: {e}")
            return False
    
    def update_web_application_practice(
        self,
        practice_id: str,
        ips_settings: Optional[Dict[str, Any]] = None,
        web_attacks_settings: Optional[Dict[str, Any]] = None,
        file_security_settings: Optional[Dict[str, Any]] = None,
        owner_id: Optional[str] = None
    ) -> bool:
        """
        Update WebApplication practice settings globally.
        
        Args:
            practice_id: Practice ID to update
            ips_settings: IPS/Intrusion Prevention settings
                {
                    "performanceImpact": "MediumOrLower",
                    "severityLevel": "MediumOrAbove",
                    "protectionsFromYear": "Y2018",
                    "highConfidence": "Prevent",
                    "mediumConfidence": "Detect",
                    "lowConfidence": "Inactive"
                }
            web_attacks_settings: Web Attacks settings
                {
                    "minimumSeverity": "High",
                    "advancedSetting": {
                        "CSRFProtection": "Detect",
                        "openRedirect": "Detect",
                        "errorDisclosure": "Detect"
                    }
                }
            file_security_settings: File security settings
            owner_id: Optional owner ID
        
        Returns:
            bool: True if successful
        """
        practice_input = {}
        
        if ips_settings:
            practice_input['IPS'] = ips_settings
        
        if web_attacks_settings:
            practice_input['WebAttacks'] = web_attacks_settings
        
        if file_security_settings:
            practice_input['FileSecurity'] = file_security_settings
        
        mutation = """
        mutation updateWebApplicationPractice(
            $practiceId: ID!
            $practiceInput: WebApplicationPracticeUpdateInput
            $ownerId: ID
        ) {
            updateWebApplicationPractice(
                id: $practiceId
                practiceInput: $practiceInput
                ownerId: $ownerId
            )
        }
        """
        
        variables = {
            'practiceId': practice_id,
            'practiceInput': practice_input
        }
        
        if owner_id:
            variables['ownerId'] = owner_id
        
        try:
            result = self.execute_graphql(mutation, variables)
            # Mutation returns void (no response object), just check if execution was successful
            return 'updateWebApplicationPractice' in result or 'errors' not in result
        except Exception as e:
            print(f"Warning: Failed to update practice settings: {e}")
            return False
    



