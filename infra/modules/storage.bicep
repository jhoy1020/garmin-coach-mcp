// Durable home for the Garmin OAuth token.
//
// Why this exists at all: `garminconnect` refreshes the token and rewrites
// garmin_tokens.json in place. The Container App scales to zero, and a container's
// own filesystem dies with it — so without a mounted share the refreshed token is
// lost and the login has to be redone by hand every few weeks. One small file share
// removes that whole failure mode for pennies a month.

param name string
param location string
param tags object = {}

@description('Name of the file share mounted into the container.')
param fileShareName string = 'garmin-tokens'

@description('''
Source IP ranges permitted to reach the storage account. Leave empty to accept traffic
from any network (see the note below on why that is the default).
''')
param allowedIpRules array = []

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: name
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    // NOTE: shared key access is normally something to disable. Azure Files volume
    // mounts on Container Apps authenticate with the storage account key and have no
    // managed-identity path today, so turning this off would break the mount. The key
    // is held as a Container Apps secret and never leaves the environment.
    allowSharedKeyAccess: true
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    publicNetworkAccess: 'Enabled'

    // ⚠️ Accepted risk, stated plainly: with `allowedIpRules` empty this account is
    // reachable from any network, and the share holds a live Garmin refresh token. The
    // account key is therefore the *only* control on it — a leaked key is directly
    // convertible to the Garmin account, from anywhere.
    //
    // It is left open because the mount is SMB from a Consumption-profile Container
    // Apps environment with no VNet integration: there is no stable outbound IP to
    // allowlist, and `AzureServices` bypass does not cover Container Apps file mounts.
    // Setting defaultAction to Deny here without first integrating the environment
    // into a VNet breaks the mount, and the app fails to start.
    //
    // To close it properly: give the managed environment VNet integration, add a
    // service endpoint or private endpoint for Microsoft.Storage on its subnet, then
    // pass that subnet (or its egress IP) in via `allowedIpRules`.
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: empty(allowedIpRules) ? 'Allow' : 'Deny'
      ipRules: [for cidr in allowedIpRules: { value: cidr, action: 'Allow' }]
    }
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = {
  parent: storageAccount
  name: 'default'
}

resource fileShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = {
  parent: fileService
  name: fileShareName
  properties: {
    // The token file is ~2 KB. This is the smallest quota worth asking for.
    shareQuota: 1
    enabledProtocols: 'SMB'
  }
}

output id string = storageAccount.id
output name string = storageAccount.name
output fileShareName string = fileShare.name
