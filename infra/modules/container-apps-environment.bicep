// Container Apps environment, plus the Azure Files link the app mounts for its token.

param name string
param location string
param tags object = {}

@description('Existing Log Analytics workspace for console logs.')
param logAnalyticsWorkspaceName string

@description('Existing storage account holding the token file share.')
param storageAccountName string

@description('File share to expose to apps in this environment.')
param fileShareName string

@description('Name the app refers to when mounting the share. Must be lowercase alphanumeric.')
param tokenStorageName string = 'garmintokens'

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: logAnalyticsWorkspaceName
}

// Referenced as `existing` so listKeys() runs here rather than in the storage module.
// A module output carrying the key would put it in deployment history in plain text.
resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: storageAccountName
}

// ⚠️ DO NOT add a diagnostic setting enabling `ContainerAppHTTPLogs` on this
// environment while the shared secret can travel in the request path. That category
// records the full request path, which would write the secret into Log Analytics in
// plaintext, one record per request — readable by anyone with Log Analytics Reader,
// a far lower bar than the Contributor rights needed to read a Container Apps secret.
// Enabling "allLogs" from the portal does exactly this. Safe only once auth has moved
// entirely to bearer tokens. Note `appLogsConfiguration` below already ships console
// and system logs here; a diagnostic setting for those same categories double-bills.
resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
    zoneRedundant: false
  }
}

resource tokenStorage 'Microsoft.App/managedEnvironments/storages@2024-03-01' = {
  parent: environment
  name: tokenStorageName
  properties: {
    azureFile: {
      accountName: storageAccount.name
      accountKey: storageAccount.listKeys().keys[0].value
      shareName: fileShareName
      // ReadWrite because the app rewrites the token file on every refresh.
      accessMode: 'ReadWrite'
    }
  }
}

output id string = environment.id
output name string = environment.name
output defaultDomain string = environment.properties.defaultDomain
output tokenStorageName string = tokenStorage.name
