// Log Analytics workspace backing the Container Apps environment's console logs.
// This is where `az containerapp logs show` reads from when the app misbehaves.

param name string
param location string
param tags object = {}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: name
  location: location
  tags: tags
  properties: {
    sku: {
      // Pay-as-you-go. The first 5 GB/month is free, which is far more than a
      // single-user server produces.
      name: 'PerGB2018'
    }
    retentionInDays: 30
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

output id string = logAnalytics.id
output name string = logAnalytics.name
