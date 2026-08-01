// Private registry for the server image.
//
// Basic SKU is the cost floor (~$5/month) and dominates the bill for this deployment;
// everything else sits inside a free grant. Pulls are authenticated with the Container
// App's system-assigned identity, so the admin user stays off.

param name string
param location string
param tags object = {}

resource registry 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' = {
  name: name
  location: location
  tags: tags
  sku: {
    name: 'Basic'
  }
  properties: {
    // Pulls go through managed identity + AcrPull. An admin account would be a
    // long-lived shared credential with push rights.
    adminUserEnabled: false
    anonymousPullEnabled: false
    publicNetworkAccess: 'Enabled'
  }
}

output id string = registry.id
output name string = registry.name
output loginServer string = registry.properties.loginServer
