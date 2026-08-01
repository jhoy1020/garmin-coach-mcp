// Lets the Container App's system-assigned identity pull from the registry.
//
// Deliberately its own module: the app needs the registry's name and the registry
// grant needs the app's principal ID, so putting the assignment inside either one
// makes the two modules depend on each other. Applying it afterwards, from outputs
// of both, breaks the cycle.

@description('Existing registry to grant pull access on.')
param registryName string

@description('Principal ID of the identity that will pull images.')
param principalId string

// AcrPull. Built-in role, so no custom definition to maintain.
var acrPullRoleId = '7f951dda-4ed3-4680-a7ca-43fe172d538d'

resource registry 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' existing = {
  name: registryName
}

resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, principalId, acrPullRoleId)
  scope: registry
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPullRoleId)
    principalId: principalId
    // Stated explicitly so the assignment skips a Graph lookup that can lag behind a
    // freshly created identity and fail the deployment.
    principalType: 'ServicePrincipal'
  }
}
