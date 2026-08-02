// Hosted deployment of the Garmin Coach MCP server.
//
// Shape: one Container App behind public ingress, gated on a shared secret the app
// itself enforces (see src/garmin_coach_mcp/http_app.py). The image comes from a
// private ACR pulled with a system-assigned identity. An Azure Files share is mounted
// at the token path so the Garmin OAuth token survives the app scaling to zero.

targetScope = 'subscription'

@minLength(1)
@maxLength(64)
@description('Name of the azd environment. Used to name the resource group and tag resources.')
param environmentName string

@minLength(1)
@description('Azure region for all resources.')
param location string

@secure()
@description('''
Optional shared secret accepted on every request, in the URL path or as a bearer token.

Leave empty once Entra sign-in works — that is the recommended posture. A configured
secret is accepted *in addition to* a valid Entra token, so it never adds security, it
only adds a second thing that can leak. It is also the reason access logging has to stay
off: the path form puts the secret in the request line, and uvicorn logs that verbatim.

Length is validated in config.py rather than here, because a @minLength decorator cannot
be made conditional and would forbid the empty value that disables this route.
''')
param mcpSecret string = ''

@description('Hide the three workout-writing tools. Off by default so workouts can be edited from the phone.')
param readOnly bool = false

@description('Entra tenant issuing access tokens. Empty falls back to shared-secret auth alone.')
param entraTenantId string = ''

@description('Entra application (client) ID; the required audience on incoming tokens.')
param entraClientId string = ''

@description('Comma-separated object IDs allowed to call the server.')
param allowedUserOids string = ''

@secure()
@description('Entra client secret used by the OAuth broker.')
param entraClientSecret string = ''

@secure()
@description('Signing key for tokens the OAuth broker issues.')
param brokerSecret string = ''

@description('Log every request line (diagnostics).')
param accessLog bool = false

@description('''
IANA timezone the container treats as "today", e.g. Europe/London.

Defaults to UTC. Set GARMIN_COACH_TIMEZONE in the azd environment — scripts/deploy.py
pre-fills it from the machine you deploy from. Left at UTC, tools that default to the
current date answer for the wrong day from late afternoon onward and return nothing.
''')
param timeZone string = 'UTC'

var tags = { 'azd-env-name': environmentName }
var resourceToken = uniqueString(subscription().id, environmentName, location)

resource rg 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: 'rg-${environmentName}'
  location: location
  tags: tags
}

module monitoring './modules/monitoring.bicep' = {
  name: 'monitoring'
  scope: rg
  params: {
    name: 'log-${resourceToken}'
    location: location
    tags: tags
  }
}

module registry './modules/container-registry.bicep' = {
  name: 'registry'
  scope: rg
  params: {
    // ACR names are alphanumeric only, 5-50 chars.
    name: 'acrgarmin${resourceToken}'
    location: location
    tags: tags
  }
}

module tokenStore './modules/storage.bicep' = {
  name: 'tokenStore'
  scope: rg
  params: {
    // Storage account names are lowercase alphanumeric, 3-24 chars.
    name: 'stgarmin${resourceToken}'
    location: location
    tags: tags
  }
}

module environment './modules/container-apps-environment.bicep' = {
  name: 'environment'
  scope: rg
  params: {
    name: 'cae-${resourceToken}'
    location: location
    tags: tags
    logAnalyticsWorkspaceName: monitoring.outputs.name
    storageAccountName: tokenStore.outputs.name
    fileShareName: tokenStore.outputs.fileShareName
  }
}

// Phase 1: the app is created with a placeholder image and no registries block.
// `azd deploy` links the registry to the identity and swaps in the real image.
module server './modules/container-app.bicep' = {
  name: 'server'
  scope: rg
  params: {
    name: 'ca-server-${resourceToken}'
    location: location
    tags: tags
    environmentId: environment.outputs.id
    environmentDefaultDomain: environment.outputs.defaultDomain
    registryLoginServer: registry.outputs.loginServer
    storageName: environment.outputs.tokenStorageName
    mcpSecret: mcpSecret
    readOnly: readOnly
    entraTenantId: entraTenantId
    entraClientId: entraClientId
    allowedUserOids: allowedUserOids
    entraClientSecret: entraClientSecret
    brokerSecret: brokerSecret
    accessLog: accessLog
    timeZone: timeZone
  }
}

// Phase 2: granted after the fact so neither Phase 1 module depends on it. Wiring it
// into either would create a circular dependency between the app and the registry.
module acrPull './modules/acr-pull-role.bicep' = {
  name: 'acrPull'
  scope: rg
  params: {
    registryName: registry.outputs.name
    principalId: server.outputs.principalId
  }
}

output AZURE_LOCATION string = location
output AZURE_RESOURCE_GROUP string = rg.name
output AZURE_CONTAINER_REGISTRY_ENDPOINT string = registry.outputs.loginServer
output AZURE_CONTAINER_REGISTRY_NAME string = registry.outputs.name
output AZURE_CONTAINER_APPS_ENVIRONMENT_ID string = environment.outputs.id
output SERVICE_SERVER_NAME string = server.outputs.name

// Where to seed the Garmin token. See docs/remote-setup.md.
output GARMIN_TOKEN_STORAGE_ACCOUNT string = tokenStore.outputs.name
output GARMIN_TOKEN_FILE_SHARE string = tokenStore.outputs.fileShareName

// Base URL only. The full connector URL is this plus '/<secret>/mcp' — the secret is
// deliberately not an output, so it never lands in deployment history.
output SERVICE_SERVER_URI string = server.outputs.uri
