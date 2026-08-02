// The MCP server itself.

param name string
param location string
param tags object = {}

@description('Resource ID of the Container Apps environment.')
param environmentId string

@description('Default domain of the Container Apps environment, used to derive this app FQDN.')
param environmentDefaultDomain string

@description('Login server of the registry holding the image, e.g. myacr.azurecr.io.')
param registryLoginServer string

@description('Environment storage entry to mount for the Garmin token.')
param storageName string

@secure()
@description('Shared secret enforced by the app on every request.')
param mcpSecret string

param readOnly bool = false

@description('Entra tenant that issues access tokens. Empty disables sign-in and falls back to the shared secret alone.')
param entraTenantId string = ''

@description('Entra application (client) ID. Tokens must carry this as their audience.')
param entraClientId string = ''

@description('Comma-separated object IDs permitted to call the server. A valid token for any other user is rejected.')
param allowedUserOids string = ''

@secure()
@description('Entra client secret. The broker acts as a confidential client when exchanging the authorization code.')
param entraClientSecret string = ''

@secure()
@description('Signs the access tokens this server issues. Rotating it invalidates every live session.')
param brokerSecret string = ''

@description('Log every request line. Only enable when no secret travels in the URL path.')
param accessLog bool = false

@description('''
IANA timezone for the container, e.g. Europe/London.

Defaults to UTC — wrong for nobody in particular, rather than right for one person.
Set GARMIN_COACH_TIMEZONE in the azd environment to your own zone; scripts/deploy.py
pre-fills it from the machine you deploy from.

This matters more than it looks: containers run UTC, so a tool asking Garmin about
"today" resolves to tomorrow's date from late afternoon onward and comes back empty.
''')
param timeZone string = 'UTC'

@description('Placeholder image used on first provision. azd deploy replaces it with the built image from ACR.')
param containerImage string = 'mcr.microsoft.com/azuredocs/containerapps-helloworld:latest'

@description('Port the app listens on. Must match GARMIN_COACH_PORT and the Dockerfile EXPOSE.')
param targetPort int = 8080

@description('''CIDRs permitted to reach ingress. EMPTY BY DEFAULT — allow all.

An allowlist of Anthropic's published egress range (160.79.104.0/21, see
https://platform.claude.com/docs/en/api/ip-addresses) was tried and had to be removed:
the connector could not reach the server through it. Do not re-enable it without
confirming end-to-end that the connector still works afterwards — a 403 at ingress
surfaces in the client as "couldn't reach the server", which is indistinguishable
from the server being down and wastes a lot of time.

Access control is the shared secret and Entra sign-in the app enforces, not the
network boundary.''')
param allowedClientCidrs array = []

var tokenMountPath = '/data/garmin'

// Built from the app name and the environment domain rather than read back from
// containerApp.properties.…ingress.fqdn, which would be a self-reference.
// The MCP SDK rejects any Host header it wasn't told about with 421, so this value
// has to reach the container as GARMIN_COACH_ALLOWED_HOSTS.
var appFqdn = '${name}.${environmentDefaultDomain}'

resource containerApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: name
  location: location
  // azd matches this tag to know which app `azd deploy server` should push to.
  tags: union(tags, { 'azd-service-name': 'server' })
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    environmentId: environmentId
    configuration: {
      ingress: {
        // Public by necessity: claude.ai reaches the connector from its own servers,
        // so this cannot sit on a private network. Access control is the shared
        // secret the app enforces, not the network boundary.
        external: true
        targetPort: targetPort
        transport: 'auto'
        allowInsecure: false
        ipSecurityRestrictions: allowedClientCidrs
      }
      // The shared secret is omitted entirely when unset rather than declared empty:
      // Container Apps rejects a secret with an empty value, and an absent secret is
      // also what makes the matching env entry below droppable.
      secrets: concat(
        empty(mcpSecret) ? [] : [
          {
            name: 'mcp-secret'
            value: mcpSecret
          }
        ],
        [
          {
            name: 'entra-client-secret'
            value: entraClientSecret
          }
          {
            name: 'broker-secret'
            value: brokerSecret
          }
        ]
      )
      // azd is documented as configuring this link itself during `azd deploy`, but on
      // azd 1.28.1 it did not, and the first deploy failed with an UNAUTHORIZED pull
      // from ACR. Declaring it here makes a from-scratch `azd up` reproducible.
      //
      // This is not the circular dependency the two-phase pattern warns about: that
      // one is about scoping the AcrPull *role assignment*, which still lives in its
      // own module applied afterwards. Here we only need the registry's login server,
      // which is known before the app exists.
      registries: [
        {
          server: registryLoginServer
          identity: 'system'
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'server'
          image: containerImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: concat(
            // Only present when a shared secret is configured. Referencing a secretRef
            // that no longer exists is a deployment error, so this entry and the secret
            // above have to appear and disappear together.
            empty(mcpSecret) ? [] : [
              {
                name: 'GARMIN_COACH_SECRET'
                secretRef: 'mcp-secret'
              }
            ],
            [
            {
              name: 'GARMIN_COACH_TRANSPORT'
              value: 'http'
            }
            {
              name: 'GARMIN_COACH_PORT'
              value: string(targetPort)
            }
            {
              name: 'GARMIN_COACH_READONLY'
              value: readOnly ? '1' : '0'
            }
            {
              name: 'GARMINTOKENS'
              value: tokenMountPath
            }
            {
              // Without this the MCP SDK's DNS-rebinding check rejects every request
              // through the ingress with 421, since it defaults to localhost only.
              name: 'GARMIN_COACH_ALLOWED_HOSTS'
              value: appFqdn
            }
            {
              // Containers default to UTC. Tools that ask Garmin about "today" would
              // then query tomorrow's date from late afternoon onward and come back
              // empty.
              name: 'TZ'
              value: timeZone
            }
            // Entra sign-in. All four must be set together or the server refuses to
            // start — a half-configured flow would advertise an auth path that cannot
            // issue usable tokens.
            {
              name: 'GARMIN_COACH_TENANT_ID'
              value: entraTenantId
            }
            {
              name: 'GARMIN_COACH_CLIENT_ID'
              value: entraClientId
            }
            {
              name: 'GARMIN_COACH_ALLOWED_OIDS'
              value: allowedUserOids
            }
            {
              // The audience this server claims in its RFC 9728 metadata. Must match
              // the URL the client actually connects to.
              name: 'GARMIN_COACH_PUBLIC_URL'
              value: 'https://${appFqdn}'
            }
            // The broker is why sign-in works at all: MCP clients must send RFC 8707
            // `resource`, and Entra's v2 endpoint rejects it alongside a v2 scope
            // (AADSTS9010010). We terminate OAuth ourselves and delegate only the
            // sign-in to Entra, dropping the parameter it objects to.
            {
              name: 'GARMIN_COACH_ENTRA_CLIENT_SECRET'
              secretRef: 'entra-client-secret'
            }
            {
              name: 'GARMIN_COACH_BROKER_SECRET'
              secretRef: 'broker-secret'
            }
            {
              // Request logging. uvicorn writes the full request line, so this is only
              // safe while no credential travels in the URL — which is why the app
              // refuses to start with both this and a shared secret set. Forcing it off
              // whenever a secret exists keeps a stray `azd env set` from turning a
              // config error into a crash-loop.
              name: 'GARMIN_COACH_ACCESS_LOG'
              value: (accessLog && empty(mcpSecret)) ? '1' : '0'
            }
            ]
          )
          volumeMounts: [
            {
              volumeName: 'garmin-tokens'
              mountPath: tokenMountPath
            }
          ]
        }
      ]
      volumes: [
        {
          name: 'garmin-tokens'
          storageType: 'AzureFile'
          storageName: storageName
        }
      ]
      scale: {
        // Zero when idle: the free monthly grant then covers essentially all usage.
        // The cost is a cold start of roughly 10-30s on the first request.
        minReplicas: 0
        // Capped at one on purpose. Two replicas would each hold their own Garmin
        // client and could interleave writes to the single shared token file,
        // corrupting it. This workload is one person asking occasional questions.
        maxReplicas: 1
        rules: [
          {
            name: 'http-requests'
            http: {
              metadata: {
                concurrentRequests: '20'
              }
            }
          }
        ]
      }
    }
  }
}

output id string = containerApp.id
output name string = containerApp.name
output principalId string = containerApp.identity.principalId
output uri string = 'https://${containerApp.properties.configuration.ingress.fqdn}'
