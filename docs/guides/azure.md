# Azure

`[credentials.azure]` lets `az`, terraform's azurerm provider and the Azure SDKs in an env work
on your subscriptions while the tokens stay outside the sandbox. To them the env looks like an
Azure VM with a managed identity ([how](../../SECURITY.md#azure)). Hetzner, UpCloud,
DigitalOcean and Cloudflare: [Cloud APIs](cloud-apis.md).

## Set it up

In the env's own file (`umpio edit`), so each env names what it reaches. A team's `umpio.toml`
can ask for it with `[needs.azure]` ([team settings](../projects.md#team-settings-umpiotoml)).

### With your own `az` login

The default: tokens come from the Azure CLI on your machine, as you. Run `az login` there first
(`az login --tenant <tenant>` for another tenant); the env works as long as that login does.

```toml
[credentials.azure]
subscriptions = ["0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"]
access = "read"                       # the default
# tenant = "contoso.onmicrosoft.com"  # another tenant than az's current one
```

### With a service principal

For an env that writes, or one that should not act as you. Create one with only the role it
needs, on your machine:

```console
$ az ad sp create-for-rbac --name umpio-web --role Contributor \
    --scopes /subscriptions/<id>/resourceGroups/web-dev
```

Keep its `password` in a secret store and name it:

```toml
[credentials.azure]
subscriptions = ["0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"]
access = "write"
tenant = "<tenant from the output>"
client_id = "<appId from the output>"
client_secret = "op://Dev/azure-umpio-web/password"
```

Contributor, the usual role, can still give anyone the secrets of a key vault that uses access
policies, by writing the vault itself: scope it to the resource groups the env works on.

### Data planes

Resource Manager is always there. Key Vault, Storage and Microsoft Graph take tokens of their
own, so name what the env may reach:

```toml
key_vaults = ["kv-web-dev"]           # kv-web-dev.vault.azure.net
storage_accounts = ["webdevstate"]    # its blob, queue, table, file and dfs hosts
graph = true                          # graph.microsoft.com, read-only
```

## Read and write

Read sends the token with GET, HEAD and OPTIONS, which makes most tools plan-only. Some reads
are POSTs at Azure and need write: a storage account's keys (`listKeys`, which terraform calls
when it refreshes a storage account) and Key Vault's `decrypt` and `sign`. Write lets code in
the env do whatever the identity's roles allow on the listed subscriptions, so the role is the
real limit. Each host and method: [Azure](../configuration.md#azure).

Under write, these stay refused whatever rule allows them:

- **What gives access**, at every scope: role assignments and definitions, PIM, federated
  identity credentials, Lighthouse delegations, key vault access policies and `elevateAccess`.
  Each can give someone outside the env lasting access. `role_assignments = true` allows them,
  for terraform that manages roles.
- **Deployments**, deployment scripts and stacks: they run with all of the identity's roles,
  beyond the listed subscriptions, and can assign roles. `deployments = true` allows them.

Microsoft Graph gets its token on reads only.

## Inside the env

`up` logs `az` in when the image has it (`az login --identity`, then `az account set` to the
first subscription), so `az group list` just works. Never run `az login` inside: the gate is the
identity.

Terraform's azurerm provider reads `ARM_USE_MSI=true`, `ARM_SUBSCRIPTION_ID` and
`ARM_TENANT_ID` (`tenant`, or the tenant of your `az` login's token), which the env has:

```hcl
provider "azurerm" {
  features {}
  # With access = "read", don't register resource providers on plan:
  resource_provider_registrations = "none"   # azurerm 4; 3.x: skip_provider_registration = true
  storage_use_azuread = true                  # storage data through its token, not account keys
}

terraform {
  backend "azurerm" {
    use_msi          = true
    use_azuread_auth = true   # list the state's account under storage_accounts
    # storage_account_name, container_name, key, resource_group_name as usual
  }
}
```

The SDKs' `DefaultAzureCredential` and `ManagedIdentityCredential` find the managed identity on
their own, and `AZURE_SUBSCRIPTION_ID` holds the first subscription.

A token the env sees (`az account get-access-token`, the SDKs', IMDS's) is a placeholder: the
real token's header and the claims tools read (audience, issuer, times, tenant, object and
application IDs, subject, identity type, version) with a signature that can't verify. Tools that
read the claims, such as terraform's `azurerm_client_config`, get true values. Names, addresses,
roles and scopes stay out, and the token itself works nowhere.

## Troubleshooting

- **401 from Azure after the laptop slept**: the token expired while the background watcher
  wasn't running. It is read again within a minute; `umpio vault reload` does it at once.
- **403 with `AuthorizationFailed`** in Azure's JSON body: Azure's RBAC refused the identity,
  not the gate. Give it a role on that scope.
- **403 from the gate** (`x-proxy-error: blocked-by-umpio`): a write needs `access = "write"`,
  another vault or account its name in `key_vaults` or `storage_accounts`. The `umpio allow` it
  suggests would send no token.
- **`az login --identity` failed** at `up`: `umpio egress -e <env> --denied --since 10m` shows
  what it was refused; `umpio up` tries again.
- Only Azure's public cloud: sovereign clouds (Azure Government, Azure China) aren't supported.
