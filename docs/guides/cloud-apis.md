# Cloud APIs: Hetzner, UpCloud, DigitalOcean, Cloudflare

`[credentials.hetzner]`, `[credentials.upcloud]`, `[credentials.digitalocean]` and
`[credentials.cloudflare]` let each cloud's CLI and its terraform or OpenTofu provider work in
an env while the API token stays outside the sandbox. The env has a placeholder, and the gate
puts the real token on requests to the cloud's API. The hosts, variables and what is verified:
[agents.md](../agents.md#cloud-apis). Azure has its own guide: [azure.md](azure.md).

## Set it up

In the env's own file (`umpio edit`), or once in `config.toml`'s `[library.<name>]` for the envs
that use it ([configuration](../configuration.md#where-each-key-goes)). A team's `umpio.toml`
can name `hetzner` (or another) under `[needs] credentials`, and `up` then asks each developer
for it.

```toml
[credentials.hetzner]
token = "op://Dev/hcloud-web/token"
# write = true            # every method (apply, deploy); without it GET, HEAD and OPTIONS only
```

| cloud | token | where to get one |
| --- | --- | --- |
| `hetzner` | project API token | Hetzner Console > the project > Security > API tokens. Read, unless the env writes |
| `upcloud` | API token (`ucat_…`) | UpCloud Control Panel > Account > API tokens, best under a subaccount with only the permissions the env needs |
| `digitalocean` | personal access token (`dop_v1_…`) | cloud.digitalocean.com/account/api/tokens. Read Only or custom scopes, unless the env writes |
| `cloudflare` | API token | dash.cloudflare.com/profile/api-tokens, or an account token under Manage Account > API Tokens, with only the permissions the env needs |

UpCloud's username and password and Cloudflare's Global API Key aren't supported: use an API
token, which both recommend.

## Read and write

A cloud credential reads by default: the token goes with GET, HEAD and OPTIONS, which is what
`terraform plan`, `hcloud server list` or `doctl compute droplet list` send. `write = true`
allows every method, for `apply`, `wrangler deploy` or `hcloud server create`. Give it only to
the envs that apply: a server or Worker they create runs outside the sandbox, with what code in
the env gave it ([why](../../SECURITY.md#cloud-apis)).

The token's own permissions are the other limit, and under write the only one: make it as narrow
as the table above says. UpCloud has no read-only token, so under read the gate is its only
read limit.

Some reads are POSTs and need write, such as Cloudflare's GraphQL Analytics API
(`/client/v4/graphql`).

## Inside the env

The variable is the login: don't log in inside the env (`hcloud context create`,
`doctl auth init`, `upctl account login`, `wrangler login`). Leave the token out of the provider
block and of any `.tfvars`; the provider reads the variable:

```hcl
terraform {
  required_providers {
    hcloud = { source = "hetznercloud/hcloud" }
  }
}

provider "hcloud" {}   # HCLOUD_TOKEN; likewise upcloud {}, digitalocean {}, cloudflare {}
```

`terraform init` needs the `terraform` (or `opentofu`) preset, which opens the providers'
downloads.

S3-compatible storage (DigitalOcean Spaces, Cloudflare R2, UpCloud Managed Object Storage,
Hetzner Object Storage) signs every request with its keys, which the gate can't add: a terraform
backend there needs its keys in `[sandbox_secrets]`, inside the sandbox.

## Troubleshooting

- **403 with `x-proxy-error: blocked-by-umpio`** on a POST, PUT, PATCH or DELETE: the env reads.
  Add `write = true` under the cloud's credential; the `umpio allow --write` the 403 suggests
  would send the request without the token.
- **403 from the cloud** (its own JSON error): the token's permissions refused it, such as a
  Hetzner Read token on a write (`forbidden`). A 401 is a token the cloud doesn't know: revoked,
  expired, or a placeholder that reached it some other way.
- **`only one authentication method`** from an UpCloud tool: `UPCLOUD_USERNAME` or
  `UPCLOUD_PASSWORD` is set in the env (`[env]`, a shell profile); remove it.
- **doctl uses another token**: a context other than `default` is active;
  `doctl auth switch --context default`.
