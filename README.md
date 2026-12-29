# `tsidp` - Tailscale OpenID Connect (OIDC) Identity Provider

> [!CAUTION]
> This is an experimental update of tsidp. It is under active development and may experience breaking changes.

[![status: community project](https://img.shields.io/badge/status-community_project-blue)](https://tailscale.com/kb/1531/community-projects)

`tsidp` is an OIDC / OAuth Identity Provider (IdP) server that integrates with your Tailscale network. It allows you to use Tailscale identities for authentication into applications that support OpenID Connect as well as authenticated MCP client / server connections.

## Prerequisites

- A Tailscale network (tailnet) with MagicDNS and HTTPS enabled
- A Tailscale authentication key from your tailnet
- (Recommended) Docker installed on your system
- Ability to set an Application capability grant

## Running tsidp

### (Recommended) Using the pre-built image

Docker images are automatically published at <https://ghcr.io/tailscale/tsidp> when releases are tagged.

> [!TIP]
> Replace `YOUR_TAILSCALE_AUTHKEY` with your Tailscale authentication key in the following commands:
>
> Use an existing auth key or create a new auth key in the [**Keys**](https://login.tailscale.com/admin/settings/keys) page of the Tailscale admin console. Ensure you select an existing [tag](https://tailscale.com/kb/1068/tags) or create a new one.

Here is an example [docker compose](https://docs.docker.com/compose/) YAML file for tsidp:

```yaml
services:
  tsidp:
    container_name: tsidp
    image: ghcr.io/tailscale/tsidp:latest
    volumes:
      - tsidp-data:/data
    environment:
      - TAILSCALE_USE_WIP_CODE=1 # tsidp is experimental - needed while version <1.0.0
      - TS_STATE_DIR=/data # store persistent tsnet and tsidp state
      - TS_HOSTNAME=idp # Hostname on tailnet (becomes idp.your-tailnet.ts.net)
      - TSIDP_ENABLE_STS=1 # Enable OAuth token exchange
      # Optional: Tailscale auth key for automatic node registration
      # - TS_AUTHKEY=tskey-auth-xxxxx
volumes:
  tsidp-data:
```

Paste the YAML snippet above into a file named `compose.yaml`. Once the compose file has been edited to your satisfaction, start tsidp by issuing `docker compose up -d`. Monitor the result with `docker compose logs -f`.

Once tsidp has started, visit `https://idp.yourtailnet.ts.net` in a browser to confirm the service is running.

> [!NOTE]
> If you're running tsidp for the first time it may take a few minutes for the TLS certificate to generate. You may not be able to access the service until the certificate is ready.

> [!NOTE]
> **Using OAuth Client Secrets**
>
> As an alternative to traditional auth keys, you can use OAuth client secrets for automatic node registration.
>
> **Setup:**
> 1. In the [Tailscale admin console](https://login.tailscale.com/admin/settings/oauth), create an OAuth client with **Auth Keys → Write** scope
> 2. Ensure the advertise tag (e.g. `tag:tsidp`) is defined in your ACL `tagOwners`
> 3. Set `TS_AUTHKEY` to your OAuth client secret (`tskey-client-...`)
> 4. Set `TS_ADVERTISE_TAGS` (or `--advertise-tags`) — **required** when using OAuth client secrets
>
> ```yaml
> environment:
>   - TS_AUTHKEY=tskey-client-xxxxx
>   - TS_ADVERTISE_TAGS=tag:tsidp
> ```

> [!NOTE]
> **Using Docker Secrets**
>
> Passing `TS_AUTHKEY` as a plain environment variable puts the key in `docker inspect` output and the container's process environment. To avoid that, mount the key as a [Docker secret](https://docs.docker.com/compose/how-tos/use-secrets/) and point tsidp at the mounted file with `TS_AUTHKEY_FILE` instead:
>
> ```yaml
> services:
>   tsidp:
>     image: ghcr.io/tailscale/tsidp:latest
>     environment:
>       - TAILSCALE_USE_WIP_CODE=1
>       - TS_STATE_DIR=/data
>       - TS_AUTHKEY_FILE=/run/secrets/ts_authkey
>     volumes:
>       - tsidp-data:/data
>     secrets:
>       - ts_authkey
> secrets:
>   ts_authkey:
>     file: ./ts_authkey.txt
> volumes:
>   tsidp-data:
> ```

### Other Ways to Build and Run

<details>
<summary>Building your own container</summary>

```bash
$ make docker-image
```

</details>

<details>
<summary>Using Go directly</summary>

If you'd like to build tsidp and / or run it directly you can do the following:

```bash
# Clone the Tailscale repository
$ git clone https://github.com/tailscale/tsidp.git
$ cd tsidp

# run with default values for flags
$ TAILSCALE_USE_WIP_CODE=1 TS_AUTHKEY={YOUR_TAILSCALE_AUTHKEY} TSNET_FORCE_LOGIN=1 go run .
```

</details>

## Setting an Application Capability Grant

> [!IMPORTANT]
> Access to the admin UI and dynamic client registration endpoints are **denied** by default.

> [!WARNING]
> tsidp's application capability schema are still in development and may change at anytime.

- Set an [Application capability](https://tailscale.com/kb/1537/grants-app-capabilities) to grant access to the admin UI and DCR endpoints.
- Configure grants in the [**Access controls**](https://login.tailscale.com/admin/acls/) page of the Tailscale admin console.
- App capability grants are per request and updated immediately. No need to restart tsidp.

### Example

```hujson
"grants": [
  {
    // Very permissive and suitable only for testing.
    "src": ["*"],
    "dst": ["*"],

    // Example of a grant for tsidp:
    "app": {
      "tailscale.com/cap/tsidp": [
        {
          // allow access to UI
          "allow_admin_ui": true,

          // allow dynamic client registration
          "allow_dcr": true,

          // Secure Token Service (STS) controls
          "users":     ["*"],
          "resources": ["*"],

          // extraClaims are included in the id_token
          // recommend: keep this small and simple
          "extraClaims": {
            "bools": true,
            "strings": "Mon Jan 2 15:04:05 MST 2006",
            "numbers": 180,
            "array1": [1,2,3],
            "array2": ["one", "two", "three"]
          },

          // include extraClaims data in /userinfo response
          "includeInUserInfo": true,
        },
      ],
    },
  },
],
```

## tsidp Configuration Options

The `tsidp-server` is configured by several command-line flags:

| Flag                           | Description                                                                                        | Default  |
| ------------------------------ | -------------------------------------------------------------------------------------------------- | -------- |
| `-dir <path>`                  | Directory path to save tsnet and tsidp state. Recommend to be set.                                 | `""`     |
| `-hostname <hostname>`         | hostname on tailnet. Will become `<hostname>.your-tailnet.ts.net`                                  | `idp`    |
| `-port <port>`                 | Port to listen on                                                                                  | `443`    |
| `-local-port <port>`           | Listen on `localhost:<port>`. Useful for testing                                                   | disabled |
| `-use-local-tailscaled`        | Use local tailscaled instead of tsnet                                                              | `false`  |
| `-funnel`                      | Use Tailscale Funnel to make tsidp available on the public internet so it works with SaaS products | disabled |
| `-enable-sts`                  | Enable OAuth token exchange using RFC 8693                                                         | disabled |
| `-cimd-allowed-hosts <hosts>`  | Hosts whose [CIMD clients](#connecting-cloud-mcp-clients-over-funnel) may sign in, e.g. `claude.ai` | `""`     |
| `-advertise-tags <tags>`       | Comma-separated advertise tags (e.g. `tag:tsidp`). Required when using OAuth client secrets        | `""`     |
| `-login-server <url>`          | Base URL of a non-Tailscale control server (e.g. Headscale). Must be an http(s) URL                | `""`     |
| `-log <level>`                 | Set logging level: `debug`, `info`, `warn`, `error`                                                | `info`   |
| `-debug-all-requests`          | For development. Prints all requests and responses                                                 | disabled |
| `-debug-tsnet`                 | For development. Enables debug level logging with tsnet connection                                 | disabled |

### CLI Environment Variables

The `tsidp-server` binary is configured through the CLI flags above. However, there are several environment variables that configure the libraries `tsidp-server` uses to connect to the tailnet.

#### Required

- `TAILSCALE_USE_WIP_CODE=1`: required while tsidp is in development (<v1.0.0).

#### Optional

These environment variables are used when tsidp does not have any state information set in `-dir <path>`.

> [!WARNING]
> **Serverless/Stateless Deployment**: tsidp requires persistent state storage to function properly in production. Without a persistent `-dir`, the service will re-register with Tailscale on every restart, lose dynamic OIDC client registrations, and invalidate user sessions. Serverless environments without persistent storage are not recommended for production use.

- `TS_AUTHKEY=<key>`: Key for registering a tsidp as a new node on your tailnet. Can be a traditional auth key or OAuth client secret (tskey-client-xxx). If omitted, a link will be printed to manually register.
- `TS_AUTHKEY_FILE=<path>` / `-authkey-file <path>`: Same as `TS_AUTHKEY`, but reads the key from a file - useful when your key comes from a Docker/Kubernetes secret instead of an env var. Don't set this alongside `TS_AUTHKEY`; tsidp will refuse to start rather than guess which one you meant. If the file is missing, tsidp just logs a warning and carries on (it may already be registered from a previous boot). No effect with `-use-local-tailscaled`.
- `TS_ADVERTISE_TAGS=<tags>`: Comma-separated advertise tags (e.g., "tag:tsidp,tag:server"). Optional, but required when using OAuth client secrets.
- `TS_LOGIN_SERVER=<url>` / `-login-server <url>`: Base URL of the control server to use instead of the Tailscale default (`https://controlplane.tailscale.com`), for example a [Headscale](https://github.com/juanfont/headscale) server. Must be an absolute `http://` or `https://` URL; tsidp refuses to start otherwise (credentials, a query string or a fragment are also rejected). When unset, tsnet's own `TS_CONTROL_URL` environment variable is still honored; when set, `-login-server` / `TS_LOGIN_SERVER` takes precedence over `TS_CONTROL_URL`. No effect with `-use-local-tailscaled` (configure `tailscaled` itself with `tailscale up --login-server` instead).
- `TSNET_FORCE_LOGIN=1`: Force re-login of the node. Useful during development.

### Docker Environment Variables

The Docker image exposes the CLI flags through environment variables. If omitted the default values for the CLI flags will be used.

> [!NOTE]
> `TS_STATE_DIR` and `TS_HOSTNAME` are legacy names. These will be replaced by `TSIDP_STATE_DIR` and `TSIDP_HOSTNAME` in the future.

| Environment Variable                     | CLI flag                   |
| ---------------------------------------- | -------------------------- |
| `TS_STATE_DIR=<path>` _\*note prefix_    | `-dir <path>`              |
| `TS_HOSTNAME=<hostname>` _\*note prefix_ | `-hostname <hostname>`     |
| `TSIDP_PORT=<port>`                      | `-port <port>`             |
| `TSIDP_LOCAL_PORT=<local-port>`          | `-local-port <local-port>` |
| `TSIDP_USE_LOCAL_TAILSCALED=1`           | `-use-local-tailscaled`    |
| `TSIDP_USE_FUNNEL=1`                     | `-funnel`                  |
| `TSIDP_ENABLE_STS=1`                     | `-enable-sts`              |
| `TSIDP_CIMD_ALLOWED_HOSTS=<hosts>`       | `-cimd-allowed-hosts <hosts>` |
| `TSIDP_LOG=<level>`                      | `-log <level>`             |
| `TSIDP_DEBUG_TSNET=1`                    | `-debug-tsnet`             |
| `TSIDP_DEBUG_ALL_REQUESTS=1`             | `-debug-all-requests`      |
| `TS_AUTHKEY=<key>`                       | _(env var only)_           |
| `TS_AUTHKEY_FILE=<path>`                 | `-authkey-file <path>`     |
| `TS_ADVERTISE_TAGS=<tags>`               | `-advertise-tags <tags>`   |
| `TS_LOGIN_SERVER=<url>`                  | `-login-server <url>`      |

## Application Configuration Guides (WIP)

tsidp can be used as IdP server for any application that supports custom OIDC providers.

> [!IMPORTANT]
> Note: If you'd like to use tsidp to login to a SaaS application outside of your tailnet rather than a self-hosted app inside of your tailnet, you'll need to run tsidp with `--funnel` enabled.

- [Proxmox](docs/proxmox/README.md)

### TODOs

- (TODO) Grafana
- (TODO) open-webui
- (TODO) Jellyfin
- (TODO) Salesforce
- (TODO) ...

## MCP Configuration Guides

tsidp supports all of the endpoints required & suggested by the [MCP Authorization specification](https://modelcontextprotocol.io/specification/draft/basic/authorization), including Dynamic Client Registration (DCR). More information can be found in the following examples:

- [MCP Client / Server](./examples/mcp-server/README.md)
- [MCP Client / Gateway Server](./examples/mcp-gateway/README.md)

### Connecting cloud MCP clients over Funnel

A cloud client such as Claude reaches tsidp through Funnel, where dynamic client registration is not available. It can use an [OAuth Client ID Metadata Document](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration) (CIMD) instead: its `client_id` is an `https://` URL, and tsidp reads the client's redirect URIs from the JSON document at that URL. There is no client to register and no secret to copy.

This is off by default. To turn it on, list the hosts whose clients you want to accept:

```bash
tsidp-server -funnel -cimd-allowed-hosts claude.ai
```

- Hosts are matched exactly, with no wildcards. tsidp never fetches a document from any other host.
- Only list a host if you trust everyone who can publish files on it.
- Signing in still requires a device on your tailnet, and tsidp asks the user to approve the client every time.
- MCP clients name the MCP server as a `resource`, so users need [a grant for it](./examples/mcp-server/README.md#2-update-the-acl-rules-on-your-tailnet).

## Support

This is an experimental, work in progress, [community project](https://tailscale.com/kb/1531/community-projects). For issues or questions, file issues on the [GitHub repository](https://github.com/tailscale/tsidp).

## License

BSD-3-Clause License. See [LICENSE](./LICENSE) for details.
