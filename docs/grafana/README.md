# Grafana Setup with tsidp

This section covers:
- Registering Grafana as a client in tsidp
- Configuring Grafana's generic OAuth login to use tsidp
- Mapping a tailnet identity to a Grafana role with an `extraClaims` grant
- The `token is not in JWT format` warning, which is expected

This example assumes:
- Grafana server: `https://grafana.yourtailnet.ts.net`
- tsidp instance: `https://idp.yourtailnet.ts.net`

Grafana's own server calls tsidp (to swap the login code for tokens, and to fetch the signing keys), so Grafana must be able to reach tsidp. If Grafana runs outside your tailnet, run tsidp with `--funnel` (see the note in the [README](../../README.md#application-configuration-guides-wip)).

## Register Grafana as a Client in tsidp

1. **Visit** `https://idp.yourtailnet.ts.net` and click "Add New Client"
2. **Add a redirect URI** for each address people use to reach Grafana:
   - `https://grafana.yourtailnet.ts.net/login/generic_oauth`
3. **Save the generated Client ID and Client Secret**; you'll use these in Grafana

## Choose the Grafana Role with an Application Capability Grant

You can decide a user's Grafana role from the tailnet side. tsidp copies the `extraClaims` of every matching [application capability grant](../../README.md#setting-an-application-capability-grant) into the id_token, so Grafana can read a claim instead of doing its own group logic.

In the **Access controls** page of the Tailscale admin console, add a grant like this for each role you want to hand out:

```hujson
{
  "src": ["group:grafana-admins"],
  "dst": ["*"],
  "app": {
    "tailscale.com/cap/tsidp": [
      {
        "extraClaims": {
          "grafana_role": "GrafanaAdmin"
        }
      }
    ]
  }
}
```

Use `"Admin"`, `"Editor"` or `"Viewer"` in other grants for other groups.

Things to know:
- Keep each person in **one** role grant. If two matching grants set the same single-value claim (like `grafana_role`), tsidp keeps the value from the first rule it sees and drops the others, so someone in two role groups can get either role. Claims whose value is a list (like `"groups": ["a", "b"]`) are combined and de-duplicated across grants instead.
- `extraClaims` can't replace claims tsidp sets itself (`sub`, `aud`, `iss`, `exp`, `iat`, `nbf`, `jti`, `email`, `username`, `key`, `addresses`, `nid`, `node`, `tailnet`, `tags`, `user`, `uid`). A grant that tries fails the token request.
- Grants are read on each request, so there is no need to restart tsidp.

## Configure Grafana

tsidp's endpoints come from its discovery document at `https://idp.yourtailnet.ts.net/.well-known/openid-configuration`.

| Grafana setting | Value |
| --- | --- |
| `auth_url` | `https://idp.yourtailnet.ts.net/authorize` |
| `token_url` | `https://idp.yourtailnet.ts.net/token` |
| `api_url` | `https://idp.yourtailnet.ts.net/userinfo` |
| `scopes` | `openid profile email` |
| `use_pkce` | `true` (tsidp supports the `plain` and `S256` PKCE methods) |
| `validate_id_token` | `true` |
| `jwk_set_url` | `https://idp.yourtailnet.ts.net/.well-known/jwks.json` |

Turn on `validate_id_token` and set `jwk_set_url`. tsidp signs the id_token with RS256, and the keys are served at the `jwks_uri` from the discovery document. Without them, Grafana trusts the id_token's claims unchecked, and the role claim decides who becomes an admin.

Use only the scopes `openid`, `profile`, `email` and `offline_access`. tsidp rejects any other scope (for example `groups`) with an `invalid_scope` error.

### `grafana.ini`

```ini
[auth.generic_oauth]
enabled = true
name = Tailscale
client_id = <client id from tsidp>
client_secret = <client secret from tsidp>
scopes = openid profile email
auth_url = https://idp.yourtailnet.ts.net/authorize
token_url = https://idp.yourtailnet.ts.net/token
api_url = https://idp.yourtailnet.ts.net/userinfo
use_pkce = true
validate_id_token = true
jwk_set_url = https://idp.yourtailnet.ts.net/.well-known/jwks.json
allow_sign_up = true

role_attribute_path = grafana_role
role_attribute_strict = true
allow_assign_grafana_admin = true
```

### Environment variables

The same settings, for a container or a systemd unit:

```bash
GF_AUTH_GENERIC_OAUTH_ENABLED=true
GF_AUTH_GENERIC_OAUTH_NAME=Tailscale
GF_AUTH_GENERIC_OAUTH_CLIENT_ID=<client id from tsidp>
GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=<client secret from tsidp>
GF_AUTH_GENERIC_OAUTH_SCOPES="openid profile email"
GF_AUTH_GENERIC_OAUTH_AUTH_URL=https://idp.yourtailnet.ts.net/authorize
GF_AUTH_GENERIC_OAUTH_TOKEN_URL=https://idp.yourtailnet.ts.net/token
GF_AUTH_GENERIC_OAUTH_API_URL=https://idp.yourtailnet.ts.net/userinfo
GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true
GF_AUTH_GENERIC_OAUTH_JWK_SET_URL=https://idp.yourtailnet.ts.net/.well-known/jwks.json
GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true
GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH=grafana_role
GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true
GF_AUTH_GENERIC_OAUTH_ALLOW_ASSIGN_GRAFANA_ADMIN=true
```

What the role settings do:
- `role_attribute_path` is the name of the claim that holds the role.
- `role_attribute_strict` denies login when the claim is missing, instead of falling back to a default role.
- `allow_assign_grafana_admin` is required for `GrafanaAdmin` to take effect.

## Test the Login

1. **Open an incognito browser window** and go to `https://grafana.yourtailnet.ts.net`
2. **Click "Sign in with Tailscale"** (or the name you set)
3. **Check the role** under Administration → Users and access → Users

## The "token is not in JWT format" Warning

Grafana logs this once per login:

```
logger=oauth.generic_oauth level=warn msg="Error retrieving access token payload" error="token is not in JWT format"
```

You can ignore it. Login and role mapping still work.

Why it happens: tsidp's token endpoint returns two different tokens. The id_token is a signed JWT. The access token is a random 32-byte hex string, not a JWT (`/userinfo` looks the session up by that string). Grafana also looks at the access token when it maps roles, and it appears to try reading the access token as a JWT even when it already found the role in the id_token. That can't work with an opaque token, and we know of no Grafana setting that skips it.

To hide it, lower that logger's level in `grafana.ini`. Real errors still show:

```ini
[log]
filters = oauth.generic_oauth:error
```

For reference, Grafana tracks this behavior in [grafana/grafana#111494](https://github.com/grafana/grafana/issues/111494).

## Look at What tsidp Sends

If a role doesn't map the way you expect, check the claims:
- The id_token's `sub` is `userid:<number>` (for example `userid:501`), not the bare number. Keep that in mind if you match on `sub`.
- `/userinfo` returns `sub`, `name`, `email`, `picture` and `username`. It includes your `extraClaims` only for grants that set `"includeInUserInfo": true`. The id_token always includes them.
