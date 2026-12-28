# @dappen/sectigo

Read certificates from Sectigo Certificate Manager (SCM). Nothing here requests,
renews or revokes a certificate.

## Methods

| Method            | What it does                                             |
| ----------------- | -------------------------------------------------------- |
| `list_cert_types` | List the SSL certificate types your API client can see   |
| `find_certs`      | Find certificates by common name (status, expiry, owner) |
| `download_cert`   | Save a certificate or its chain to `~/Downloads` or `outDir` |
| `find_domains`    | Find domains by name (validation status and expiry)      |

`download_cert` formats: `full-chain` (default), `certificate`, `bundle`
(intermediates and root) and `pkcs7`. None of them contain a private key.
Downloading the same ID and format again overwrites the file. Pass
`--input outDir=/some/folder` to save somewhere else; the folder is created if
it is missing.

`find_domains` needs an API key whose role can read domains and domain
validation.

## Setup

Create an API key in SCM (Admin, then API Keys). Give it the least powerful role
that works: a leaked key can do whatever its role allows.

```bash
swamp vault create local_encryption sectigo
swamp vault put sectigo CLIENT_ID
swamp vault put sectigo CLIENT_SECRET

swamp behavior create @dappen/sectigo sectigo \
  --global-arg 'clientId=${{ vault.get("sectigo", "CLIENT_ID") }}' \
  --global-arg 'clientSecret=${{ vault.get("sectigo", "CLIENT_SECRET") }}'
```

## Use

```bash
swamp behavior run sectigo find_certs --input commonName=www.example.com
swamp behavior run sectigo download_cert --input sslId=12345 --input format=certificate
swamp behavior run sectigo find_domains --input domain=example.com
```

It uses the hosts `auth.sso.sectigo.com` and `admin.enterprise.sectigo.com`.
