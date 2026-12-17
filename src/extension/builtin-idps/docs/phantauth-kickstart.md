# PhantAuth IDP configuration quickstart

PhantAuth is not a real IDP, but more a tool for openid-connect client test and certification. It hardly requires configuration and might be very convenient for your CI/QA testing environment.

Note that PhantAuth provides a quite complete set of REST API to automate your CI testing scenario. Check API documentation [here](https://www.phantauth.net/api/)

![home-documentation](../../../../docs/assets/phantauth/01-documentation-api.png)

## Request a developer account

PhantAuth is fully open source, and no registration is required. This does not prevent you from giving a small donation to cover operation costs [pricing](https://www.phantauth.net/doc/#pricing).

## Get your application clientid

PhantAuth allows you to use any random clientid. Simply generate a secret [here](https://www.phantauth.net/).

![register-clientid](../../../../docs/assets/phantauth/02-get-clientid.png)

## Register your login URL

No need to register your redirect URI, any one will do the job. This being said, you still need a valid endpoint to accept redirect after a valid authentication.

```json
    "statics": {
        "login": "/sgate/phantauth/login",
        "logo": "/sgate/phantauth/logo-64px.png",
    }
```

## Add users

No need to request a user. PhantAuth provides a fake login with no password. At login time user may choose its own attributes.

![register-user](../../../../docs/assets/phantauth/04-authenticate-user.png)


## Mapping role on sgate security attributes

PhantAuth does not handle groups/roles as such. Nevertheless, for testing purposes, you may still use gender or other attributes as fake security attributes.

To do so, create a profile that requests corresponding identity attributes. Available scope [here](https://www.phantauth.net/doc/integration#scope).

```json

    "profiles": [
        {"uid":"basic", "loa":1, "scope":"openid profile"},
        {"uid":"basic", "loa":2, "scope":"openid profile address"}
    ]

```

Then map one of the returned keys from JWT token_id as sgate security attribute.

```json
    "schema": {
        "attrs": "address",
    },
```

## Minimalist PhantAuth config

A minimalist configuration may look like the following one. Check the configuration section for options list.

```json
{
  "name": "afb-oidc",
  "rootdir":  "/my/sgate/rootdir",
  "https": true,
  "https-cert": "./project/ssl/devel-cert.pem",
  "https-key": "./project/ssl/devel-key.pem",
  "extension": "libafb-sec-gate-oidc-ext.so",
  "binding" : [{"uid": "fedid-api", "path": "fedid-binding.so"}],

  "@extconfig": {
    "sec-gate-oidc": {
        "api": "sgate",
        "globals": {
            "login": "/sgate/common/login.html",
            "register": "/sgate/common/register.html",
            "fedlink": "/sgate/common/fedlink.html",
            "error": "/sgate/common/error.html",
        },

        "idps": [{
        {
            "uid": "phantauth",
            "type": "oidc",
            "credentials": {
                "clientid": "sec-gate-oidc-iotbzh",
                "secret": "3ON5yAxX",
            },
            "wellknown": {
                "discovery": "https://www.phantauth.net/.well-known/openid-configuration",
            },
            "statics": {
                "login": "/sgate/phantauth/login",
                "logo": "/sgate/phantauth/logo-64px.png",
                "timeout": 600
            },
            "profiles": [
                {"uid":"basic", "loa":1, "scope":"openid profile"},
            ]
        }],

        "alias": [
            {"uid": "idp-phantauth" , "url":"/sgate/onlogin", "path":"idps/phantauth" },

            {"uid": "public" , "url":"/public", "path":"public" },
            {"uid": "private", "url":"/private",  "loa":1, "path":"private" },
            {"uid": "confidential", "url":"/confidential", "loa":2, "path":"confidential" },
        ]
    }
  }
}
```
