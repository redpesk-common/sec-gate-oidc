# LDAP IDP configuration quickstart

LDAP is obviously not openid-connect compliant, so with local authentication sgate fakes a full IDP. With LDAP it takes an initial request to check login/password while retrieving user profile, and a second request to retrieve groups the user belongs to.

Unfortunately LDAP does not support SSO (Single Sign On) and each time a session timeouts, you will have to confirm your password.

## Request a developer account.

As LDAP and Active Directory are usually handled by your company system administrator, you either already have an account or will probably never get one.

## Get your application clientid

LDAP does not use application clientid. You should check the schema with your system administrator in order to build authentication requests to:

* authenticate a user.
* retrieve authenticated user profile.
* retrieve groups authenticated user belongs to.

This information should go in the 'schema' section of your sgate config.json

```json
    "schema": {
        "uri": "ldap://ldap.ovh.iot",
        "login": "uid=%login%,ou=People,dc=vannes,dc=iot",
        "people": "ou=people,dc=vannes,dc=iot?uid,gecos,mail?sub?(cn=%login%)",
        "groups": "ou=groups,dc=vannes,dc=iot?dn?sub?(memberUid=%login%)",
    },
```
In every URL login is replaced by login name provided by user authentication.

* **uri:** your LDAP hostname, optionally you may force your port. *(note: ldap/ldaps is detected automatically())*.
* **login**: should match a user DN within your LDAP schema.
* **people**: schema dependent request to retrieve a given user profile.
* **groups**: schema dependent request to retrieve groups a user belongs to.

Before creating your config.json we advise you to check your schema with curl or LDAP search.

```bash
    # Replace %???% with values matching your LDAP company schema
    curl -u "%userdn% %ldapuri%/%groupdn%?dn?sub?%filter%"
```

Optionally you may also add the following arguments to schema config:
* **avatar**: default avatar for LDAP users.
* **gids**: max number of authorized group (default 32).
* **timeout**: max timeout in seconds (default 5).

## Register your login URL

There is no need to register a login URL, default should work for most developers. Furthermore it is recommended to use websocket over a GET/POST form to check a login/password. The logo is the logo that should be displayed to help user to select the right authentication authority.

```json
    "statics": {
        "login": "/sgate/ldap/login",
        "logo": "/sgate/ldap/logo-64px.png",
    }
```

## Retrieve application clientid/secret

There is no clientid/secret so the credential section is unused. As LDAP does not provide an authentication page, you should provide one and register it within the wellknown section.

```json
    "wellknown": {
        "tokenid": "/sgate/ldap/login.html"
    },
```

This page should request user login/password and either post it back to the same URI end point or, even better, use the websocket API to check login/password validity. Check sample LDAP login page at $SOURCE/data/htdocs/idps/ldap/login.html.

![login-page](../../../../docs/assets/ldap/04-ldap-login-form-sample.png)


## Add users

Any user matching your schema filter rules should be able to login into your application.

## Mapping role on sgate security attributes

Any groups retrieved with your group request filter are automatically treated as sgate security attributes.

## Minimalist LDAP config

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

        "idps": {
           "uid": "ldap-iotbzh",
            "type": "ldap",
            "info": "Iot.bzh internal LDAP",
            "statics": {
                "login": "/sgate/ldap/login",
                "logo": "/sgate/ldap/logo-64px.png",
            },
            "schema": {
                "uri": "ldap://ldap.ovh.iot",
                "login": "uid=%login%,ou=People,dc=vannes,dc=iot",
                "groups": "ou=groups,dc=vannes,dc=iot?dn?sub?(memberUid=%login%)",
                "people": "ou=people,dc=vannes,dc=iot?uid,gecos,mail?sub?(cn=%login%)",
                "signed": true,
            },
            "wellknown": {
                "tokenid": "/sgate/ldap/login.html"
            },
            "profiles": [
                {"uid":"login", "loa":1, "scope":"login"}
            ]
        },

        "alias": [
            {"uid": "idp-ldap"  , "url":"/sgate/ldap","loa":0, "path":"idps/ldap" },
            {"uid": "public" , "url":"/public", "path":"public" },
            {"uid": "private", "url":"/private",  "loa":1, "path":"private" },
            {"uid": "confidential", "url":"/confidential", "loa":2, "path":"confidential" },
        ]
    }
  }
}
```
