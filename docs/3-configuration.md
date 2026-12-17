# Configuration

## sec-gate-oidc AFB binder config

sgate relies on the new V4 afb-binder config file.

*It is highly recommended to check your config.json with a json linter after any modification.*

```bash
# check config.json validity with JQ
jq < oidc-config.json
```

### Binder standard config

The initial part of oidc-config.json is not specific to the secure-gate
and is common for any afb-binder config.
It configures basic afb-binder options like port, ssl, rootdir...

```json
{
  "name": "afb-oidc",
  "verbose": 2,
  "port": 1234,
  "https": true,
  "https-cert": "../data/ssl/devel-cert.pem",
  "https-key": "../data/ssl/devel-key.pem",
  "extension": "./package/lib/sec-gate-oidc.extso",
  "rootdir":  "../data",
  "roothttp": "htdocs",
}
```

### FedID companion binding

fedid-binding provides the identity federation API.
It is designed as a replaceable component, so you may choose
to replace it with your own version.

Current implementation has to share the same afb-binder than
the sgate extension.
This constraint may be removed in future versions of the extension.

fedid-binding is a native afb-V4 binding, it's configuration only requires
the path to the `fedid-sqllite.db` database file.
When no configuration is provided the default path is `/var/tmp/fedid-sqllite.db`.

```json
"binding" : [
  {"uid": "fedid-api",
   "path": "/usr/local/fedid-binding/lib/fedid-binding.so",
   "config": {"dbpath":"/var/store/fedid-sqllite.db"}
  }
],
```

*Note*:

* At init time, FedID checks for sqllite.db file.
  If not present it creates an empty DB with corresponding fedid schema.
  As a result, during development phase, developers may safely delete
  the sqllite.db and restart a test from a fresh empty identity federation
  data store.

* FedID binding provides AFB-V4 type converters.
  These converters are shared between sgate extension and FedID binding.
  They are implemented as an independent sharelib that is shipped with
  FedID but required by the sgate extension.

For further information on AFB-v4 types check [redpesk-documentation]({% chapter_link afb-binding-c.bindings-version-4-references.types-and-globals %}).


### sgate extension

sgate is not a binding, but a binder-v4 extension.
As a result it has access to every internal API from the binder
and is not bound to any security restriction like a normal binding is.

Technically the extension implements hooks on defined API/URL
and intercepts the incoming requests to check if authentication
level is acceptable or not.

### Configuration

Configuration is split into sections:

* **global**: defines default URL and global session timeout.
* **idps**: one configuration per IDP (authentication authority).
* **apis**: imported API exposure and access control for REST/WEBsocket.
* **alias**: HTTP access control.
* **plugins**: declaration of plugins (since version 2.0.0).

### Global section

The global section defines where a user should be redirected when hitting a protected resource.
Note that when WebSocket is used the same information is provided to the client UI
as an event in place of a traditional HTTP redirect.

```json
"@extconfig": {
    "sgate": {
      "api": "sgate",
      "info": "oidc secure gate demo config",
      "globals": {
          "info" : "some misc useful info",
          "login": "/sgate/common/login.html",
          "register": "/sgate/common/register.html",
          "federate": "/sgate/common/fedlink.html",
          "home": "/",
          "error": "/sgate/common/error.html",
          "timeout": 600,
          "cache": 5000,
      },
    }
}
```
* **api**: name of the sgate API as viewed from external application.

* **login**: redirect URL for authority selection when an authentication
  is not strong enough. This page should present the IDP selection list
  to the client browser.
  **Note:** when login is not defined and only one IDP with one profile
  is present in `config.json`, sgate bypasses authorities selection page
  and redirects client browser to the first idp/profile login page.
  This is typically when your authority already gets an IDP selection page.

* **register**:  redirect URL when on first authentication of a given user
  from a given authority.
  This page should request some basic user attributes such as pseudo and email.

* **fedlink**: redirect URL to link two external identities to a unique local identity.

* **timeout**: global default session timeout in seconds.
  Defines how often an authority authentication token should be rechecked
  (from last authentication time and not from HTTP/REST request).
  Default:600s

* **cache**: default access control list cache in ms.
  Defined how often access control should be rechecked for a given Alias/API.
  Default: 5000ms

### IDP section

A JSON array defining each authentication authority.
Default authority is oAuth2/OpenID-connect compliant.
Nevertheless it is possible to add custom local/remote authority
(check pam plugin as example).

```json
{
    "uid": "onelogin",
    "type": "oidc",
    "info": "Free OpenIdC testing authority (http://onelogin.com)",
    "credentials": {
      "clientid": "---my-client-app--id----",
      "secret": "---my-client-app-secret---",
    },
    "wellknown": {
        "discovery": "https://iot-bzh-dev.onelogin.com/oidc/2/.well-known/openid-configuration"
    },
    "statics": {
        "login": "/sgate/onelogin/login",
        "logo": "/sgate/onelogin/logo-64px.png",
        "timeout": 600
    },
    "profiles": [
        {"uid":"basic", "loa":1, "scope":"user:email"},
        {"uid":"teams", "loa":2, "scope":"read:org", "attrs":"organizations_url"}
    ],
    "plugin": { ... }
}
```

* **uid**: IDP unique label

* **type**: defines builtin/plugin IDP code to be used, when not defined type=uid.

* **info**: miscellaneous text presented with IDP list page.

* **credentials**: this information should be provided by your external authority.
   OpenID-Connect typically requires a ClientID and a Secret but, depending on the IDP,
   you may have other types of credential.
   You may check OpenID-Connect generic protocol [here](https://openid.net/connect)
   and onelogin specifics [here](https://docs.onelogin.com)
   (go to **developers/apps/authorizing-oauth-apps** after signup/login).

* **wellknown**: remote IDP authority URLs. Following URL/URI should be available
   without your IDP administration console, as hereafter:

![onelogin-discovery-uri](./assets/onelogin-discovery.png)

    * **discovery**: remote IDP authority URLs, typically one URL to request
      the initial authentication token, then another one to request the access
      token and finally as many URLs as needed for identity services provided
      by the authority.
      For further info about discovery check
      [openid-discovery-spec](https://openid.net/specs/openid-connect-discovery-1_0.html).

       When available wellknown URI will be queried as sgate startup time
       and will automatically populate all the following parameters.
       *Note that wellknown URI is required by openid-connect specification.
       Using a static definition in place of wellknown may save a few seconds
       at sgate service startup time.*

    * **lazy**: when true, sgate starts when discovery-url is invalid
      or network not accessible.
      This might help when testing/debugging without network connectivity.

    * **tokenid**: HTTP page to retrieve authentication tokenid code.
      When an authentication is required, the sgate redirects client UI to this URL.
      Then if needed the authority prompts user for authentication, in all the other
      cases authority should automatically redirect back sgate in SSO (Single-Sign-On).
      When authentication is successful IDP redirects client UI back to the secure gate
      'login' alias defined later in the 'statics' section of your oidc-config.json.

    * **authorize**: REST exchange authentication endpoint.
      Provides an access-token from the authentication tokenid received
      from 'tokenid' SSO. The request to 'authorize' does not go through user browser,
      this avoids exposing IDP application secret to user browser.

    * **userinfo**: REST authority identity service. Provides identity attributes matching
      requesting scope.
      *Note that some authority as onelogin has multiple identity endpoints depending on
      requested attributes*.

* **statics**: define the REST/HTTP endpoint created by the secure-gate for IDPs
  protocol handshake.

  * **login**: this is where remote IDP should redirect user after a valid HTTP
    authentication. When this page is called without a valid code from
    the authority, user HTML application is redirected back to corresponding authority.

  * **logout**: where IDP should post a back-channel logout when user session timeout expires.
    For further information about global logout check
    [openid-logout-spec](https://openid.net/specs/openid-connect-backchannel-1_0.html).

  * **logo**: miscellaneous information provided to login page which lists available IDPs.

  * **timeout**: default timeout for this specific IDPs. After timeout expiration, IDP LOA
    is reset to zero which forces a token renewal negotiation.

* **profile**: each authority may support multiple
  [scope](https://auth0.com/docs/scopes/openid-connect-scopes) of authentication.
   A given scope typically implies a different authentication method
   (e.g. single vs double factor) and provides access to different user identity attributes.
   Scopes depend on IDP, most of them propose an 'email' scope that typically responds
   to a basic LOA=1 model.

  * **uid**: unique profile label.

  * **loa**: level of assurance attached to this IDP profile.

  * **scope**: request scope when requesting authentication.

  * **slave**: secondary authentication only, this profile should be initially linked
    to a main profile.

  * **attrs**: custom IDP attributes string. It is used to request further identity
    information from IDP services. In the case of Github, 'organizations_url' is the json key
     used to return organizations to a user.

* **plugin**: a single plugin description as explained below (see *Plugins section*).

### API section

List of binding APIs that sgate should make visible to external clients
as with '--ws-client' binder command line argument.

When a requested privilege is not present sgate redirects client browser to login page.
Note that WebSocket does not support redirect, when a websocket request is refused
the application only receives an "UNAUTHORIZED" error status.

User application should subscribe to sgate events to be notified of refusal/error messages.

API is a json array that contains at least the API name to import and expose.
Technically, defining an API here is somehow equivalent to use afb-binder --ws-client argument.


```json
"apis": [
    {"uid": "api_1"},
    {"uid": "api_2","uri":"unix:@api_2", "loa":1, "require": ["user"], "lazy":1},
    {"uid": "api_3"","uri":"tcp:localhost:1235/api_name", "loa":2, "require": ["user","admin"], "lazy":1},
    {"uid": "api_xxx","uri":"unix:/tmp/spawn-binding/sample", "loa":1, "require": ["user"], "lazy":1}
    {"uid": "fedid","info":"internal federated ID service","loa":3,"uri":"@fedid", "require":"admin"},
],
```

* **uid**: API name as exported on sgate external interface.

* **info**: miscellaneous user info presented to application when an authentication is required.

* **loa**: level of assurance requested to access this page.
  Any IDP with equal or greater LOA will let the request go though.
  When LOA is negative then the IDP should exactly request LOA.
  This is a very simple model to force a specific IDP on a given set of resources.

* **require**: a list of security labels checked against identity authority.
  This list varies from one IDP to another.
  Warning: this list is a logical OR, one match is enough to pass the check.

* **prio**: access control priority list. The highest number being checked first.
  Priority key might be used to implement complex access control
  as local AND case for security attributes.

* **uri**: which API to import. The "@api_name" is the preferred method to import
  APIs from bindings running on the same Linux instance. To import APIs from bindings
  running on a remote Linux instance use 'tcp:hostname:port/api'
  as with the --ws-client afb-binding command line option.

* **lazy**: when true, sgate will start even if the API to import is not present.

### Alias section

Same as API section but for HTTP request.

Alias array is somehow equivalent to an afb-binder "--alias" arguments that would
have privilege requirement. When a user tries to access an alias without enough
privileges, his browser is redirected to the corresponding login page.

```json
"alias": [
        {"uid": "idp-common", "url":"/sgate/common", "path":"idps/common" },
        {"uid": "idp-onelogin" , "url":"/sgate/onelogin"   ,"loa":0, "path":"idps/onelogin" },
        {"uid": "public" , "info": "Anonymous access allowed", "url":"/public", "path":"public" },
        {"uid": "private", "info": "Required basic authentication", "url":"/private",  "loa":1, "path":"private" },
        {"uid": "confidential", "info": "Required teams authentication", "url":"/confidential", "loa":2, "path":"confidential", "require": ["admin"] },
        {"uid
```

* **uid**: alias name as exported on sgate external interface.

* **info**: miscellaneous user info presented to application when an authentication is required.

* **loa**: level of assurance requested to access this page.

* **require**: a logical 'OR' list of requested IDP attributes.
  Note that you usually do not control IDP group/roles attributes so when supporting
  multiple authorities you may have several names for the same privilege.

* **prio**: access control priority list.
  Priority is an option to implement logical AND access control.
  The highest priority is executed first and all rules should pass for access
  to be granted to the requesting client.

### Plugins section

This section contains either a single plugin description or an array
of such description.

```json
"plugins": [
      {
         "info": "custom params for pam plugin (note: idp->uid:pam-login should match one plugin idp uid)",
         "ldpath": "/usr/lib/plugins/libidp-sgate-pam-auth.so",
         "gids": 16
      }
   ]
```

* **ldpath**: A colon (:) separated list of paths where the plugin library is to be looked for.


