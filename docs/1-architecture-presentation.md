# Introduction

`sec-gate-oidc` is an afb-binder v4 extension.

It leverages binder hooking capabilities to enforce authentication
from an external authority (IDP) to allow/deny HTTP/REST/WEBsocket requests.

Hooked input request can be checked against:

* LOA (Level Of Assurance): defines the level of trust you have in a given
  external authentication source.
  There is no standard to define LOA, most people loosely map it on NIST definition:

  * loa=0 public access
  * loa=1 basic authentication (just better than nothing)
  * loa=2 typical authentication (usually provided some trusted attributes as roles or groups).
  * loa=3 more trusted authentication (two factors ?)
  * loa=6 live critical authentication.

* Security attributes: allow fine grain access controls to be added.
  They define a set of labels that should be provided by your IDP.

  * Enterprise IDPs typically provide either groups or roles.
  * Github provides organizations, repositories...
  * onelogin maps groups on local roles or ldap/AD member of request.

Each IDP has its own way to provide attributes.
IDP security labels map to Cynagora's permissions through an
independent json configuration file, where security administrator
may define a per IDP label/privilege mapping.

Typical access control:

``` json
 {"uid": "geoloc","uri":"unix:@gps-api", "loa":1, "require":["geoloc-role"]},
```

## Workflow

sec-gate-oidc handshake relies on openid-connect specification.
Any non openid authentication authority has to fake an official openid-c IDP.
Social oAuh2 authority such as Github or Facebook are very close to OpenID
and require little customization, some others such as PAM or LDAP require
a specific adapter plugin.

To cut a long story short:

* When users try to access a protected resource (loa > 0),
  sgate intercepts the request and checks for current session LOA (Level of Assurance)
  and security attributes(groups/roles).
  When session does not hold enough privileges to access requested resource,
  sgate redirects client browser toward a list of configured IDPs that match
  resource requested LOA.

* User chooses one IDP from proposed list and sgate redirects client browser
  to selected authority login-page to retrieve a token-id access code.
  This redirection should include application client-id, requested scope,
  session state... and scope, as client-id should match application
  configuration at remote authority side.

* Authority authenticates the user with a login/password challenge
  or any other authentication method it supports.
  When done it redirects client UI browser to the configured application
  redirect_uri with an access-token code matching requested application scope.

* sgate requests through a REST back channel the authority 'authorize' endpoint
  to retrieve the
  [JWT(Json-Web-Token)](https://developer.yahoo.com/sign-in-with-yahoo/#decoding-id-token)
  holding user identity attributes.

* sgate validates and retrieves user identity attributes from JWT and maps
  them onto client session social and federated user cookies.
  Then it checks if this user is already known within current fedid-store.

* if the user is unknown then sgate redirects the client browser to globally
  configured registration page.
  After first authentication, the browser is directly redirected to the requested resource.

Details on OpenId-Connect specifications can be found [here](https://openid.net/developers/specs/).

**Note:**

* When the same user wishes to authenticate from two different IDPs (e.g. office/home)
  then it should federate both social accounts.
  The sgate prevents a user with the same pseudo/email to register from two different
  authorities.
  When a user with the same pseudo/email tries to register from a second authority,
  he is automatically redirected to the federation page.
  In order to federate the user has to assert that he holds both social accounts
  credentials (login/password).

* LOA and security attributes.
  The LOA (Level Of Assurance) defines the level of trust you have in a given authentication.
  This LOA is statically defined within the configuration and
  user may choose which LOA fits with a given IDP/profile.
  The security attributes are dynamically provided by the IDP after the authentication,
  as a result it is possible to preselect an IDP because of requested LOA,
  but it is not possible to preselect an IDP that will match requested security attributes.

## Documentation

* [Installation Guide]({% chapter_link oidc_binding.installation-guide %})
* [Configuration]({% chapter_link oidc_binding.configuration %})
* [Secure Gate SVC API]({% chapter_link oidc_binding.sgate-ui-api %})
* [Running and Testing]({% chapter_link oidc_binding.running-and-testing %})
* [pcsc library]({% chapter_link oidc_binding.libraries.pcscd-libs %})

## Support/sources

`sec-gate-oidc` is part of redpesk-common and relies on
[redpesk-core]({% chapter_link apis-services-doc.available-services %})

* Community support [#redpesk-core:matrix.org]( {% chapter_link community-doc.support %})
* Source code: [github/redpesk-common](https://github.com/redpesk-common)

## HTML5 test page

![asset/sec-gate-oidc-archi](assets/sec-gate-oidc-archi.jpg)
