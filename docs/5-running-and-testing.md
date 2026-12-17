# Running/Testing

afb-sec-gate-oidc is an afb-binder-v4 extension and cannot work with afb-binder-v3.

Check with `afb-binder --version` that your version is greater than or equal to 4.0.0

## Requirements

* you should have a valid afb-binder >= v4.0.0 installed.
* you should write or copy a sample oidc-config.json.
* you should know the path to:

  * `libafb-sec-gate-oidc-ext.so` extension.
  * `fedid-binding.so` binding.
  * `libfedid-types.so` type converters.

* you need a test client
  * `sec-gate-oidc` basic HTML/JS testing pages.
  * `sec-gate-webui` for one-page HTML Angular.

If you run redpesk or an [`SDK` container]({% chapter_link sdk-container-doc.overview %}), simply install the package with `dnf install sec-gate-oidc`

## Quick test

### Start sec-gate-oidc examples

Use one of the default config templates to write your own one and start
the binder with your own oidc-config.json

```bash
 # check with PAM login as fake IDP
 afb-binder --config=/my_config/oidc-local.json
```

**Note:** *any test with an external authority requires a minimum level of remote configuration.
Check specific IDPs requirement before trying oidc-oauth2.json examples.*

### Connect to HTML5 test page

Connect your browser to your sec-gate-oidc service with `https://target:port`
to display corresponding HTML5 test page.
When testing on your local machine, redirect URI should look like
https://localhost:1234. When running sgate on a target you should
use https://target-ip-addr.
* Note:

  * HTTPS requires SSL certificates.
    Check $PROJECT/data/ssl/gen-cert.sh to generated self signed SSL certificates.
    For development only, you may also choose to remove SSL.
    To remove SSL simply set 'HTTPS':false within your oidc-config.json

  * Warning: most IDPs impose HTTPS connection when using anything different from
    localhost as redirect login URL.

### Run a test from building tree

Create a custom config file from examples available at '../data/etc/oidc-\*.json'.
When the configuration looks good try it with afb-binder --config.

Note that it is a good practice to check your json config
with 'jq' or equivalent tools before trying to use it.

```bash
    jq < ../data/etc/my-oidc-config.json
    afb-binder --config=../data/etc/my-oidc-config.json -v
```

## Setup your HTTPS/TLS environment

You need a TLS certificate for your HTTPS connection.
In development mode you may use `$SGATE/data/ssl/gen-cert.sh` to generate as many as you need.

Generated certificate should be declared with "https-cert" and "https-key" of afb-binder configuration.

```json
  "https": true,
  "https-cert": "../data/ssl/devel-cert.pem",
  "https-key": "../data/ssl/devel-key.pem",
  "extension": "./package/lib/libafb-sec-gate-oidc-ext.so",
```

## Make visible your HTML pages/applications

Make visible your HTML/JS files from sgate in order to expose it to client browser.
During tests you probably want to run everything with relative path from afb-binder rootdir.

```json
   "roothttp": ".",
   "rootdir":  "../data/htdocs",
```

Note: if your application requires some absolute path, use alias to make files external to
rootdir visible to client browser.

```json
 "alias": [
    {"uid": "external-files", "url":"/browser-path", "path":"/path/on/disk" },
        ...
]
```

## Create/import HTML login pages

sgate ships two sets of login pages.

* Simple/HTML5: for developer to understand the protocols.
* Angular/HTML5: for people who need a modern and production oriented HTML5/UI.

The first one is shipped within source code ```$SOURCES/data/htdocs```,
the second one is shipped through an independent package named ```sec-gate-webui```.

When installed, your HTML pages should match the global section of your configuration.

```json
     "globals": {
          "login": "/sgate/basic/login.html",
          "register": "/sgate/basic/register.html",
          "fedlink": "/sgate/basic/fedlink.html",
          "error": "/sgate/basic/error.html",
      },
```

'onepage' HTML5 URL style is supported and configured URLs may include '#' and/or
as many query list arguments as needed. The only constraint is that, when using a
query list, configured URL should include a trailing '&'.

```json
     "globals": {
          "login": "/sgate/onepage/myapp#login?style='cool'&",
          "register": "/sgate/onepage/myapp#register?style='cool'&",
          "fedlink": "/sgate/onepage/myapp#fedlink?style='cool'&",
          "error": "/sgate/onepage/myapp#error?style='cool'&",
      },
```

**WARNING**: global section uses browser URL, not disk path.
If URL/fullpath does not match afb-binder rootdir/httproot, you should use
the alias section to create an adequate match.

```json
"alias": [
    {"uid": "basic-html", "url":"/sgate/basic", "path":"idps/my-basic-html-pages" },
    {"uid": "smart-html", "url":"/sgate/onepage", "path":"idps/my-onepage-app" },
...
]
```

When correctly configured, trying to access a protected resource should redirect
your browser to either your login page to select one IDP from a list,
or your IDP if you only use one.

## Configure your IDP

This is the most tricky part as configuration is specific to each IDP.
Nevertheless, all IDPs share equivalent requirements to register a new application:

* register as a developer: some like Google, Microsoft... request a credit card,
  even if they promise that it is only to be sure that you are not a robot and
  that they will never use it.

* register an application: most IDPs will ask for name, logo...

* register application login redirect URI: this is the URI where your browser
  is redirected after a successful authentication.
  Note that this URI does not need to be visible from the IDP,
  it only has to be visible from your browser.
  As a result https://localhost:1324 or https://my-board.local can be valid.

* optionally they may ask a logout request.
  Note that contrarily to the login URI, the logout one should be directly accessible from the IDP.
  This is because logout is a back channel request that happens when user session terminates.

In order to test social authentication we recommend the 3 following authorities:

* [github](https://github.com/settings/applications/new): while not OpenID-connect but
   only oAuth2 compliant, Github remains very simple and flexible to use as identity authority.
   Furthermore as yourself and most of your developers bodies should already have an account,
   it is a very simple option to share test/config with colleagues and friends.

* [phantauth](https://www.phantauth.net/): this is not a real identity authority
  but more a very friendly reference tool to test/debug applications.
  Phantauth does not require any registration.
  You may generate as many client-id as needed and login page only asks a login without password.
  Note that Phantauth allows provisioning user or application directly via REST request,
  which may be very useful when trying to build an automatic CI test scenario.

* [onlogin](https://www.onelogin.com/developer-signup): this is a real identity provider
  that supports far more than openid. It's developer account is simple to activate and the
  limitations are more than acceptable (3 applications and 25 users) which should be more
  than enough to start.

  see onelogin [kick-start]({% chapter_link oidc_binding.kickstarts.onelogin-idp-config %})

They are many other openid-connect authorities that propose free developer accounts.
Unfortunately we did not find application registration as intuitive as on Github or onelogin.

