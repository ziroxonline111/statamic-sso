# Karelia SSO

SAML 2.0 single sign-on for the Statamic Control Panel. **[Product page](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/)** · [Documentation](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/docs/) · [Support](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/support/) · [Security](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/security/) · [Privacy](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/privacy/) · [EULA](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/eula/)

Let your team sign in to the Control Panel with the identity provider your organisation already uses. New people get an account at their first sign-in, their roles and user groups follow their groups in the identity provider at every sign-in, and when you are ready you can turn password sign-in off. Everything is set up in the Control Panel, without code.

![Tools → Single Sign-On: a test sign-in shows what the identity provider sent and what a real sign-in would do](https://raw.githubusercontent.com/ziroxonline111/statamic-sso/main/docs/overview.png)

## Why

Without single sign-on, every editor has one more password, and when someone leaves, someone has to remember to remove their Statamic account too. Statamic can sign in with OAuth providers, but many organisations manage their people in an identity provider that speaks SAML 2.0, and connecting one has meant writing code.

## Features

- **SAML 2.0 sign-in to the Control Panel.** A button on Statamic's sign-in page, with your own text, starts the sign-in at your identity provider.
- **Set up in the Control Panel.** Import your identity provider's metadata from its address or paste the XML, or enter its entity ID, sign-in URL and certificate by hand. Give your identity provider this site's metadata address, download the metadata file, or copy the values one by one.
- **Test sign-in.** Sign in at your identity provider and see the NameID and every attribute it sent, and what a real sign-in would do: which account, which roles and user groups. Nobody is signed in and nothing changes.
- **Accounts at the first sign-in**, with the email address and name from the identity provider, for people whose groups give them access to the Control Panel. You can turn this off.
- **Groups become roles and user groups at every sign-in.** Map an identity provider group to roles and user groups. Mapped roles and user groups are given and taken away as people's groups change; roles and user groups that are in no mapping are left alone.
- **Existing users are matched by email only for domains you trust.** Off by default. An account that is already linked to another identity provider account is never taken over by email.
- **Enforce single sign-on.** The sign-in page then shows only the single sign-on button, a password posted to it is refused, and any Control Panel session that did not start with single sign-on or a break-glass link is signed out at its next request.
- **Break-glass access for super admins.** If your identity provider is down, `php please sso:break-glass` on the server creates a one-time link that lets one super admin sign in with their password.
- **Attribute name presets** for the X.500 and eduPerson names (`urn:oid:…`) and the claim type URIs (`http://schemas.xmlsoap.org/…`), or your own attribute names.
- **Strict checks on every response.** See [How responses are checked](#how-responses-are-checked).

## Requirements

- Statamic 6.45 or later, **Pro edition**: several users, roles and user groups are Pro features
- PHP 8.3 or later, with the `openssl`, `dom` and `zlib` extensions
- An identity provider that supports SAML 2.0, takes sign-in requests with the HTTP-Redirect binding and posts its answer with the HTTP-POST binding
- `APP_URL` set to the address people use for your site, because the addresses you give the identity provider are made from it. Use HTTPS for a live site.

Karelia SSO has been tested by signing in for real through SimpleSAMLphp 2.5 as the identity provider. Other identity providers have not been tested; use **Test sign-in** to check what yours sends before you rely on it.

## Installation

```bash
composer require karelialabs/statamic-sso
```

**Single Sign-On** appears under **Tools** in the Control Panel for super admins. Nothing changes for anyone until an identity provider is set up.

## Setting up

1. Open **Tools → Single Sign-On**. Under **1. Give these to your identity provider**, copy the metadata address and add this site to your identity provider as a SAML application (also called a service provider or relying party). If your identity provider cannot read metadata, copy the entity ID, the reply URL (assertion consumer service) and the certificate.
2. In your identity provider:
   - Send a NameID that stays the same for each person and is never given to anyone else, also after they leave. Use a **persistent** NameID: it is made for this, and people keep their account when their email address changes. An email address or a username works only if your organization never gives it to another person later, because whoever has the NameID signs in to the account it is linked to. A temporary (transient) NameID is refused, because it changes at every sign-in.
   - Send the email address, the name and the groups as attributes.
   - Sign the response or the assertion with SHA-256.
   - Give the people who should get in access to the application.
3. Under **2. Your identity provider**, import your identity provider's metadata from its address, which must use HTTPS, or paste the XML.
4. Open **Settings**. Under **Users and groups**, choose the attribute names your identity provider uses, and map its groups to roles and user groups.
5. Back on **Tools → Single Sign-On**, click **Test sign-in**. Check the email address, the name, the groups and what a real sign-in would do.
6. Sign out and use the button on the sign-in page. When that works, you can enforce single sign-on (see below).

Every value can also be entered by hand under **Settings → Identity provider**. When your identity provider gets a new certificate, import its metadata again, or add the new certificate next to the old one: responses signed with either are accepted.

## Who gets in

At each sign-in, the account is found like this:

1. **The linked account.** At the first sign-in, the identity provider account (its NameID) is linked to the Statamic user, and from then on the link decides.
2. **No linked account, and no user has the email address:** a new account is created, if creating users is on and the person's groups give them access to the Control Panel. People whose groups give no access get no account.
3. **No linked account, but a user has the email address:** that account is used only if its domain is in **Match existing users by email for these domains** and the account is not linked to another identity provider account. Otherwise the sign-in is refused, so nobody takes over an account just by having its email address. The domain must match exactly: `example.com` does not cover `staff.example.com`. Only add a domain if your identity provider has checked that everyone really owns their address there.

Then the name and the email address are updated from the identity provider (the email address only if no other user has it), mapped roles and user groups are given and taken away, and the person is signed in if they have access to the Control Panel: a role or user group with *Access Control Panel*, or super admin. Someone who no longer has access gets the updated roles and user groups, but is not signed in.

**The first time an existing account is linked by email**, the person who just signed in with the identity provider becomes the only one who can use it. Karelia SSO:

- replaces its password with a long random one that nobody knows,
- signs out every session that was already signed in to it, on the front end and in the Control Panel, and refuses its remember-me cookies,
- removes its passkeys and its Statamic two-factor authentication,
- disconnects the accounts at other sign-in providers, such as GitHub or Google, that were connected to it with Statamic's OAuth sign-in.

The single sign-on that links the account stays signed in. If passwords are allowed on your site, the person can set a new one with *Forgot password*. Until then, when Statamic wants to confirm it is them, for example before they impersonate someone, they sign out and sign in with single sign-on again. Accounts that single sign-on creates and accounts that are already linked are not changed. The reset is written to your site's log. If the account cannot be saved, for example because another addon refuses it, the sign-in stops and nothing is linked.

A role with the *Super admin* permission makes everyone who gets it a super admin, so map it only from a group you trust with that. Karelia SSO never changes the *Super admin* setting in a user's own account: someone who is a super admin that way stays one, whatever their groups are, until you change it yourself.

Accounts created by single sign-on have no password.

## Enforcing single sign-on

Under **Settings → Sign-in**, turn on **Only allow single sign-on**. You can only turn it on while you are signed in with single sign-on yourself, so you know it works.

When it is on:

- The sign-in page shows only the single sign-on button: no password form, no passkeys and no other sign-in providers. A password posted to the sign-in address is refused with the same message for everyone.
- Every Control Panel request checks that the session started with single sign-on or a break-glass link. Any other session is signed out, also one that was already open when you turned enforcing on.

### Break-glass access

If your identity provider is down, run this on the server:

```bash
php please sso:break-glass admin@example.com
```

It prints a link. Opened within 15 minutes, in one browser, it shows the password form for that super admin only. Statamic's own sign-in then checks their password as usual. The link works once. Creating, opening and using a link is written to your site's log as a warning.

The command only works for a super admin who has a password, so keep one such account and keep its password somewhere safe. Only someone who can run commands on your server can create a link.

## How responses are checked

Responses are read and their signatures checked with [onelogin/php-saml](https://github.com/SAML-Toolkits/php-saml), in strict mode. On top of that, Karelia SSO requires:

- **A sign-in that started on this site, in the same browser.** Each response must answer a sign-in request this site sent in the last ten minutes, and it is finished in the browser that started it. Each request can be answered once. Unsolicited responses, also called IdP-initiated sign-in, are refused.
- **A signature.** The response or the assertion must be signed with one of the identity provider's certificates. You can require the assertion itself to be signed. SHA-1 and MD5 signatures are refused.
- **The right addresses.** The response must be addressed to this site's reply URL exactly, and the assertion must be meant for it: the audience must be this site's entity ID and the recipient this site's reply URL.
- **The right time.** The assertion must be valid now. Clocks may differ by up to three minutes.
- **One use.** Each assertion is accepted once.
- **The right identity provider.** The issuer must be the identity provider you set up.

Sign-in requests to the identity provider are signed with this site's own key, unless you turn that off under **Settings → Identity provider**. When a sign-in is refused, the person sees a short message and the reason is written to your site's log.

## Who can change the settings

Super admins only. People with *Configure addons* cannot open or save these settings, because whoever sets the identity provider decides who can sign in as whom.

## Good to know

- **Passwords keep working until you enforce single sign-on.** Anyone with a password can still sign in with it, and Statamic's *Forgot password* lets anyone with an account set one, also people whose account was created by single sign-on. Removing someone in your identity provider keeps them out only when single sign-on is enforced; otherwise delete their Statamic account too. A session they already have lasts until it ends.
- **Keep `storage/app/private/karelia-sso/` with your site.** It holds the site's own key pair (`sp.key` and `sp.crt`), created the first time it is needed, and `links.json`, which links each identity provider account to its user under a hash of the identity provider and the NameID. A new Laravel project keeps `storage/app/private` out of git, so the folder lives only on the server: back it up and keep it across deployments. If `links.json` is lost, people whose account was created by single sign-on can only sign in again if their email domain is trusted. If it cannot be read or is damaged, every single sign-on is refused until you restore it, instead of treating everyone as new. **Tools → Single Sign-On** then shows a warning, and the log says why. If the key pair is lost, a new one is made, and your identity provider needs the new certificate if it checks signed requests. The certificate is valid for ten years. Deleting a user removes their link.
- **Each copy of your site needs its own application in your identity provider.** The addresses are made from `APP_URL`, so staging and production have different ones.
- **Several web servers?** Pending sign-ins, answers on their way and used assertions are kept in Laravel's cache, so all servers must share one cache store, such as Redis or the database.
- **Sign-in starts on this site.** A link or bookmark to `https://your-site/sso/login` starts a sign-in. Responses the site did not ask for are refused.
- **No single logout.** Signing out of Statamic does not sign you out of your identity provider, or the other way round. Sessions last as long as Statamic's session lifetime.
- **Encrypted assertions are not supported** in this version. Responses must be signed.
- **The reply URL works without cookies.** Your identity provider posts the answer from another site, so the browser leaves this site's cookies out. Karelia SSO checks the answer there, keeps the result for two minutes under a one-time key, and finishes the sign-in on a page of this site where the browser sends its session again.
- **Statamic's own two-factor authentication is not asked for at single sign-on.** Your identity provider decides how people prove who they are, so require multi-factor authentication there. Statamic still asks for its code when someone signs in with a password.
- **People without a password** are asked by Statamic for a code sent by email when it needs to confirm it is them, so your site needs to be able to send email. Right after a single sign-on, Statamic does not ask, the same as after any other sign-in.
- **It covers the Control Panel.** Your site's front end, the REST API and GraphQL are not affected.
- **It extends Statamic's Control Panel sign-in controller** to add the button and to refuse passwords when single sign-on is enforced, so another addon that replaces the same controller cannot be used alongside it.
- **Network requests.** Karelia SSO contacts your identity provider only when a super admin imports metadata from an address. It uses HTTPS, or plain HTTP only to this machine, and never connects to a link-local address such as a cloud server's metadata service. It follows at most three redirects, to HTTPS addresses only, and reads at most 2 MB. Addresses on your own network are allowed, because that is where AD FS often lives. If the download fails, the reason is written to the log. It has no telemetry and never contacts us.
- **The settings are saved with Statamic's addon settings**, by default in `resources/addons/statamic-sso.yaml`, so they can go into git with the rest of your site. They contain no secrets: the identity provider's certificate is public.

## Uninstalling

1. If single sign-on is enforced, turn it off first, and make sure the people who need the Control Panel have a password.
2. Run `composer remove karelialabs/statamic-sso`.
3. Delete `resources/addons/statamic-sso.yaml` and the folder `storage/app/private/karelia-sso/`.

Accounts created by single sign-on stay, without passwords. Remove the application from your identity provider.

## Support

Email **support@karelialabs.com** with your Statamic version, the addon version and the name of your identity provider. For a sign-in problem, include what **Test sign-in** shows and the line from your site's log, with personal details removed. Questions and bug reports are welcome.

## Licence

Commercial. A licence from the Statamic Marketplace covers one production site; development and staging copies are free. See [LICENSE.md](LICENSE.md) and the [end user licence agreement](https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/eula/).
