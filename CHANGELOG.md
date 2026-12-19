# Changelog

## 1.0.1 (2026-12-19)

### Security

- **An account linked by email now belongs only to the person who signed in.** Before, someone who had made an account with a colleague's email address, for example by registering on the front end, could go on using it after the colleague's first single sign-on linked it: their password, sessions, remember-me cookie, passkeys and two-factor authentication all kept working, now with the roles that single sign-on gave the account. The first link by email now replaces the password with a random one, signs out every earlier session on the front end and in the Control Panel, refuses earlier remember-me cookies, removes the account's passkeys and Statamic two-factor authentication, and disconnects accounts at Statamic's OAuth providers. A save of the account by a request that read it before the link is refused, so it cannot bring them back. If the account cannot be saved, the sign-in stops and nothing is linked.
- **Enforced single sign-on could be passed by signing out first.** Signing out on the front end left the mark that a session started with single sign-on, so a password sign-in afterwards in the same browser counted as single sign-on. The mark is now removed at every sign-out and at every other sign-in.
- **Impersonation.** The exception that keeps a super admin's session working while they impersonate someone under enforced single sign-on now holds only for the impersonation that this super admin started.
- **Metadata import.** Link-local addresses, such as a cloud server's metadata service, are refused after the host name is looked up, and the download connects to the addresses that were checked. Redirects are followed by Karelia SSO itself: at most three, to HTTPS addresses that pass the same checks. A download stops at 2 MB while it is read, instead of being read whole first. A failed download shows a general message, and the details go to the log. Plain HTTP must also lead to this machine after the look-up.
- **Log entries.** Text from a sign-in response that has not been verified, and from download errors, is logged without line breaks or control characters, so it cannot pose as other log entries.
- **`links.json`.** A links file that cannot be read or is damaged now refuses every single sign-on, with the reason in the log and a warning on **Tools → Single Sign-On**. Before, it counted as a file without links. The file is now written to a temporary file and renamed into place while a lock is held, so a crash or two sign-ins at once cannot damage it.

### Changed

- A single sign-on now counts as a fresh sign-in for Statamic's elevated sessions, the same as a password, passkey or OAuth sign-in. A super admin who signed in with single sign-on can impersonate someone, and stop, while single sign-on is enforced.
- The README says more about linking by email, two-factor authentication, NameIDs and the *Super admin* setting.

### Upgrading

- Accounts that 1.0.0 already linked by email are not reset by this update. Their links have `"how": "email"` in `storage/app/private/karelia-sso/links.json`. If someone else could have made such an account before it was linked, keep a copy of the file and remove that entry. At the person's next single sign-on, the account is linked by email again and reset as described above.

### Licence and privacy

- The privacy policy is now version 1.1. It describes the reset of accounts linked by email and the time of the reset that is kept with the account. Read it at https://ziroxonline111.github.io/karelia-labs/products/karelia-sso/privacy/. The licence agreement is unchanged.

## 1.0.0 (2026-12-19)

First release.

- SAML 2.0 sign-in to the Control Panel, started from a button on Statamic's sign-in page with your own text.
- *Tools → Single Sign-On* for super admins: this site's metadata address, entity ID, reply URL and certificate to give the identity provider, a metadata download, and import of the identity provider's metadata from its address or as pasted XML. The identity provider can also be entered by hand in the settings.
- Test sign-in: shows the NameID and attributes the identity provider sent, and which account, roles and user groups a real sign-in would give, without signing anyone in or changing anything.
- Accounts at the first sign-in, with the email address and name from the identity provider, for people whose groups give them access to the Control Panel. Can be turned off.
- Identity provider groups mapped to roles and user groups at every sign-in. Mapped roles and user groups are given and taken away; others are left alone.
- Existing users matched by email only for trusted domains, off by default, and never when the account is linked to another identity provider account.
- Enforced single sign-on: only the single sign-on button on the sign-in page, passwords refused, and every Control Panel session that did not start with single sign-on or a break-glass link signed out. Can only be turned on while signed in with single sign-on.
- `php please sso:break-glass` creates a one-time link, valid for 15 minutes, that lets one super admin with a password sign in when single sign-on is enforced. Creating, opening and using it is logged.
- Attribute name presets for the X.500 and eduPerson names and the claim type URIs, or custom names.
- Responses must answer a sign-in started on this site in the same browser within ten minutes, be signed (SHA-1 and MD5 refused), be addressed exactly to this site, be valid now, come from the configured identity provider, and are accepted once. Sign-in requests are signed with a key pair created for each site and kept in `storage/app/private/karelia-sso/`.
- Settings for super admins only, also over *Configure addons*.
