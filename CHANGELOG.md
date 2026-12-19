# Changelog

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
