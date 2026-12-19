<?php

namespace KareliaLabs\Sso;

use KareliaLabs\Sso\Validation\Certificates;
use KareliaLabs\Sso\Validation\EnforceNeedsSso;
use KareliaLabs\Sso\Validation\IdpAddress;
use Statamic\Facades\Addon;

/**
 * The settings page under Tools > Addons > Karelia SSO, and the values saved there.
 * Only super admins may open it: whoever sets the identity provider decides who can sign in.
 */
class Settings
{
    public const PACKAGE = 'karelialabs/statamic-sso';

    public const ATTRIBUTES = ['email', 'first_name', 'last_name', 'name', 'groups'];

    /** Attribute names that are published for a standard, not guessed. */
    public const PRESETS = [
        'x500' => [
            'email' => 'urn:oid:0.9.2342.19200300.100.1.3',
            'first_name' => 'urn:oid:2.5.4.42',
            'last_name' => 'urn:oid:2.5.4.4',
            'name' => 'urn:oid:2.16.840.1.113730.3.1.241',
            'groups' => 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1',
        ],
        'claims' => [
            'email' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
            'first_name' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
            'last_name' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
            'name' => 'http://schemas.microsoft.com/identity/claims/displayname',
            'groups' => 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
        ],
    ];

    public const CUSTOM_DEFAULTS = [
        'email' => 'email',
        'first_name' => 'firstName',
        'last_name' => 'lastName',
        'name' => 'displayName',
        'groups' => 'groups',
    ];

    public static function addon()
    {
        return Addon::get(self::PACKAGE);
    }

    public static function raw(): array
    {
        $addon = self::addon();

        return $addon ? (array) $addon->settings()->raw() : [];
    }

    public static function get(string $key, $default = null)
    {
        $value = self::raw()[$key] ?? null;

        return $value === null || $value === '' ? $default : $value;
    }

    public static function save(array $values): void
    {
        self::addon()->settings()->set(array_merge(self::raw(), $values))->save();
    }

    public static function idpEntityId(): ?string
    {
        return self::text('idp_entity_id');
    }

    public static function idpSsoUrl(): ?string
    {
        return self::text('idp_sso_url');
    }

    /** @return string[] Each certificate as base64 DER, without PEM armour. */
    public static function idpCertificates(): array
    {
        return Certificates::split((string) self::get('idp_certificates', ''));
    }

    public static function ready(): bool
    {
        return self::idpEntityId() && self::idpSsoUrl() && self::idpCertificates();
    }

    public static function signRequests(): bool
    {
        return (bool) self::get('sign_requests', true);
    }

    public static function requireSignedAssertions(): bool
    {
        return (bool) self::get('require_signed_assertions', false);
    }

    public static function buttonLabel(): string
    {
        return self::text('button_label') ?? __('Single sign-on');
    }

    public static function createUsers(): bool
    {
        return (bool) self::get('create_users', true);
    }

    /** @return string[] Lower-case domains whose existing users may be matched by email. */
    public static function trustedDomains(): array
    {
        return collect((array) self::get('trusted_domains', []))
            ->map(fn ($domain) => strtolower(trim((string) $domain)))
            ->filter()
            ->unique()
            ->values()
            ->all();
    }

    /** @return array<int, array{group: string, roles: string[], groups: string[]}> */
    public static function groupMappings(): array
    {
        return collect((array) self::get('group_mappings', []))
            ->map(fn ($row) => [
                'group' => trim((string) ($row['group'] ?? '')),
                'roles' => array_values(array_filter((array) ($row['roles'] ?? []))),
                'groups' => array_values(array_filter((array) ($row['groups'] ?? []))),
            ])
            ->filter(fn ($row) => $row['group'] !== '')
            ->values()
            ->all();
    }

    public static function enforced(): bool
    {
        return (bool) self::get('enforce', false) && self::ready();
    }

    /** @return array<string, ?string> The attribute name to read for each value. */
    public static function attributes(): array
    {
        $preset = self::get('attribute_preset', 'custom');

        if (isset(self::PRESETS[$preset])) {
            return self::PRESETS[$preset];
        }

        $raw = self::raw();

        // A field that was never saved has its default; one saved empty is not read.
        return collect(self::ATTRIBUTES)->mapWithKeys(function ($key) use ($raw) {
            if (! array_key_exists($field = "attribute_{$key}", $raw)) {
                return [$key => self::CUSTOM_DEFAULTS[$key]];
            }

            $value = trim((string) $raw[$field]);

            return [$key => $value === '' ? null : $value];
        })->all();
    }

    private static function text(string $key): ?string
    {
        $value = trim((string) self::get($key, ''));

        return $value === '' ? null : $value;
    }

    public static function blueprint(): array
    {
        $attribute = fn ($key, $display, $instructions = null) => [
            'handle' => "attribute_{$key}",
            'field' => array_filter([
                'type' => 'text',
                'display' => $display,
                'instructions' => $instructions,
                'default' => self::CUSTOM_DEFAULTS[$key],
                'width' => 50,
                'if' => ['attribute_preset' => 'equals custom'],
            ]),
        ];

        return [
            'tabs' => [
                'provider' => [
                    'display' => __('Identity provider'),
                    'sections' => [
                        [
                            'display' => __('Identity provider'),
                            'instructions' => __('The easiest way is to import your identity provider\'s metadata under Tools → Single Sign-On, which fills in these fields. You can also copy them from your provider by hand.'),
                            'fields' => [
                                [
                                    'handle' => 'idp_entity_id',
                                    'field' => [
                                        'type' => 'text',
                                        'display' => __('Entity ID'),
                                        'instructions' => __('Also called issuer or identifier.'),
                                        'width' => 50,
                                    ],
                                ],
                                [
                                    'handle' => 'idp_sso_url',
                                    'field' => [
                                        'type' => 'text',
                                        'display' => __('Sign-in URL'),
                                        'instructions' => __('The single sign-on address for the HTTP-Redirect binding. It must start with https://.'),
                                        'width' => 50,
                                        'validate' => ['nullable', 'new '.IdpAddress::class],
                                    ],
                                ],
                                [
                                    'handle' => 'idp_certificates',
                                    'field' => [
                                        'type' => 'textarea',
                                        'display' => __('Signing certificates'),
                                        'instructions' => __('The certificate your provider signs with, in PEM format. While your provider changes its certificate, paste both the old and the new one.'),
                                        'validate' => ['nullable', 'new '.Certificates::class],
                                    ],
                                ],
                                [
                                    'handle' => 'idp_metadata_url',
                                    'field' => [
                                        'type' => 'text',
                                        'display' => __('Imported from'),
                                        'instructions' => __('The metadata address the fields above were last imported from. Import it again when your provider changes its certificate.'),
                                        'read_only' => true,
                                    ],
                                ],
                            ],
                        ],
                        [
                            'display' => __('Security'),
                            'fields' => [
                                [
                                    'handle' => 'sign_requests',
                                    'field' => [
                                        'type' => 'toggle',
                                        'display' => __('Sign sign-in requests'),
                                        'instructions' => __('Signs each request with this site\'s certificate. Leave it on unless your provider cannot read signed requests.'),
                                        'default' => true,
                                        'width' => 50,
                                    ],
                                ],
                                [
                                    'handle' => 'require_signed_assertions',
                                    'field' => [
                                        'type' => 'toggle',
                                        'display' => __('Require a signed assertion'),
                                        'instructions' => __('Off: a signature on the whole response or on the assertion is enough. On: the assertion itself must be signed.'),
                                        'default' => false,
                                        'width' => 50,
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                'users' => [
                    'display' => __('Users and groups'),
                    'sections' => [
                        [
                            'display' => __('Attributes'),
                            'instructions' => __('The names of the attributes your provider sends. Tools → Single Sign-On → Test sign-in shows what it really sends.'),
                            'fields' => [
                                [
                                    'handle' => 'attribute_preset',
                                    'field' => [
                                        'type' => 'select',
                                        'display' => __('Attribute names'),
                                        'options' => [
                                            'custom' => __('Custom'),
                                            'x500' => __('X.500 and eduPerson (urn:oid names)'),
                                            'claims' => __('Claim type URIs'),
                                        ],
                                        'default' => 'custom',
                                        'instructions' => __('**X.500 and eduPerson** reads the `urn:oid` names. **Claim type URIs** reads the `schemas.xmlsoap.org` and `schemas.microsoft.com` names. Choose **Custom** to enter other names. The test sign-in under Tools → Single Sign-On shows the names your provider really sends.'),
                                    ],
                                ],
                                $attribute('email', __('Email'), __('If it is missing, an email address sent as the NameID is used.')),
                                $attribute('groups', __('Groups')),
                                $attribute('first_name', __('First name')),
                                $attribute('last_name', __('Last name')),
                                $attribute('name', __('Full name'), __('Used when first and last name are not sent.')),
                            ],
                        ],
                        [
                            'display' => __('New and existing users'),
                            'fields' => [
                                [
                                    'handle' => 'create_users',
                                    'field' => [
                                        'type' => 'toggle',
                                        'display' => __('Create users at their first sign-in'),
                                        'instructions' => __('Only people whose groups give them access to the Control Panel are created.'),
                                        'default' => true,
                                    ],
                                ],
                                [
                                    'handle' => 'trusted_domains',
                                    'field' => [
                                        'type' => 'list',
                                        'display' => __('Match existing users by email for these domains'),
                                        'instructions' => __('Empty by default. A user who already has an account here is only linked to single sign-on when their email is in one of these domains, such as `example.com`. Add a domain only if your provider has checked that everyone really owns their address there: whoever signs in with an address takes over the account that has it.'),
                                        'add_button' => __('Add domain'),
                                        'validate' => ['array', 'new '.Validation\Domains::class],
                                    ],
                                ],
                            ],
                        ],
                        [
                            'display' => __('Groups to roles'),
                            'instructions' => __('At every sign-in, the roles and user groups in these rows are given to people in the matching identity provider group and taken from everyone else. Roles and user groups that are in no row are left as they are. Group names must match exactly.'),
                            'fields' => [
                                [
                                    'handle' => 'group_mappings',
                                    'field' => [
                                        'type' => 'grid',
                                        'display' => __('Group mapping'),
                                        'hide_display' => true,
                                        'mode' => 'stacked',
                                        'add_row' => __('Add group'),
                                        'reorderable' => true,
                                        'fullscreen' => false,
                                        'fields' => [
                                            [
                                                'handle' => 'group',
                                                'field' => [
                                                    'type' => 'text',
                                                    'display' => __('Identity provider group'),
                                                    'instructions' => __('As your provider sends it, such as a name or an ID.'),
                                                    'validate' => 'required',
                                                    'width' => 100,
                                                ],
                                            ],
                                            [
                                                'handle' => 'roles',
                                                'field' => [
                                                    'type' => 'user_roles',
                                                    'display' => __('Roles'),
                                                    'mode' => 'select',
                                                    'width' => 50,
                                                ],
                                            ],
                                            [
                                                'handle' => 'groups',
                                                'field' => [
                                                    'type' => 'user_groups',
                                                    'display' => __('User groups'),
                                                    'mode' => 'select',
                                                    'width' => 50,
                                                ],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                'signin' => [
                    'display' => __('Sign-in'),
                    'sections' => [
                        [
                            'display' => __('Sign-in page'),
                            'fields' => [
                                [
                                    'handle' => 'button_label',
                                    'field' => [
                                        'type' => 'text',
                                        'display' => __('Button text'),
                                        'instructions' => __('Shown on the Control Panel sign-in page, for example the name of your organisation.'),
                                        'placeholder' => __('Single sign-on'),
                                        'width' => 50,
                                    ],
                                ],
                            ],
                        ],
                        [
                            'display' => __('Enforce single sign-on'),
                            'instructions' => __('Turns off sign-in with a password, a passkey or another provider for the Control Panel. Everyone who is signed in some other way is signed out. If your identity provider is down, a super admin can still sign in with a password through a one-time link that `php please sso:break-glass` creates on the server.'),
                            'fields' => [
                                [
                                    'handle' => 'enforce',
                                    'field' => [
                                        'type' => 'toggle',
                                        'display' => __('Only allow single sign-on'),
                                        'instructions' => __('You can only turn this on after you have signed in with single sign-on yourself, so you know it works.'),
                                        'default' => false,
                                        'validate' => ['new '.EnforceNeedsSso::class],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];
    }
}
