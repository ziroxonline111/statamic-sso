<?php

namespace KareliaLabs\Sso;

/**
 * This site's single sign-on addresses. They are built from APP_URL, so they
 * stay the same whichever host name a request came in on.
 */
class Urls
{
    public static function base(): string
    {
        return rtrim((string) config('app.url'), '/');
    }

    /** The entity ID is the metadata address, as is usual for SAML service providers. */
    public static function entityId(): string
    {
        return self::base().'/sso/metadata';
    }

    public static function metadata(): string
    {
        return self::base().'/sso/metadata';
    }

    public static function acs(): string
    {
        return self::base().'/sso/acs';
    }

    public static function login(): string
    {
        return self::base().'/sso/login';
    }

    public static function finish(string $state): string
    {
        return self::acs().'?state='.rawurlencode($state);
    }
}
