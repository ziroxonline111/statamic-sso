<?php

namespace KareliaLabs\Sso\Validation;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * Addresses of the identity provider must use https. Plain http is only
 * accepted for a provider on this computer, such as a test provider.
 */
class IdpAddress implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if ($value === null || trim((string) $value) === '') {
            return;
        }

        if (! self::allowed(trim((string) $value))) {
            $fail(__('Use an address that starts with https://.'));
        }
    }

    public static function allowed(string $url): bool
    {
        $parts = parse_url($url);

        if (! $parts || empty($parts['host']) || ! isset($parts['scheme'])) {
            return false;
        }

        $scheme = strtolower($parts['scheme']);

        if ($scheme === 'https') {
            return true;
        }

        return $scheme === 'http' && self::isLoopback($parts['host']);
    }

    public static function isLoopback(string $host): bool
    {
        $host = strtolower(trim($host, '[]'));

        return in_array($host, ['localhost', '127.0.0.1', '::1'], true) || str_ends_with($host, '.localhost');
    }
}
