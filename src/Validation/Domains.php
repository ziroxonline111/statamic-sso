<?php

namespace KareliaLabs\Sso\Validation;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * Trusted domains are written as plain domain names, such as example.com.
 */
class Domains implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        foreach ((array) $value as $domain) {
            $domain = strtolower(trim((string) $domain));

            if ($domain === '') {
                continue;
            }

            if (! preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/', $domain)) {
                $fail(__(':domain is not a domain. Write it like example.com, without @ or https://.', ['domain' => $domain]));

                return;
            }
        }
    }
}
