<?php

namespace KareliaLabs\Sso\Validation;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\SignedIn;

/**
 * Single sign-on can only be enforced from a session that was signed in with
 * single sign-on, so whoever turns it on has seen it work and is not locked out.
 */
class EnforceNeedsSso implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! filter_var($value, FILTER_VALIDATE_BOOLEAN) || (bool) Settings::get('enforce', false)) {
            return;
        }

        if (! Settings::ready()) {
            $fail(__('Set up the identity provider before you turn this on.'));

            return;
        }

        if (SignedIn::via(request()) !== 'sso') {
            $fail(__('Sign in with single sign-on first, then turn this on. That way you know it works.'));
        }
    }
}
