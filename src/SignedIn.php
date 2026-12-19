<?php

namespace KareliaLabs\Sso;

use Illuminate\Http\Request;

/**
 * Marks a session as signed in with single sign-on, or with a break-glass
 * link. When single sign-on is enforced, only marked sessions may use the
 * Control Panel, whichever way someone signed in.
 */
class SignedIn
{
    public const KEY = 'karelia_sso.signed_in';

    public static function mark(Request $request, $user, string $via): void
    {
        $request->session()->put(self::KEY, ['user' => self::id($user), 'via' => $via]);
    }

    /** How the signed-in user of this session signed in, if it was marked. */
    public static function via(Request $request, $user = null): ?string
    {
        if (! $request->hasSession()) {
            return null;
        }

        $user ??= $request->user();
        $marker = $request->session()->get(self::KEY);

        if (! $user || ! is_array($marker) || ! isset($marker['user'], $marker['via'])) {
            return null;
        }

        $marked = (string) $marker['user'];

        // A super admin who impersonates someone keeps their own sign-in.
        if ($marked === self::id($user) || $marked === (string) $request->session()->get('statamic_impersonated_by')) {
            return $marker['via'];
        }

        return null;
    }

    private static function id($user): string
    {
        return (string) (method_exists($user, 'getAuthIdentifier') ? $user->getAuthIdentifier() : $user->id());
    }
}
