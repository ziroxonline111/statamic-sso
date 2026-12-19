<?php

namespace KareliaLabs\Sso;

use Illuminate\Http\Request;

/**
 * Marks a session as signed in with single sign-on, or with a break-glass
 * link. When single sign-on is enforced, only marked sessions may use the
 * Control Panel, whichever way someone signed in.
 *
 * The mark belongs to one sign-in: signing out, or signing in again in any
 * other way, removes it. A super admin who impersonates someone keeps it for
 * that one person, until the impersonation ends.
 */
class SignedIn
{
    public const KEY = 'karelia_sso.signed_in';

    public static function mark(Request $request, $user, string $via): void
    {
        $request->session()->put(self::KEY, ['user' => self::id($user), 'via' => $via]);
    }

    public static function forget(Request $request): void
    {
        if ($request->hasSession()) {
            $request->session()->forget(self::KEY);
        }
    }

    public static function startImpersonating(Request $request, $impersonator, $impersonated): void
    {
        $marker = $request->hasSession() ? $request->session()->get(self::KEY) : null;

        if (! $impersonator || ! $impersonated || ! is_array($marker) || (string) ($marker['user'] ?? '') !== self::id($impersonator)) {
            return;
        }

        $marker['impersonating'] = self::id($impersonated);
        $request->session()->put(self::KEY, $marker);
    }

    public static function stopImpersonating(Request $request): void
    {
        $marker = $request->hasSession() ? $request->session()->get(self::KEY) : null;

        if (is_array($marker) && array_key_exists('impersonating', $marker)) {
            unset($marker['impersonating']);
            $request->session()->put(self::KEY, $marker);
        }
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

        $id = self::id($user);
        $marked = (string) $marker['user'];

        if ($marked === $id) {
            return $marker['via'];
        }

        // The super admin who signed in is impersonating exactly this person.
        if (isset($marker['impersonating']) && (string) $marker['impersonating'] === $id
            && (string) $request->session()->get('statamic_impersonated_by') === $marked) {
            return $marker['via'];
        }

        return null;
    }

    private static function id($user): string
    {
        return (string) (method_exists($user, 'getAuthIdentifier') ? $user->getAuthIdentifier() : $user->id());
    }
}
