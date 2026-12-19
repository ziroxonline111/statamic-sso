<?php

namespace KareliaLabs\Sso;

use Illuminate\Auth\Events\Login;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Statamic\Contracts\Auth\User as UserContract;
use Statamic\Facades\User;

/**
 * A way in for a super admin when single sign-on is enforced and the identity
 * provider is down. Only someone with shell access to the server can create
 * a link (php please sso:break-glass). A link works once, for fifteen
 * minutes, for one super admin, and only unlocks the normal password form:
 * their password and Statamic's own two-factor check still apply.
 */
class BreakGlass
{
    public const LIFETIME = 900;

    private const SESSION = 'karelia_sso.break_glass';

    public static function create(UserContract $user): string
    {
        $token = Str::random(48);

        Cache::put(self::key($token), ['user' => (string) $user->id()], self::LIFETIME);

        Log::warning('Karelia SSO: a break-glass link was created for '.$user->email().'.');

        return Urls::base().'/sso/break-glass/'.$token;
    }

    /** Opens a link: true once per link, in the browser that opens it. */
    public static function open(Request $request, string $token): bool
    {
        $entry = Cache::pull(self::key($token));

        if (! $entry || ! ($user = User::find($entry['user'])) || ! $user->isSuper()) {
            return false;
        }

        $request->session()->put(self::SESSION, ['user' => (string) $user->id(), 'until' => now()->getTimestamp() + self::LIFETIME]);

        Log::warning('Karelia SSO: a break-glass link was opened for '.$user->email().' from '.$request->ip().'.');

        return true;
    }

    public static function pending(Request $request): ?string
    {
        if (! $request->hasSession()) {
            return null;
        }

        $entry = $request->session()->get(self::SESSION);

        return is_array($entry) && ($entry['until'] ?? 0) > now()->getTimestamp() ? (string) $entry['user'] : null;
    }

    /** Whether this browser may sign in with a password as this email address. */
    public static function allows(Request $request, string $email): bool
    {
        $pending = self::pending($request);
        $user = $email !== '' ? User::findByEmail(strtolower($email)) : null;

        return $pending && $user && (string) $user->id() === $pending && $user->isSuper();
    }

    /** After the password (and two-factor) check, the session counts as signed in. */
    public static function handleLogin(Login $event): void
    {
        $request = request();

        if (! $request->hasSession() || ! ($pending = self::pending($request))) {
            return;
        }

        $user = User::fromUser($event->user);

        if ($user && (string) $user->id() === $pending && $user->isSuper()) {
            $request->session()->forget(self::SESSION);
            SignedIn::mark($request, $event->user, 'break-glass');

            Log::warning('Karelia SSO: '.$user->email().' signed in with a password through a break-glass link.');
        }
    }

    private static function key(string $token): string
    {
        return 'karelia-sso:break-glass:'.hash('sha256', $token);
    }
}
