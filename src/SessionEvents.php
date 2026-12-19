<?php

namespace KareliaLabs\Sso;

use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Statamic\Events\ImpersonationEnded;
use Statamic\Events\ImpersonationStarted;

/**
 * Keeps the session's notes in step with who is signed in: the single sign-on
 * mark, and the stamp of the account's last credentials reset.
 */
class SessionEvents
{
    public static function login(Login $event): void
    {
        $request = request();

        if (! $request->hasSession()) {
            return;
        }

        Credentials::remember($request->session(), $event->user);

        // Any new sign-in to the Control Panel ends the marked one. Single sign-on
        // marks the session again after this, and a break-glass sign-in right below.
        if ($event->guard === self::cpGuard()) {
            SignedIn::forget($request);
        }

        BreakGlass::handleLogin($event);
    }

    public static function logout(Logout $event): void
    {
        $request = request();

        if (! $request->hasSession()) {
            return;
        }

        if ($event->user) {
            Credentials::forget($request->session(), $event->user);
        }

        if ($event->guard === self::cpGuard()) {
            SignedIn::forget($request);
        }
    }

    /** Statamic switches the user without a Login event when impersonation starts or ends. */
    public static function impersonationStarted(ImpersonationStarted $event): void
    {
        $request = request();

        if (! $request->hasSession()) {
            return;
        }

        Credentials::remember($request->session(), $event->impersonated);
        SignedIn::startImpersonating($request, $event->impersonator, $event->impersonated);
    }

    public static function impersonationEnded(ImpersonationEnded $event): void
    {
        SignedIn::stopImpersonating(request());
    }

    public static function cpGuard(): string
    {
        return config('statamic.users.guards.cp', 'web');
    }

    /** @return string[] The guards that Statamic signs people in with. */
    public static function guards(): array
    {
        return array_values(array_unique([config('statamic.users.guards.web', 'web'), self::cpGuard()]));
    }
}
