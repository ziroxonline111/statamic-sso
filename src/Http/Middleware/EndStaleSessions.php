<?php

namespace KareliaLabs\Sso\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use KareliaLabs\Sso\Credentials;
use KareliaLabs\Sso\LogText;
use KareliaLabs\Sso\SessionEvents;
use Statamic\Facades\User;

/**
 * Signs out a session that signed in before its account was linked to single
 * sign-on by email, on the front end and in the Control Panel alike.
 *
 * Laravel's AuthenticateSession, which notices a changed password, does not
 * cover this. It runs only in the Control Panel, so the session goes on
 * working on the front end, where it can still change the account's email
 * address. And a session that signed in while the account had no password
 * holds no password hash, so it takes the new one on its first visit.
 */
class EndStaleSessions
{
    public function handle(Request $request, Closure $next)
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        $guards = [];
        $stale = null;

        foreach (SessionEvents::guards() as $name) {
            $guard = Auth::guard($name);

            // Only a session that holds a sign-in; a remember-me cookie is checked by its rotated token.
            if (! method_exists($guard, 'getName') || ! $request->session()->has($guard->getName()) || ! ($user = $guard->user())) {
                continue;
            }

            $guards[] = $guard;

            if (! Credentials::current($request->session(), $user)) {
                $stale ??= $user;
            }
        }

        if ($stale) {
            foreach ($guards as $guard) {
                $guard->logoutCurrentDevice();
            }

            $request->session()->invalidate();
            $request->session()->regenerateToken();

            Log::notice('Karelia SSO: a session of '.LogText::clean((string) User::fromUser($stale)?->email()).' was signed out, because it signed in before the account was linked to single sign-on.');
        }

        return $next($request);
    }
}
