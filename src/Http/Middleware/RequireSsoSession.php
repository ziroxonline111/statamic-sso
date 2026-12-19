<?php

namespace KareliaLabs\Sso\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Inertia\Inertia;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\SignedIn;

/**
 * When single sign-on is enforced, the Control Panel only accepts sessions
 * that were signed in with single sign-on or a break-glass link. Anyone who
 * got in another way (a password, a passkey, a remember-me cookie, another
 * provider or the front-end login form) is signed out.
 */
class RequireSsoSession
{
    public function handle(Request $request, Closure $next)
    {
        if (! Settings::enforced() || ! ($user = $request->user()) || SignedIn::via($request, $user)) {
            return $next($request);
        }

        Auth::guard()->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $login = cp_route('login');

        if ($request->header('X-Inertia')) {
            return Inertia::location($login);
        }

        if ($request->expectsJson()) {
            return response()->json(['message' => __('Sign in with single sign-on.')], 401);
        }

        return redirect($login);
    }
}
