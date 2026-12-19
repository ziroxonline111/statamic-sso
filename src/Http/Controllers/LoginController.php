<?php

namespace KareliaLabs\Sso\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use KareliaLabs\Sso\BreakGlass;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\Urls;
use Statamic\Facades\OAuth;
use Statamic\Http\Controllers\CP\Auth\LoginController as StatamicLoginController;
use Statamic\OAuth\Provider;
use Statamic\Statamic;

use function Statamic\trans as __;

/**
 * Statamic's Control Panel sign-in, with a single sign-on button. When single
 * sign-on is enforced, the password form, passkeys and other providers are
 * left out, and a password is only accepted through a break-glass link.
 */
class LoginController extends StatamicLoginController
{
    public function showLoginForm(Request $request)
    {
        if (! Settings::ready()) {
            return parent::showLoginForm($request);
        }

        $locked = Settings::enforced() && ! BreakGlass::pending($request);

        // Without the email form, Statamic titles the page "Sign in with OAuth".
        if ($locked) {
            app('translator')->getLoader()->addJsonPath(__DIR__.'/../../../lang/enforced');
        }
        $oauth = OAuth::enabled() && ! Settings::enforced();

        $providers = $oauth ? $this->statamicProviders() : [];
        array_unshift($providers, [
            'name' => 'karelia-sso',
            'label' => Settings::buttonLabel(),
            'icon' => null,
            'url' => Urls::login(),
        ]);

        return Inertia::render('auth/Login', [
            'title' => __('Log in'),
            'oauthEnabled' => true,
            'emailLoginEnabled' => $locked ? false : ($oauth ? (bool) config('statamic.oauth.email_login_enabled') : true),
            'providers' => $providers,
            'forgotPasswordUrl' => cp_route('password.request'),
            'submitUrl' => cp_route('login'),
            'passkeyOptionsUrl' => cp_route('passkeys.auth.options'),
            'passkeyVerifyUrl' => cp_route('passkeys.auth'),
        ]);
    }

    public function login(Request $request)
    {
        if (Settings::enforced() && ! BreakGlass::allows($request, (string) $request->input('email'))) {
            throw ValidationException::withMessages([
                'email' => [__('Sign-in with a password is turned off. Use single sign-on.')],
            ]);
        }

        return parent::login($request);
    }

    private function statamicProviders(): array
    {
        $redirect = parse_url(cp_route('index'))['path'] ?? '/';

        return OAuth::providers()->map(fn (Provider $provider) => [
            'name' => $provider->name(),
            'label' => $provider->label(),
            'icon' => Statamic::svg('oauth/'.$provider->name()),
            'url' => $provider->loginUrl().'?redirect='.$redirect,
        ])->values()->all();
    }
}
