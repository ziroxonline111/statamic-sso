<?php

namespace KareliaLabs\Sso;

use Illuminate\Auth\Events\Login;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use KareliaLabs\Sso\Console\BreakGlassCommand;
use KareliaLabs\Sso\Http\Controllers\LoginController;
use KareliaLabs\Sso\Http\Middleware\RequireSsoSession;
use Statamic\Events\UserDeleted;
use Statamic\Facades\CP\Nav;
use Statamic\Facades\User;
use Statamic\Providers\AddonServiceProvider;

class ServiceProvider extends AddonServiceProvider
{
    protected $vite = [
        'input' => [
            'resources/js/addon.js',
            'resources/css/addon.css',
        ],
        'publicDirectory' => 'resources/dist',
    ];

    protected $routes = [
        'cp' => __DIR__.'/../routes/cp.php',
        'web' => __DIR__.'/../routes/web.php',
    ];

    protected $middlewareGroups = [
        'statamic.cp.authenticated' => [
            RequireSsoSession::class,
        ],
    ];

    protected $commands = [
        BreakGlassCommand::class,
    ];

    public function bootAddon()
    {
        $this->registerSettingsBlueprint(fn () => Settings::blueprint());

        // Whoever sets the identity provider can sign in as anyone, so only
        // super admins may change the settings, also over "Configure addons".
        Gate::before(function ($user, $ability, $arguments = []) {
            $addon = ((array) $arguments)[0] ?? null;

            if ($ability !== 'editSettings' || ! is_object($addon) || ! method_exists($addon, 'package') || $addon->package() !== Settings::PACKAGE) {
                return null;
            }

            return User::fromUser($user)?->isSuper() ? true : false;
        });

        // The Control Panel sign-in page gets a single sign-on button.
        $this->app->bind(\Statamic\Http\Controllers\CP\Auth\LoginController::class, LoginController::class);

        Nav::extend(function ($nav) {
            if (User::current()?->isSuper()) {
                $nav->tools(__('Single Sign-On'))
                    ->route('karelia-sso.index')
                    ->icon('key');
            }
        });

        Event::listen(Login::class, [BreakGlass::class, 'handleLogin']);
        Event::listen(UserDeleted::class, fn (UserDeleted $event) => Links::forgetUser((string) $event->user->id()));
    }
}
