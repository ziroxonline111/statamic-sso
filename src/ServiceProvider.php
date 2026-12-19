<?php

namespace KareliaLabs\Sso;

use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use KareliaLabs\Sso\Console\BreakGlassCommand;
use KareliaLabs\Sso\Http\Controllers\LoginController;
use KareliaLabs\Sso\Http\Middleware\EndStaleSessions;
use KareliaLabs\Sso\Http\Middleware\RequireSsoSession;
use RuntimeException;
use Statamic\Events\ImpersonationEnded;
use Statamic\Events\ImpersonationStarted;
use Statamic\Events\UserDeleted;
use Statamic\Events\UserSaving;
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

    // The Control Panel's middleware group does not include the web group.
    protected $middlewareGroups = [
        'web' => [
            EndStaleSessions::class,
        ],
        'statamic.cp' => [
            EndStaleSessions::class,
        ],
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

        // Statamic's own front-end routes may use another middleware group than web.
        $router = $this->app['router'];
        $group = config('statamic.routes.middleware', 'web');

        if (is_string($group) && array_key_exists($group, $router->getMiddlewareGroups())) {
            $router->pushMiddlewareToGroup($group, EndStaleSessions::class);
        }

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

        // One listener for each event, so the order within it is fixed: a new
        // sign-in clears the mark before a break-glass sign-in sets it.
        Event::listen(Login::class, [SessionEvents::class, 'login']);
        Event::listen(Logout::class, [SessionEvents::class, 'logout']);
        Event::listen(ImpersonationStarted::class, [SessionEvents::class, 'impersonationStarted']);
        Event::listen(ImpersonationEnded::class, [SessionEvents::class, 'impersonationEnded']);
        Event::listen(UserSaving::class, [Credentials::class, 'refuseStaleSave']);

        Event::listen(UserDeleted::class, function (UserDeleted $event) {
            try {
                Links::forgetUser((string) $event->user->id());
            } catch (RuntimeException $e) {
                Log::error('Karelia SSO: the link of the deleted user '.$event->user->id().' could not be removed. '.$e->getMessage());
            }
        });
    }
}
