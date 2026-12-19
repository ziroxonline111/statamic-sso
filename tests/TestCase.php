<?php

namespace KareliaLabs\Sso\Tests;

use ArrayObject;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Testing\TestResponse;
use KareliaLabs\Sso\Links;
use KareliaLabs\Sso\Saml\Dns;
use KareliaLabs\Sso\Saml\Requests;
use KareliaLabs\Sso\ServiceProvider;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use Statamic\Facades\Addon;
use Statamic\Facades\Role;
use Statamic\Facades\User;
use Statamic\Facades\UserGroup;
use Statamic\Testing\AddonTestCase;
use Statamic\Testing\Concerns\PreventsSavingStacheItemsToDisk;

abstract class TestCase extends AddonTestCase
{
    use PreventsSavingStacheItemsToDisk;

    protected string $addonServiceProvider = ServiceProvider::class;

    private string $browser = 'first';

    private array $browsers = [];

    protected function setUp(): void
    {
        // Statamic keeps test content here instead of in the real content folders.
        if (! is_dir(__DIR__.'/__fixtures__')) {
            mkdir(__DIR__.'/__fixtures__', 0777, true);
        }

        parent::setUp();

        $this->clean();
    }

    protected function tearDown(): void
    {
        $this->clean();

        parent::tearDown();
    }

    protected function resolveApplicationConfiguration($app)
    {
        parent::resolveApplicationConfiguration($app);

        $app['config']->set('statamic.editions.pro', true);
        $app['config']->set('app.url', 'https://cms.example.test');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        $app['config']->set('auth.providers.users.driver', 'statamic');
    }

    /** Sets up the fake identity provider, the way an import does. */
    protected function configure(array $settings = []): void
    {
        Settings::save(array_merge([
            'idp_entity_id' => FakeIdp::ENTITY_ID,
            'idp_sso_url' => FakeIdp::SSO_URL,
            'idp_certificates' => FakeIdp::certificate(),
            'attribute_preset' => 'x500',
        ], $settings));
    }

    protected function roles(): void
    {
        Role::make('editor')->title('Editor')->permissions(['access cp', 'view blog entries'])->save();
        Role::make('publisher')->title('Publisher')->permissions(['access cp', 'publish blog entries'])->save();
        Role::make('author')->title('Author')->permissions(['access cp'])->save();
        Role::make('newsletter')->title('Newsletter')->permissions(['view newsletter forms'])->save();
        UserGroup::make()->handle('marketing')->title('Marketing')->save();
        UserGroup::make()->handle('web-team')->title('Web team')->roles(['author'])->save();
    }

    protected function user(string $email, array $roles = [], array $groups = [], bool $super = false)
    {
        $user = User::make()->email($email)->set('name', ucfirst(strtok($email, '@')));

        foreach ($roles as $role) {
            $user->assignRole($role);
        }

        foreach ($groups as $group) {
            $user->addToGroup($group);
        }

        if ($super) {
            $user->makeSuper();
        }

        $user->save();

        return $user;
    }

    protected function super(string $email = 'admin@example.com')
    {
        return $this->user($email, super: true)->password('correct horse battery staple')->save();
    }

    /** Arms a pending request the way /sso/login does, for the given session. */
    protected function arm(string $id = '_request', bool $test = false): string
    {
        $request = Request::create('/');
        $request->setLaravelSession($this->app['session.store']);
        Requests::remember($request, $id, $test);

        return $id;
    }

    /** Starts a sign-in through /sso/login and returns the ID of the request it sent. */
    protected function startSignIn(string $query = ''): string
    {
        $response = $this->get('/sso/login'.$query);
        $response->assertRedirect();

        parse_str((string) parse_url($response->headers->get('Location'), PHP_URL_QUERY), $parameters);
        $request = gzinflate(base64_decode($parameters['SAMLRequest']));
        $this->assertSame(1, preg_match('/ ID="([^"]+)"/', $request, $match), 'The sign-in request has an ID.');

        return $match[1];
    }

    /** Posts a response to the ACS address, then follows the page that finishes the sign-in. */
    protected function postResponse(string $xml): TestResponse
    {
        $acs = $this->post('/sso/acs', ['SAMLResponse' => base64_encode($xml)]);
        $acs->assertOk();
        $this->assertSame(1, preg_match('/http-equiv="refresh" content="0;url=([^"]+)"/', $acs->getContent(), $match));

        return $this->get(html_entity_decode($match[1]));
    }

    /** A full sign-in: start, answer as the identity provider, finish. */
    protected function signIn(array $options = []): TestResponse
    {
        $id = $this->startSignIn();

        return $this->postResponse(FakeIdp::response(array_merge(['in_response_to' => $id], $options)));
    }

    /**
     * Goes on in another browser: its own session, sign-ins and cookies. A
     * browser used before comes back with the session it had.
     */
    protected function inBrowser(string $name): static
    {
        $session = $this->app['session.store'];
        $this->browsers[$this->browser] = $session->all();

        $session->flush();
        $session->put($this->browsers[$name] ?? []);

        $this->app['auth']->forgetGuards();
        $this->defaultCookies = $this->unencryptedCookies = [];
        $this->browser = $name;

        return $this;
    }

    /** Answers the address lookups of a metadata download, for hosts that do not exist. */
    protected function dns(array $answers): void
    {
        $this->app->instance(Dns::class, new class($answers) extends Dns
        {
            public function __construct(private array $answers)
            {
            }

            public function addresses(string $host): array
            {
                return $this->answers[$host] ?? [];
            }
        });
    }

    protected function cp(string $path = ''): string
    {
        return '/'.trim(config('statamic.cp.route', 'cp'), '/').'/'.ltrim($path, '/');
    }

    private function clean(): void
    {
        $addon = Addon::get(Settings::PACKAGE);

        if ($addon && File::exists($path = resource_path("addons/{$addon->slug()}.yaml"))) {
            File::delete($path);
        }

        if (is_dir(Links::path())) {
            File::deleteDirectory(Links::path());
        }

        File::delete([Links::path(), Links::path().'.lock', resource_path('users/roles.yaml'), resource_path('users/groups.yaml')]);
    }

    /** Collects what the site logs from now on, one "level: message" line each. */
    protected function captureLog(): ArrayObject
    {
        $lines = new ArrayObject;

        Event::listen(MessageLogged::class, fn (MessageLogged $e) => $lines->append($e->level.': '.$e->message));

        return $lines;
    }
}
