<?php

namespace KareliaLabs\Sso\Tests;

use KareliaLabs\Sso\BreakGlass;
use KareliaLabs\Sso\Credentials;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\SignedIn;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;
use Statamic\Auth\PermissionCache;
use Statamic\Facades\Role;
use Statamic\Facades\User;

class EnforcementTest extends TestCase
{
    private const PASSWORD = 'correct horse battery staple';

    protected function setUp(): void
    {
        parent::setUp();

        $this->roles();
        $this->configure([
            'enforce' => true,
            'group_mappings' => [['group' => 'web-editors', 'roles' => ['editor'], 'groups' => []]],
        ]);
    }

    private function loginPage(): array
    {
        return $this->get($this->cp('auth/login'))->assertOk()->viewData('page')['props'];
    }

    private function passwordLogin(string $email)
    {
        return $this->post($this->cp('auth/login'), ['email' => $email, 'password' => self::PASSWORD]);
    }

    #[Test]
    public function the_sign_in_page_offers_only_single_sign_on()
    {
        $props = $this->loginPage();

        $this->assertFalse($props['emailLoginEnabled']);
        $this->assertSame(['karelia-sso'], array_column($props['providers'], 'name'));
        $this->assertSame('https://cms.example.test/sso/login', $props['providers'][0]['url']);
    }

    #[Test]
    public function the_enforced_sign_in_page_is_not_titled_oauth()
    {
        $this->loginPage();

        $this->assertSame('Sign in', app('translator')->getLoader()->load('en', '*', '*')['Sign in with OAuth'] ?? null);
    }

    #[Test]
    public function without_enforcement_the_sign_in_page_offers_both()
    {
        $this->configure(['enforce' => false, 'button_label' => 'Sign in with Karelia ID']);

        $props = $this->loginPage();

        $this->assertTrue($props['emailLoginEnabled']);
        $this->assertSame('Sign in with Karelia ID', $props['providers'][0]['label']);
    }

    #[Test]
    public function a_password_is_refused()
    {
        $this->super();

        $this->passwordLogin('admin@example.com')
            ->assertSessionHasErrors(['email' => 'Sign-in with a password is turned off. Use single sign-on.']);

        $this->assertGuest();
    }

    #[Test]
    public function a_session_that_did_not_sign_in_with_single_sign_on_is_signed_out()
    {
        $this->actingAs($this->super())->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));

        $this->assertGuest();
    }

    #[Test]
    public function an_inertia_request_from_such_a_session_is_sent_to_the_sign_in_page()
    {
        $this->actingAs($this->super())
            ->get($this->cp('dashboard'), ['X-Inertia' => 'true'])
            ->assertStatus(409)
            ->assertHeader('X-Inertia-Location', cp_route('login'));
    }

    #[Test]
    public function a_json_request_from_such_a_session_gets_401()
    {
        $this->actingAs($this->super())->getJson($this->cp('users'))->assertUnauthorized();
    }

    #[Test]
    public function a_session_that_signed_in_with_single_sign_on_is_let_in()
    {
        $this->signIn()->assertRedirect(cp_route('index'));

        $this->get($this->cp('dashboard'))->assertOk();
    }

    #[Test]
    public function a_marker_for_another_user_does_not_count()
    {
        $admin = $this->super();
        $editor = $this->user('editor@example.com', ['editor']);

        $this->actingAs($editor)
            ->withSession([SignedIn::KEY => ['user' => (string) $admin->id(), 'via' => 'sso']])
            ->get($this->cp('dashboard'))
            ->assertRedirect(cp_route('login'));
    }

    private function superAdminSignsInWithSso()
    {
        Role::make('administrator')->title('Administrator')->permissions(['super'])->save();
        $this->configure(['enforce' => true, 'group_mappings' => [['group' => 'web-admins', 'roles' => ['administrator'], 'groups' => []]]]);

        $this->signIn(['attributes' => FakeIdp::attributes([FakeIdp::GROUPS => ['web-admins']])])->assertRedirect(cp_route('index'));
        app(PermissionCache::class)->clear();

        return User::findByEmail('noor@example.com');
    }

    private function impersonate($user): void
    {
        $this->postJson(cp_route('users.actions.run'), ['action' => 'impersonate', 'selections' => [$user->id()], 'values' => []])->assertOk();
    }

    #[Test]
    public function a_super_admin_who_signed_in_with_single_sign_on_can_impersonate_someone_and_stop()
    {
        // The editor's account was linked by email once, so its sign-in methods were reset then.
        $editor = $this->user('editor@example.com', ['editor']);
        Credentials::reset($editor);
        $editor->save();

        $admin = $this->superAdminSignsInWithSso();

        $this->get($this->cp('dashboard'))->assertOk();

        $this->impersonate($editor);
        $this->assertAuthenticatedAs($editor);
        $this->get($this->cp('dashboard'))->assertOk();
        $this->get($this->cp('dashboard'))->assertOk();
        $this->assertAuthenticatedAs($editor);

        $this->get(cp_route('impersonation.stop'))->assertRedirect(cp_route('users.index'));
        $this->assertAuthenticatedAs($admin);
        $this->get(cp_route('users.index'))->assertOk();
        $this->assertSame('sso', session(SignedIn::KEY)['via']);
        $this->assertArrayNotHasKey('impersonating', session(SignedIn::KEY));
    }

    #[Test]
    public function the_impersonated_person_signing_out_ends_the_single_sign_on_session()
    {
        $editor = $this->user('editor@example.com', ['editor']);
        $other = $this->user('other@example.com', ['author'])->password(self::PASSWORD)->save();
        $this->superAdminSignsInWithSso();
        $this->impersonate($editor);

        // In the same browser: sign out on the front end, then someone signs in there with a password.
        $this->get('/!/auth/logout');
        $this->assertGuest();
        $this->post('/!/auth/login', ['email' => 'other@example.com', 'password' => self::PASSWORD]);
        $this->assertAuthenticatedAs($other);

        $this->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));
        $this->assertGuest();
    }

    #[Test]
    public function a_mark_counts_for_the_person_being_impersonated_only()
    {
        $admin = $this->super();
        $editor = $this->user('editor@example.com', ['editor']);
        $author = $this->user('author@example.com', ['author']);

        foreach ([
            'a mark without the impersonation' => ['user' => (string) $admin->id(), 'via' => 'sso'],
            'a mark for another impersonation' => ['user' => (string) $admin->id(), 'via' => 'sso', 'impersonating' => (string) $editor->id()],
        ] as $case => $marker) {
            $this->actingAs($author)
                ->withSession([SignedIn::KEY => $marker, 'statamic_impersonated_by' => $admin->id()])
                ->get($this->cp('dashboard'))
                ->assertRedirect(cp_route('login'), "Let in with {$case}.");
        }

        $this->actingAs($editor)
            ->withSession([SignedIn::KEY => ['user' => (string) $admin->id(), 'via' => 'sso', 'impersonating' => (string) $editor->id()], 'statamic_impersonated_by' => $admin->id()])
            ->get($this->cp('dashboard'))
            ->assertOk();
    }

    #[Test]
    public function signing_out_ends_the_single_sign_on_session_before_a_password_sign_in()
    {
        $this->signIn()->assertRedirect(cp_route('index'));
        $this->get($this->cp('dashboard'))->assertOk();

        // The front-end sign-out keeps the session. Later the person gets a password, for example with "Forgot password".
        $this->get('/!/auth/logout');
        $this->assertGuest();
        $this->assertNull(session(SignedIn::KEY));
        User::findByEmail('noor@example.com')->password(self::PASSWORD)->save();

        $this->post('/!/auth/login', ['email' => 'noor@example.com', 'password' => self::PASSWORD]);
        $this->assertAuthenticated();

        $this->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));
        $this->assertGuest();
    }

    #[Test]
    public function a_password_sign_in_replaces_the_single_sign_on_session()
    {
        $this->signIn()->assertRedirect(cp_route('index'));
        User::findByEmail('noor@example.com')->password(self::PASSWORD)->save();

        $this->post('/!/auth/login', ['email' => 'noor@example.com', 'password' => self::PASSWORD]);

        $this->assertNull(session(SignedIn::KEY));
        $this->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));
    }

    #[Test]
    public function enforcement_cannot_be_turned_on_without_a_single_sign_on_session()
    {
        $this->configure(['enforce' => false]);

        $this->actingAs($this->super())
            ->patchJson(Settings::addon()->settingsUrl(), array_merge(Settings::raw(), ['enforce' => true]))
            ->assertUnprocessable()
            ->assertJsonValidationErrors('enforce');

        $this->assertFalse(Settings::enforced());
    }

    #[Test]
    public function enforcement_can_be_turned_on_after_signing_in_with_single_sign_on()
    {
        $this->configure(['enforce' => false]);
        $admin = $this->super();

        $this->actingAs($admin)
            ->withSession([SignedIn::KEY => ['user' => (string) $admin->id(), 'via' => 'sso']])
            ->patchJson(Settings::addon()->settingsUrl(), array_merge(Settings::raw(), ['enforce' => true]))
            ->assertSuccessful();

        $this->assertTrue(Settings::enforced());
        $this->assertSame('https://idp.example.test/sso', Settings::idpSsoUrl());
    }

    #[Test]
    public function a_break_glass_link_lets_one_super_admin_use_their_password_once()
    {
        $admin = $this->super();
        $url = BreakGlass::create($admin);

        $this->get($url)->assertRedirect(cp_route('login'));
        $this->assertTrue($this->loginPage()['emailLoginEnabled']);

        $this->passwordLogin('admin@example.com');

        $this->assertAuthenticatedAs($admin);
        $this->assertSame('break-glass', session(SignedIn::KEY)['via']);
        $this->get($this->cp('dashboard'))->assertOk();

        auth()->logout();
        session()->flush();

        $this->get($url)->assertNotFound();
        $this->passwordLogin('admin@example.com')->assertSessionHasErrors('email');
        $this->assertGuest();
    }

    #[Test]
    public function a_break_glass_link_does_not_open_the_password_form_for_anyone_else()
    {
        $this->super('other@example.com');
        $this->get(BreakGlass::create($this->super()));

        $this->passwordLogin('other@example.com')->assertSessionHasErrors('email');

        $this->assertGuest();
    }

    #[Test]
    public function a_break_glass_link_expires_after_fifteen_minutes()
    {
        $url = BreakGlass::create($this->super());

        $this->travel(16)->minutes();

        $this->get($url)->assertNotFound();
    }

    #[Test]
    public function an_opened_break_glass_link_stops_working_after_fifteen_minutes()
    {
        $this->get(BreakGlass::create($this->super()));

        $this->travel(16)->minutes();

        $this->passwordLogin('admin@example.com')->assertSessionHasErrors('email');
        $this->assertGuest();
    }

    #[Test]
    public function a_break_glass_link_for_someone_who_is_no_longer_a_super_admin_does_nothing()
    {
        $admin = $this->super();
        $url = BreakGlass::create($admin);
        $admin->set('super', false)->save();

        $this->get($url)->assertNotFound();
    }

    #[Test]
    public function the_break_glass_command_is_only_for_super_admins_with_a_password()
    {
        $this->user('editor@example.com', ['editor']);
        $this->user('nopassword@example.com', super: true);
        $this->super();

        $this->artisan('sso:break-glass', ['email' => 'editor@example.com'])->assertFailed();
        $this->artisan('sso:break-glass', ['email' => 'nopassword@example.com'])->assertFailed();
        $this->artisan('sso:break-glass', ['email' => 'nobody@example.com'])->assertFailed();
        $this->artisan('sso:break-glass', ['email' => 'admin@example.com'])
            ->expectsOutputToContain('https://cms.example.test/sso/break-glass/')
            ->assertSuccessful();
    }
}
