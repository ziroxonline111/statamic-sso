<?php

namespace KareliaLabs\Sso\Tests;

use KareliaLabs\Sso\BreakGlass;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\SignedIn;
use PHPUnit\Framework\Attributes\Test;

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

    #[Test]
    public function a_super_admin_who_impersonates_someone_keeps_their_session()
    {
        $admin = $this->super();
        $editor = $this->user('editor@example.com', ['editor']);

        $this->actingAs($editor)
            ->withSession([
                SignedIn::KEY => ['user' => (string) $admin->id(), 'via' => 'sso'],
                'statamic_impersonated_by' => $admin->id(),
            ])
            ->get($this->cp('dashboard'))
            ->assertOk();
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
