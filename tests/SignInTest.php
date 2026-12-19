<?php

namespace KareliaLabs\Sso\Tests;

use Illuminate\Support\Facades\Event;
use KareliaLabs\Sso\Http\Controllers\SamlController;
use KareliaLabs\Sso\Links;
use KareliaLabs\Sso\SignedIn;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;
use Statamic\Events\UserSaving;
use Statamic\Facades\User;

class SignInTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->roles();
        $this->configure(['group_mappings' => [
            ['group' => 'web-editors', 'roles' => ['editor'], 'groups' => ['marketing']],
            ['group' => 'web-publishers', 'roles' => ['publisher'], 'groups' => []],
        ]]);
    }

    #[Test]
    public function sign_in_starts_with_a_signed_request_to_the_identity_provider()
    {
        $response = $this->get('/sso/login')->assertRedirect();
        $location = $response->headers->get('Location');

        $this->assertStringStartsWith(FakeIdp::SSO_URL.'?SAMLRequest=', $location);
        $this->assertStringContainsString('SigAlg='.urlencode('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'), $location);
        $this->assertStringContainsString('&Signature=', $location);
        $this->assertStringContainsString('no-store', $response->headers->get('Cache-Control'));
    }

    #[Test]
    public function an_inertia_visit_to_the_sign_in_address_leaves_the_control_panel_properly()
    {
        $this->get('/sso/login', ['X-Inertia' => 'true'])
            ->assertStatus(409)
            ->assertHeader('X-Inertia-Location');
    }

    #[Test]
    public function a_new_person_gets_an_account_with_their_mapped_roles_and_groups()
    {
        $this->signIn()->assertRedirect(cp_route('index'));

        $user = User::findByEmail('noor@example.com');
        $this->assertNotNull($user);
        $this->assertSame('Noor Lindqvist', $user->name());
        $this->assertSame(['editor'], $user->explicitRoles()->keys()->all());
        $this->assertSame(['marketing'], $user->groups()->keys()->all());
        $this->assertNull($user->password());
        $this->assertAuthenticatedAs($user);
        $this->assertSame('sso', session(SignedIn::KEY)['via']);
        $this->assertSame((string) $user->id(), Links::find(FakeIdp::ENTITY_ID, 'noor'));
    }

    #[Test]
    public function the_claim_type_preset_reads_the_published_claim_names()
    {
        $this->configure(['attribute_preset' => 'claims']);

        $this->signIn(['attributes' => [
            'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress' => ['noor@example.com'],
            'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname' => ['Noor'],
            'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname' => ['Lindqvist'],
            'http://schemas.microsoft.com/identity/claims/displayname' => ['Noor Lindqvist'],
            'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups' => ['web-editors'],
        ]])->assertRedirect(cp_route('index'));

        $user = User::findByEmail('noor@example.com');
        $this->assertSame('Noor Lindqvist', $user->name());
        $this->assertSame(['editor'], $user->explicitRoles()->keys()->all());
        $this->assertSame(['marketing'], $user->groups()->keys()->all());
    }

    #[Test]
    public function custom_attribute_names_are_read_and_empty_ones_are_ignored()
    {
        $this->configure([
            'attribute_preset' => 'custom',
            'attribute_email' => 'mail',
            'attribute_first_name' => '',
            'attribute_last_name' => '',
            'attribute_name' => 'cn',
            'attribute_groups' => 'memberOf',
        ]);

        $this->signIn(['attributes' => [
            'mail' => ['noor@example.com'],
            'cn' => ['Noor Lindqvist'],
            'memberOf' => ['web-editors'],
            FakeIdp::FIRST_NAME => ['Someone'],
            FakeIdp::LAST_NAME => ['Else'],
        ]])->assertRedirect(cp_route('index'));

        $user = User::findByEmail('noor@example.com');
        $this->assertSame('Noor Lindqvist', $user->name());
        $this->assertSame(['editor'], $user->explicitRoles()->keys()->all());
    }

    #[Test]
    public function the_next_sign_in_finds_the_account_by_its_link_and_follows_changes()
    {
        $this->signIn();
        $id = User::findByEmail('noor@example.com')->id();
        auth()->logout();
        session()->flush();

        $this->signIn(['attributes' => FakeIdp::attributes([
            FakeIdp::EMAIL => ['noor.lindqvist@example.com'],
            FakeIdp::DISPLAY_NAME => ['Noor A. Lindqvist'],
            FakeIdp::GROUPS => ['web-publishers'],
        ])])->assertRedirect(cp_route('index'));

        $user = User::find($id);
        $this->assertSame('noor.lindqvist@example.com', $user->email());
        $this->assertSame('Noor A. Lindqvist', $user->name());
        $this->assertSame(['publisher'], $user->explicitRoles()->keys()->all());
        $this->assertSame([], $user->groups()->keys()->all());
        $this->assertAuthenticatedAs($user);
    }

    #[Test]
    public function mapped_roles_are_added_and_removed_and_other_roles_are_left_alone()
    {
        $user = $this->user('noor@example.com', ['publisher', 'author'], ['web-team']);
        Links::link(FakeIdp::ENTITY_ID, 'noor', (string) $user->id(), 'email');

        $this->signIn()->assertRedirect(cp_route('index'));

        $user = User::find($user->id());
        $this->assertEqualsCanonicalizing(['editor', 'author'], $user->explicitRoles()->keys()->all());
        $this->assertEqualsCanonicalizing(['marketing', 'web-team'], $user->groups()->keys()->all());
    }

    #[Test]
    public function a_person_whose_groups_give_no_control_panel_access_gets_no_account()
    {
        $this->signIn(['attributes' => FakeIdp::attributes([FakeIdp::GROUPS => ['students']])])
            ->assertForbidden()
            ->assertSee('Your account has no access to the Control Panel.');

        $this->assertNull(User::findByEmail('noor@example.com'));
        $this->assertGuest();
    }

    #[Test]
    public function an_existing_person_who_loses_access_is_updated_but_not_signed_in()
    {
        $user = $this->user('noor@example.com', ['editor']);
        Links::link(FakeIdp::ENTITY_ID, 'noor', (string) $user->id(), 'email');

        $this->signIn(['attributes' => FakeIdp::attributes([FakeIdp::GROUPS => []])])->assertForbidden();

        $this->assertSame([], User::find($user->id())->explicitRoles()->keys()->all());
        $this->assertGuest();
    }

    #[Test]
    public function no_account_is_created_when_creating_users_is_turned_off()
    {
        $this->configure(['create_users' => false]);

        $this->signIn()->assertForbidden()->assertSee('You do not have an account here.');

        $this->assertNull(User::findByEmail('noor@example.com'));
    }

    #[Test]
    public function an_existing_account_is_not_matched_by_email_by_default()
    {
        $this->user('noor@example.com', ['editor']);

        $this->signIn()->assertForbidden()->assertSee('not linked to single sign-on');

        $this->assertGuest();
        $this->assertNull(Links::find(FakeIdp::ENTITY_ID, 'noor'));
    }

    #[Test]
    public function an_existing_account_is_matched_by_email_when_its_domain_is_trusted()
    {
        $existing = $this->user('noor@example.com', ['author']);
        $this->configure(['trusted_domains' => ['example.com']]);

        $this->signIn()->assertRedirect(cp_route('index'));

        $this->assertAuthenticatedAs($existing);
        $this->assertSame((string) $existing->id(), Links::find(FakeIdp::ENTITY_ID, 'noor'));
    }

    #[Test]
    public function a_trusted_domain_does_not_cover_its_subdomains()
    {
        $this->user('noor@staff.example.com', ['author']);
        $this->configure(['trusted_domains' => ['example.com']]);

        $this->signIn(['attributes' => FakeIdp::attributes([FakeIdp::EMAIL => ['noor@staff.example.com']])])->assertForbidden();

        $this->assertGuest();
    }

    #[Test]
    public function an_account_linked_to_another_identity_is_never_matched_by_email()
    {
        $existing = $this->user('noor@example.com', ['author']);
        Links::link(FakeIdp::ENTITY_ID, 'someone-else', (string) $existing->id(), 'created');
        $this->configure(['trusted_domains' => ['example.com']]);

        $this->signIn()->assertForbidden();

        $this->assertGuest();
    }

    #[Test]
    public function the_email_can_come_from_the_name_id()
    {
        $this->signIn([
            'name_id' => 'Noor@Example.com',
            'name_id_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
            'attributes' => [FakeIdp::GROUPS => ['web-editors']],
        ])->assertRedirect(cp_route('index'));

        $this->assertNotNull(User::findByEmail('noor@example.com'));
    }

    #[Test]
    public function sign_in_is_refused_without_statamic_pro()
    {
        config(['statamic.editions.pro' => false]);

        $this->signIn()->assertForbidden()->assertSee('Single sign-on needs Statamic Pro.');

        $this->assertNull(User::findByEmail('noor@example.com'));
    }

    #[Test]
    public function the_answer_must_come_back_to_the_browser_that_started_the_sign_in()
    {
        $id = $this->startSignIn();
        $this->app['session.store']->flush();

        $this->postResponse(FakeIdp::response(['in_response_to' => $id]))->assertForbidden();

        $this->assertGuest();
        $this->assertNull(User::findByEmail('noor@example.com'));
    }

    #[Test]
    public function a_verified_answer_finishes_one_sign_in_only()
    {
        $id = $this->startSignIn();
        $acs = $this->post('/sso/acs', ['SAMLResponse' => base64_encode(FakeIdp::response(['in_response_to' => $id]))]);
        preg_match('/url=([^"]+)"/', $acs->getContent(), $match);
        $finish = html_entity_decode($match[1]);

        $this->get($finish)->assertRedirect(cp_route('index'));
        $this->get($finish)->assertForbidden();
    }

    #[Test]
    public function the_acs_address_takes_no_session_or_csrf_token_and_is_not_cached()
    {
        $id = $this->startSignIn();

        $this->post('/sso/acs', ['SAMLResponse' => base64_encode(FakeIdp::response(['in_response_to' => $id]))])
            ->assertOk()
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertHeaderMissing('Set-Cookie');
    }

    #[Test]
    public function the_error_page_does_not_say_what_failed_but_the_log_does()
    {
        $id = $this->startSignIn();

        $this->postResponse(FakeIdp::response(['in_response_to' => $id, 'key' => 'attacker']))
            ->assertForbidden()
            ->assertSee('You were not signed in')
            ->assertSee('could not be verified')
            ->assertDontSee('Signature', false)
            ->assertDontSee('certificate', false);
    }

    #[Test]
    public function a_super_admin_can_test_sign_in_without_changing_anything()
    {
        $admin = $this->super();
        $this->actingAs($admin);

        $id = $this->startSignIn('?test=1');
        $this->postResponse(FakeIdp::response(['in_response_to' => $id]))->assertRedirect(cp_route('karelia-sso.index'));

        $this->assertNull(User::findByEmail('noor@example.com'));
        $this->assertNull(Links::find(FakeIdp::ENTITY_ID, 'noor'));
        $this->assertAuthenticatedAs($admin);

        $result = session(SamlController::TEST_RESULT);
        $this->assertTrue($result['ok']);
        $this->assertSame('noor', $result['nameId']);
        $this->assertSame('create', $result['plan']['how']);
        $this->assertSame(['editor'], array_column($result['plan']['addRoles'], 'handle'));
        $this->assertTrue($result['plan']['canUseCp']);
    }

    #[Test]
    public function only_a_super_admin_can_start_a_test_sign_in()
    {
        $this->actingAs($this->user('editor@example.com', ['editor']));

        $this->get('/sso/login?test=1')->assertForbidden();
    }

    #[Test]
    public function a_save_that_is_refused_stops_the_sign_in()
    {
        Event::listen(UserSaving::class, fn () => false);

        $this->signIn()->assertForbidden()->assertSee('Single sign-on cannot be used right now.');

        $this->assertGuest();
        $this->assertNull(Links::find(FakeIdp::ENTITY_ID, 'noor'));
    }

    #[Test]
    public function deleting_a_user_removes_their_link()
    {
        $this->signIn();
        $user = User::findByEmail('noor@example.com');

        $user->delete();

        $this->assertNull(Links::find(FakeIdp::ENTITY_ID, 'noor'));
    }
}
