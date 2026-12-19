<?php

namespace KareliaLabs\Sso\Tests\Concerns;

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Hash;
use KareliaLabs\Sso\Credentials;
use KareliaLabs\Sso\Links;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;
use Statamic\Auth\PermissionCache;
use Statamic\Facades\OAuth;
use Statamic\Facades\User;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * Someone registers on the front end with the email address of a colleague
 * who has not used single sign-on yet, and waits. When the colleague signs in
 * with single sign-on for the first time, their account is matched by email,
 * because the domain is trusted. From then on, only the colleague may be in
 * control of the account.
 */
trait LinksAccountsByEmail
{
    private static string $attackerPassword = 'Attacker-Chosen-Pass-123!';

    abstract protected function passkeyClass(): string;

    protected function setUpLinkingByEmail(): void
    {
        $this->roles();
        $this->configure([
            'trusted_domains' => ['example.com'],
            'group_mappings' => [['group' => 'web-editors', 'roles' => ['editor'], 'groups' => []]],
        ]);
    }

    private function registerAsColleague()
    {
        $this->inBrowser('attacker');

        $this->post('/!/auth/register', [
            'email' => 'noor@example.com',
            'name' => 'Noor',
            'password' => self::$attackerPassword,
            'password_confirmation' => self::$attackerPassword,
        ])->assertRedirect();

        $this->assertAuthenticated();

        return User::findByEmail('noor@example.com');
    }

    private function attackerSignsIn(string $browser, bool $remember = false)
    {
        $this->inBrowser($browser);

        $response = $this->post('/!/auth/login', ['email' => 'noor@example.com', 'password' => self::$attackerPassword, 'remember' => $remember]);

        $this->assertAuthenticated();

        return $response;
    }

    private function colleagueSignsInWithSso(): void
    {
        $this->inBrowser('colleague');

        $this->signIn()->assertRedirect(cp_route('index'));

        // The sign-in gave the account its roles. Statamic keeps permissions for the rest of a request, here of the test.
        app(PermissionCache::class)->clear();
    }

    #[Test]
    public function the_password_of_whoever_made_the_account_stops_working()
    {
        $account = $this->registerAsColleague();
        $this->colleagueSignsInWithSso();

        $this->assertSame((string) $account->id(), Links::find(FakeIdp::ENTITY_ID, 'noor'));

        $this->inBrowser('attacker, later');
        $this->post('/!/auth/login', ['email' => 'noor@example.com', 'password' => self::$attackerPassword]);
        $this->assertGuest();

        $this->post($this->cp('auth/login'), ['email' => 'noor@example.com', 'password' => self::$attackerPassword])->assertSessionHasErrors('email');
        $this->assertGuest();

        $password = User::find($account->id())->password();
        $this->assertNotNull($password, 'The account keeps a password, so "Forgot password" still works.');
        $this->assertFalse(Hash::check(self::$attackerPassword, $password));
    }

    #[Test]
    public function sessions_that_signed_in_before_the_link_are_signed_out_on_their_next_request()
    {
        $this->registerAsColleague();
        $this->attackerSignsIn('attacker, second browser');
        $this->colleagueSignsInWithSso();

        // This session never opened the Control Panel. The account can use it now, but this session may not.
        $this->inBrowser('attacker, second browser');
        $this->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));
        $this->assertGuest();

        // The session from the registration, on the front end.
        $this->inBrowser('attacker');
        $this->postJson('/!/auth/profile', ['email' => 'attacker@example.net', 'name' => 'Someone else'])->assertForbidden();
        $this->assertGuest();
        $this->assertSame('noor@example.com', User::findByEmail('noor@example.com')?->email());
    }

    #[Test]
    public function a_remember_me_cookie_from_before_the_link_is_refused()
    {
        $this->registerAsColleague();
        $recaller = Auth::guard('web')->getRecallerName();
        $cookie = $this->attackerSignsIn('attacker, remembered', remember: true)->getCookie($recaller)?->getValue();

        $this->assertNotEmpty($cookie);

        $this->inBrowser('the cookie alone, before');
        $this->withCookie($recaller, $cookie)->get('/sso/metadata')->assertOk();
        $this->assertAuthenticated();

        $this->colleagueSignsInWithSso();

        $this->inBrowser('the cookie alone, after');
        $this->withCookie($recaller, $cookie)->get('/sso/metadata')->assertOk();
        $this->assertGuest();
        $this->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));
        $this->assertGuest();
    }

    #[Test]
    public function passkeys_and_two_factor_authentication_are_removed()
    {
        $account = $this->registerAsColleague();

        $account
            ->set('two_factor_secret', encrypt('JBSWY3DPEHPK3PXP'))
            ->set('two_factor_recovery_codes', encrypt(json_encode(['code-one', 'code-two'])))
            ->set('two_factor_confirmed_at', now()->timestamp)
            ->save();

        $passkey = $this->passkeyClass();
        (new $passkey)->setName('Attacker key')->setUser(User::find($account->id()))->setCredential(new CredentialRecord(
            publicKeyCredentialId: random_bytes(16),
            type: 'public-key',
            transports: [],
            attestationType: 'none',
            trustPath: new EmptyTrustPath,
            aaguid: Uuid::fromString('00000000-0000-0000-0000-000000000000'),
            credentialPublicKey: random_bytes(32),
            userHandle: (string) $account->id(),
            counter: 0,
        ))->save();

        $this->assertTrue(User::find($account->id())->hasEnabledTwoFactorAuthentication());
        $this->assertCount(1, User::find($account->id())->passkeys());

        $this->colleagueSignsInWithSso();

        $account = User::find($account->id());
        $this->assertFalse($account->hasEnabledTwoFactorAuthentication());
        $this->assertNull($account->get('two_factor_secret'));
        $this->assertNull($account->get('two_factor_recovery_codes'));
        $this->assertNull($account->get('two_factor_confirmed_at'));
        $this->assertCount(0, $account->passkeys());
    }

    #[Test]
    public function accounts_at_oauth_providers_are_disconnected()
    {
        config(['statamic.oauth.providers' => ['github']]);
        $account = $this->registerAsColleague();
        $github = OAuth::provider('github');

        try {
            $github->setUserProviderId($account, 'attacker-on-github');
            $this->assertSame((string) $account->id(), (string) User::findByOAuthId($github, 'attacker-on-github')?->id());

            $this->colleagueSignsInWithSso();

            $this->assertFalse($github->isConnectedTo($account));
            $this->assertNull(User::findByOAuthId($github, 'attacker-on-github'));
        } finally {
            File::delete(storage_path('statamic/oauth/github.php'));
        }
    }

    #[Test]
    public function the_colleague_who_signed_in_with_single_sign_on_stays_signed_in()
    {
        $account = $this->registerAsColleague();
        $this->colleagueSignsInWithSso();

        $this->assertAuthenticatedAs($account);
        $this->get($this->cp('dashboard'))->assertOk();
        $this->get('/sso/metadata')->assertOk();
        $this->get($this->cp('dashboard'))->assertOk();
        $this->assertAuthenticatedAs($account);
        $this->assertNotNull($stamp = Credentials::resetAt(User::find($account->id())));

        // Later sign-ins use the link and reset nothing.
        $this->inBrowser('colleague, next day');
        $this->signIn()->assertRedirect(cp_route('index'));
        $this->get($this->cp('dashboard'))->assertOk();
        $this->assertSame($stamp, Credentials::resetAt(User::find($account->id())));

        $this->inBrowser('colleague');
        $this->get($this->cp('dashboard'))->assertOk();
    }

    #[Test]
    public function accounts_that_single_sign_on_creates_are_not_reset()
    {
        $this->signIn()->assertRedirect(cp_route('index'));
        $this->signIn()->assertRedirect(cp_route('index'));

        $this->assertNull(Credentials::resetAt(User::findByEmail('noor@example.com')));
        $this->get($this->cp('dashboard'))->assertOk();
    }

    #[Test]
    public function a_save_that_read_the_account_before_the_link_cannot_undo_the_reset()
    {
        $account = $this->registerAsColleague();

        // A request that read the account before the link and saves it afterwards.
        $stale = User::make()->id($account->id())->email('noor@example.com')->password(self::$attackerPassword);

        $this->colleagueSignsInWithSso();

        $this->assertFalse($stale->save());
        $this->assertFalse(Hash::check(self::$attackerPassword, User::find($account->id())->password()));
        $this->assertNotNull(Credentials::resetAt(User::find($account->id())));
    }
}
