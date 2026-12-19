<?php

namespace KareliaLabs\Sso\Tests;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use KareliaLabs\Sso\Credentials;
use KareliaLabs\Sso\Tests\Concerns\LinksAccountsByEmail;
use KareliaLabs\Sso\Tests\Support\EloquentUser;
use PHPUnit\Framework\Attributes\Test;
use Statamic\Auth\Eloquent\Passkey;
use Statamic\Facades\Blink;
use Statamic\Facades\User;

/** Linking by email, for users kept in the database, with the tables of php please auth:migration. */
class LinkByEmailEloquentTest extends TestCase
{
    use LinksAccountsByEmail;

    protected function getEnvironmentSetUp($app)
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('statamic.users.repository', 'eloquent');
        $app['config']->set('auth.providers.users.model', EloquentUser::class);
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '', 'foreign_key_constraints' => true]);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('name')->nullable();
            $table->string('email')->unique();
            $table->timestamp('email_verified_at')->nullable();
            $table->string('password')->nullable();
            $table->rememberToken();
            $table->timestamps();
            $table->boolean('super')->default(false);
            $table->string('avatar')->nullable();
            $table->json('preferences')->nullable();
            $table->timestamp('last_login')->nullable();
            $table->text('two_factor_secret')->nullable();
            $table->text('two_factor_recovery_codes')->nullable();
            $table->timestamp('two_factor_confirmed_at')->nullable();
        });

        Schema::create('role_user', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->string('role_id');
        });

        Schema::create('group_user', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->string('group_id');
        });

        Schema::create('webauthn', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->string('user_id');
            $table->string('name');
            $table->json('credential')->nullable();
            $table->datetime('last_login')->nullable();
            $table->timestamps();
        });

        $this->setUpLinkingByEmail();
    }

    protected function passkeyClass(): string
    {
        return Passkey::class;
    }

    #[Test]
    public function a_reset_time_set_in_advance_does_not_stop_the_reset()
    {
        $account = $this->registerAsColleague();

        // Whoever can use the Control Panel can set any preference of their own, also this one.
        User::find($account->id())->setPreference(Credentials::RESET_AT, '9999-12-31T23:59:59.999999Z')->save();
        $this->attackerSignsIn('attacker, after setting the time');
        $copy = User::make()->model(EloquentUser::find($account->id()));

        $this->colleagueSignsInWithSso();

        // A copy read before the link carries the time that was set in advance, later than the reset.
        $this->assertFalse($copy->password(self::$attackerPassword)->save());

        // Read from the database itself: the repository keeps handing out the copy that was reset in memory.
        $stored = EloquentUser::find($account->id());
        $this->assertFalse(Hash::check(self::$attackerPassword, $stored->password));
        $this->assertNotSame('9999-12-31T23:59:59.999999Z', $stored->preferences[Credentials::RESET_AT] ?? null);

        $this->get($this->cp('dashboard'))->assertOk();

        $this->inBrowser('attacker, after setting the time');
        $this->get($this->cp('dashboard'))->assertRedirect(cp_route('login'));
        $this->assertGuest();
    }

    #[Test]
    public function the_copy_of_the_account_a_request_holds_does_not_hide_the_reset()
    {
        $account = $this->registerAsColleague();
        $copy = User::find($account->id());

        $this->colleagueSignsInWithSso();

        // As in a request of the other browser that read the account before the link:
        // the repository keeps handing that request the copy it read first.
        Blink::put("eloquent-user-find-{$account->id()}", $copy);
        $this->assertSame($copy, User::find($account->id()));

        $this->assertFalse($copy->password(self::$attackerPassword)->save());
        $this->assertFalse(Hash::check(self::$attackerPassword, EloquentUser::find($account->id())->password));
    }
}
