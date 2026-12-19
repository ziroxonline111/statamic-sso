<?php

namespace KareliaLabs\Sso;

use Illuminate\Contracts\Session\Session;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Statamic\Auth\Eloquent\User as EloquentUser;
use Statamic\Contracts\Auth\User as UserContract;
use Statamic\Events\UserSaving;
use Statamic\Facades\OAuth;
use Statamic\Facades\User;
use WeakMap;

/**
 * When single sign-on links an existing account by its email address, the
 * person who just proved at the identity provider that the address is theirs
 * must end up as the only one in control of the account. Anyone could have
 * made that account, or changed its email address, before.
 *
 * reset() takes away every other way into the account: the password, the
 * remember-me token, passkeys, two-factor authentication and accounts at
 * Statamic's OAuth providers that were connected to it. It also stamps
 * the account with the time of the reset. Each session remembers which stamp
 * its user had when it signed in, so a session that signed in before the
 * reset no longer matches and is signed out on its next request.
 */
class Credentials
{
    /** The user preference with the time of the last reset. Preferences are kept by every user repository. */
    public const RESET_AT = 'karelia_sso_credentials_reset_at';

    /** In the session: for each user ID, the stamp that user had when this session signed in as them. */
    public const SESSION = 'karelia_sso.credentials';

    private const TWO_FACTOR = ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at'];

    /** Users that were just reset, whose next save is the reset itself. */
    private static ?WeakMap $resetting = null;

    /** Call before saving the user. */
    public static function reset(UserContract $user): void
    {
        // A random password nobody knows. The person can choose their own with "Forgot password".
        $user->password(Str::random(64));
        $user->setRememberToken(Str::random(60));

        foreach (self::TWO_FACTOR as $key) {
            if ($user->has($key)) {
                $user->remove($key);
            }
        }

        if (method_exists($user, 'setPasskeys')) {
            // The file repository keeps passkeys in the user's own file, saved with the user.
            $user->setPasskeys(collect());
        } else {
            $user->passkeys()->each->delete();
        }

        foreach (OAuth::providers() as $provider) {
            if ($provider->isConnectedTo($user)) {
                $provider->forgetUser($user);
            }
        }

        $user->setPreference(self::RESET_AT, now('UTC')->format('Y-m-d\TH:i:s.u\Z'));

        self::$resetting ??= new WeakMap;
        self::$resetting[$user] = true;
    }

    public static function resetAt(UserContract $user): ?string
    {
        $value = $user->getPreference(self::RESET_AT);

        return $value === null || $value === '' ? null : (string) $value;
    }

    /**
     * Notes the stamp of the user who just signed in. It comes from the user
     * as it was read for this sign-in, so a password sign-in that was already
     * under way when the account was reset is not mistaken for a new one.
     */
    public static function remember(Session $session, $user): void
    {
        if (! $user = User::fromUser($user)) {
            return;
        }

        $records = (array) $session->get(self::SESSION, []);
        $records[(string) $user->id()] = self::resetAt($user) ?? '';

        $session->put(self::SESSION, $records);
    }

    public static function forget(Session $session, $user): void
    {
        if (! $user = User::fromUser($user)) {
            return;
        }

        $records = (array) $session->get(self::SESSION, []);
        unset($records[(string) $user->id()]);

        $session->put(self::SESSION, $records);
    }

    /** Whether this session signed in as the user after the last reset of their account. */
    public static function current(Session $session, $user): bool
    {
        if (! ($user = User::fromUser($user)) || ($resetAt = self::resetAt($user)) === null) {
            return true;
        }

        $records = (array) $session->get(self::SESSION, []);

        return ($records[(string) $user->id()] ?? null) === $resetAt;
    }

    /**
     * A request that read the user before a reset, and saves the user after
     * it, would put the old password, passkeys and two-factor setup back.
     * Once an account has been reset, only a copy with its current stamp may
     * be saved, apart from the next reset itself. The stamp is a preference,
     * which the account's user can set too, so a stamp set in advance cannot
     * stop a reset either.
     */
    public static function refuseStaleSave(UserSaving $event): ?bool
    {
        $user = $event->user;

        if (self::$resetting !== null && isset(self::$resetting[$user])) {
            unset(self::$resetting[$user]);

            return null;
        }

        if (! $user->id() || ($stored = self::storedResetAt($user)) === null || self::resetAt($user) === $stored) {
            return null;
        }

        Log::warning('Karelia SSO: a save of '.LogText::clean((string) $user->email()).' was refused, because it was read before the account was linked to single sign-on and would undo the reset of its sign-in methods.');

        return false;
    }

    /** The stamp as stored now, read past any copy of the user that this request already holds. */
    private static function storedResetAt(UserContract $user): ?string
    {
        // The database repository hands out the same copy for the rest of a request.
        if ($user instanceof EloquentUser) {
            $model = $user->model()->newQuery()->find($user->id());

            return $model ? self::resetAt(User::make()->model($model)) : null;
        }

        $stored = User::find($user->id());

        return $stored && $stored !== $user ? self::resetAt($stored) : null;
    }
}
