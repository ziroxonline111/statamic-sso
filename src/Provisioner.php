<?php

namespace KareliaLabs\Sso;

use Illuminate\Support\Facades\Log;
use KareliaLabs\Sso\Saml\Assertion;
use KareliaLabs\Sso\Saml\SignInFailed;
use Statamic\Contracts\Auth\User as UserContract;
use Statamic\Facades\Role;
use Statamic\Facades\User;
use Statamic\Facades\UserGroup;
use Statamic\Statamic;

/**
 * Finds or creates the Statamic user for a verified assertion and keeps their
 * roles and user groups in step with their identity provider groups.
 *
 * plan() decides without changing anything, which is also what the test
 * sign-in shows. apply() carries the plan out.
 */
class Provisioner
{
    public function plan(Assertion $assertion): Plan
    {
        $plan = new Plan;
        $attributes = Settings::attributes();

        $plan->nameId = $assertion->nameId;
        $plan->email = $this->email($assertion, $attributes['email']);
        $plan->firstName = $assertion->first($attributes['first_name']);
        $plan->lastName = $assertion->first($attributes['last_name']);
        $plan->name = $assertion->first($attributes['name'])
            ?? (trim($plan->firstName.' '.$plan->lastName) ?: null);
        $plan->idpGroups = $assertion->values($attributes['groups']);

        if (! Statamic::pro()) {
            return $plan->refuse(new SignInFailed('pro', 'Statamic Pro is not enabled. Single sign-on creates users and gives them roles, which are Pro features.'));
        }

        try {
            $this->findUser($plan, $assertion);
        } catch (LinksUnavailable $e) {
            return $plan->refuse(new SignInFailed('links', $e->getMessage()));
        }

        if ($plan->refusal) {
            return $plan;
        }

        $this->planRolesAndGroups($plan);

        if (! $plan->canUseCp) {
            $plan->refuse(new SignInFailed('no_access', $plan->how === 'create'
                ? 'None of the identity provider groups ('.($plan->idpGroups ? implode(', ', $plan->idpGroups) : 'none sent').') gives access to the Control Panel, so no user was created.'
                : 'The user has no role that gives access to the Control Panel.'));
        }

        return $plan;
    }

    private function findUser(Plan $plan, Assertion $assertion): void
    {
        if (($id = Links::find($assertion->idp, $assertion->nameId)) && ($user = User::find($id))) {
            $plan->user = $user;
            $plan->how = 'linked';

            return;
        }

        if (! $plan->email) {
            $plan->refuse(new SignInFailed('no_email', 'No email address was found in the attribute '.(Settings::attributes()['email'] ?? '(none)').' or in the NameID.'));

            return;
        }

        if ($existing = User::findByEmail($plan->email)) {
            $domain = strtolower(substr(strrchr($plan->email, '@'), 1));

            if (Links::isLinked((string) $existing->id())) {
                $plan->refuse(new SignInFailed('exists', "The user {$plan->email} is already linked to another identity provider account."));
            } elseif (! in_array($domain, Settings::trustedDomains(), true)) {
                $plan->refuse(new SignInFailed('exists', "A user with the email {$plan->email} already exists, and existing users are not matched by email for {$domain}."));
            } else {
                $plan->user = $existing;
                $plan->how = 'email';
            }

            return;
        }

        if (! Settings::createUsers()) {
            $plan->refuse(new SignInFailed('not_created', "There is no user with the email {$plan->email}, and creating users is turned off."));

            return;
        }

        $plan->how = 'create';
    }

    private function planRolesAndGroups(Plan $plan): void
    {
        $mappings = Settings::groupMappings();
        $managedRoles = $managedGroups = $wantedRoles = $wantedGroups = [];

        foreach ($mappings as $row) {
            $roles = array_filter($row['roles'], fn ($handle) => Role::find($handle));
            $groups = array_filter($row['groups'], fn ($handle) => UserGroup::find($handle));

            array_push($managedRoles, ...$roles);
            array_push($managedGroups, ...$groups);

            if (in_array($row['group'], $plan->idpGroups, true)) {
                array_push($wantedRoles, ...$roles);
                array_push($wantedGroups, ...$groups);
            }
        }

        $managedRoles = array_values(array_unique($managedRoles));
        $managedGroups = array_values(array_unique($managedGroups));
        $wantedRoles = array_values(array_unique($wantedRoles));
        $wantedGroups = array_values(array_unique($wantedGroups));

        $currentRoles = $plan->user ? $plan->user->explicitRoles()->keys()->all() : [];
        $currentGroups = $plan->user ? $plan->user->groups()->keys()->all() : [];

        $plan->addRoles = array_values(array_diff($wantedRoles, $currentRoles));
        $plan->removeRoles = array_values(array_intersect(array_diff($managedRoles, $wantedRoles), $currentRoles));
        $plan->addGroups = array_values(array_diff($wantedGroups, $currentGroups));
        $plan->removeGroups = array_values(array_intersect(array_diff($managedGroups, $wantedGroups), $currentGroups));

        $finalRoles = array_values(array_unique(array_merge(array_diff($currentRoles, $plan->removeRoles), $plan->addRoles)));
        $finalGroups = array_values(array_unique(array_merge(array_diff($currentGroups, $plan->removeGroups), $plan->addGroups)));

        $plan->finalRoles = $finalRoles;
        $plan->finalGroups = $finalGroups;
        $plan->canUseCp = ($plan->user && $plan->user->get('super')) || self::grantsCp($finalRoles, $finalGroups);
    }

    /** Whether these roles, and the roles of these user groups, let someone into the Control Panel. */
    public static function grantsCp(array $roles, array $groups): bool
    {
        $handles = collect($roles);

        foreach ($groups as $handle) {
            if ($group = UserGroup::find($handle)) {
                $handles = $handles->merge($group->roles()->keys());
            }
        }

        return $handles->unique()->contains(function ($handle) {
            $role = Role::find($handle);

            return $role && ($role->isSuper() || $role->hasPermission('access cp'));
        });
    }

    public function apply(Plan $plan): UserContract
    {
        if ($plan->refusal && $plan->refusal->reason !== 'no_access') {
            throw $plan->refusal;
        }

        if ($plan->how === 'create') {
            if ($plan->refusal) {
                throw $plan->refusal;
            }

            $user = User::make()->email($plan->email);
            $this->setName($user, $plan);
        } else {
            $user = $plan->user;
            $this->updateDetails($user, $plan);

            // Someone else may have made this account, or given it this email address.
            if ($plan->how === 'email') {
                Credentials::reset($user);
            }
        }

        foreach ($plan->addRoles as $role) {
            $user->assignRole($role);
        }

        foreach ($plan->removeRoles as $role) {
            $user->removeRole($role);
        }

        foreach ($plan->addGroups as $group) {
            $user->addToGroup($group);
        }

        foreach ($plan->removeGroups as $group) {
            $user->removeFromGroup($group);
        }

        // A listener may refuse the save. Then the sign-in stops here: nobody is linked or signed in.
        if ($user->save() === false) {
            throw new SignInFailed('not_saved', 'The account '.$user->email().' could not be saved: a listener of the UserSaving or UserCreating event refused it.');
        }

        if ($plan->how !== 'linked') {
            try {
                Links::link(Settings::idpEntityId(), $plan->nameId, (string) $user->id(), $plan->how === 'create' ? 'created' : 'email');
            } catch (LinksUnavailable $e) {
                throw new SignInFailed('links', $e->getMessage());
            }
        }

        if ($plan->how === 'email') {
            Log::notice('Karelia SSO: the existing account '.LogText::clean((string) $user->email()).' was linked to single sign-on by its email address. Its password, remember-me token, passkeys, two-factor authentication and OAuth connections were reset, and its earlier sessions are signed out.');
        }

        if ($plan->refusal) {
            throw $plan->refusal;
        }

        return $user;
    }

    private function updateDetails(UserContract $user, Plan $plan): void
    {
        $this->setName($user, $plan);

        // The email follows the identity provider, unless another user has it.
        if ($plan->email && strtolower((string) $user->email()) !== $plan->email && ! User::findByEmail($plan->email)) {
            $user->email($plan->email);
        }
    }

    private function setName(UserContract $user, Plan $plan): void
    {
        $fields = $user->blueprint()->fields();

        if ($fields->has('first_name') && ($plan->firstName || $plan->lastName)) {
            $user->set('first_name', $plan->firstName);
            $user->set('last_name', $plan->lastName);

            return;
        }

        if ($plan->name) {
            $user->set('name', $plan->name);
        }
    }

    private function email(Assertion $assertion, ?string $attribute): ?string
    {
        foreach ([$assertion->first($attribute), $assertion->nameId] as $candidate) {
            $candidate = strtolower(trim((string) $candidate));

            if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_EMAIL)) {
                return $candidate;
            }
        }

        return null;
    }
}
