<?php

namespace KareliaLabs\Sso;

use KareliaLabs\Sso\Saml\SignInFailed;
use Statamic\Contracts\Auth\User as UserContract;
use Statamic\Facades\Role;
use Statamic\Facades\UserGroup;

/**
 * What a sign-in would do: which user, and which roles and user groups change.
 */
class Plan
{
    public ?UserContract $user = null;

    /** linked, email or create */
    public ?string $how = null;

    public string $nameId = '';

    public ?string $email = null;

    public ?string $name = null;

    public ?string $firstName = null;

    public ?string $lastName = null;

    /** @var string[] */
    public array $idpGroups = [];

    public array $addRoles = [];

    public array $removeRoles = [];

    public array $addGroups = [];

    public array $removeGroups = [];

    public array $finalRoles = [];

    public array $finalGroups = [];

    public bool $canUseCp = false;

    public ?SignInFailed $refusal = null;

    public function refuse(SignInFailed $refusal): self
    {
        $this->refusal = $refusal;

        return $this;
    }

    /** For the test sign-in on the overview page. */
    public function toArray(): array
    {
        $role = fn ($handle) => ['handle' => $handle, 'title' => Role::find($handle)?->title() ?? $handle];
        $group = fn ($handle) => ['handle' => $handle, 'title' => UserGroup::find($handle)?->title() ?? $handle];

        return [
            'how' => $this->how,
            'user' => $this->user ? ['email' => $this->user->email(), 'name' => $this->user->name()] : null,
            'email' => $this->email,
            'name' => $this->name,
            'idpGroups' => $this->idpGroups,
            'addRoles' => array_map($role, $this->addRoles),
            'removeRoles' => array_map($role, $this->removeRoles),
            'addGroups' => array_map($group, $this->addGroups),
            'removeGroups' => array_map($group, $this->removeGroups),
            'finalRoles' => array_map($role, $this->finalRoles),
            'finalGroups' => array_map($group, $this->finalGroups),
            'canUseCp' => $this->canUseCp,
            'refusal' => $this->refusal ? ['reason' => $this->refusal->reason, 'detail' => $this->refusal->detail] : null,
        ];
    }
}
