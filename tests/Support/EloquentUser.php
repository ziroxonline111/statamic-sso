<?php

namespace KareliaLabs\Sso\Tests\Support;

use Illuminate\Foundation\Auth\User as Authenticatable;

/** The user model of a site that keeps its users in the database. */
class EloquentUser extends Authenticatable
{
    protected $table = 'users';

    protected $guarded = [];

    protected $hidden = ['password', 'remember_token'];

    protected $casts = [
        'preferences' => 'json',
        'super' => 'boolean',
        'last_login' => 'datetime',
        'two_factor_confirmed_at' => 'datetime',
    ];
}
