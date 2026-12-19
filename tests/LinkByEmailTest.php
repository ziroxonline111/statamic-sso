<?php

namespace KareliaLabs\Sso\Tests;

use KareliaLabs\Sso\Tests\Concerns\LinksAccountsByEmail;
use Statamic\Auth\File\Passkey;

/** Linking by email, for users kept in files. */
class LinkByEmailTest extends TestCase
{
    use LinksAccountsByEmail;

    protected function setUp(): void
    {
        parent::setUp();

        $this->setUpLinkingByEmail();
    }

    protected function passkeyClass(): string
    {
        return Passkey::class;
    }
}
