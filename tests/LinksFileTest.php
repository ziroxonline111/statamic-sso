<?php

namespace KareliaLabs\Sso\Tests;

use Illuminate\Support\Facades\File;
use KareliaLabs\Sso\Links;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;
use Statamic\Facades\User;

/** The file that links identities to accounts is never taken for an empty one. */
class LinksFileTest extends TestCase
{
    private const REFUSED = 'Single sign-on cannot be used right now. Ask an administrator for help.';

    protected function setUp(): void
    {
        parent::setUp();

        $this->roles();
        $this->configure([
            'trusted_domains' => ['example.com'],
            'group_mappings' => [['group' => 'web-editors', 'roles' => ['editor'], 'groups' => []]],
        ]);
    }

    #[Test]
    public function a_damaged_links_file_refuses_every_sign_in_and_is_left_alone()
    {
        // Without the file, this person's account would be matched by email.
        $this->user('noor@example.com', ['author']);
        $log = $this->captureLog();
        File::ensureDirectoryExists(dirname(Links::path()));

        foreach ([
            'half a file' => '{"'.Links::key(FakeIdp::ENTITY_ID, 'noor').'": {"user": "1", "ho',
            'an empty file' => '',
            'something other than links' => '"links"',
            'an entry without a user' => '{"abc": {"how": "email"}}',
        ] as $case => $contents) {
            File::put(Links::path(), $contents);

            $this->signIn()->assertForbidden()->assertSee(self::REFUSED);

            $this->assertGuest();
            $this->assertSame($contents, File::get(Links::path()), "The file was changed with {$case}.");
        }

        $this->assertSame(['author'], User::findByEmail('noor@example.com')->roles()->keys()->all());
        $this->assertCount(4, collect($log)->filter(fn ($line) => str_contains($line, 'refused (links)') && str_contains($line, 'Restore it from a backup')));
    }

    #[Test]
    public function a_links_file_that_cannot_be_read_refuses_every_sign_in()
    {
        $log = $this->captureLog();

        // A folder where the file should be cannot be read as one.
        File::ensureDirectoryExists(Links::path());

        $this->signIn()->assertForbidden()->assertSee(self::REFUSED);

        $this->assertGuest();
        $this->assertNull(User::findByEmail('noor@example.com'));
        $this->assertTrue(collect($log)->contains(fn ($line) => str_contains($line, 'refused (links)')));
    }

    #[Test]
    public function the_overview_says_when_the_links_file_cannot_be_read()
    {
        File::ensureDirectoryExists(dirname(Links::path()));
        File::put(Links::path(), '{');
        $log = $this->captureLog();

        $this->actingAs($this->super())->get(cp_route('karelia-sso.index'))->assertOk();

        $this->assertTrue(collect($log)->contains(fn ($line) => str_starts_with($line, 'error: ') && str_contains($line, 'not valid JSON')));
        $this->assertSame('{', File::get(Links::path()));
    }

    #[Test]
    public function links_are_written_whole_and_nothing_is_left_behind()
    {
        $this->signIn()->assertRedirect(cp_route('index'));

        $this->inBrowser('second');
        $this->signIn(['name_id' => 'eino', 'attributes' => FakeIdp::attributes([FakeIdp::EMAIL => ['eino@example.com']])])->assertRedirect(cp_route('index'));

        $links = json_decode(File::get(Links::path()), true, 16, JSON_THROW_ON_ERROR);
        $this->assertCount(2, $links);
        $this->assertSame([], glob(dirname(Links::path()).'/*.tmp'));
    }
}
