<?php

namespace KareliaLabs\Sso\Tests;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;

/** Importing metadata from an address makes this site fetch it: only from where an identity provider can be. */
class MetadataDownloadTest extends TestCase
{
    private const FAILED = 'The metadata could not be downloaded. Check the address, or paste the metadata instead.';

    private $admin;

    private function import(string $url)
    {
        return $this->actingAs($this->admin ??= $this->super())->postJson(cp_route('karelia-sso.import'), ['url' => $url]);
    }

    #[Test]
    public function an_identity_provider_on_the_local_network_can_be_used_over_https()
    {
        $sent = [];
        Http::fake(function (Request $request, array $options) use (&$sent) {
            $sent[] = $options;

            return Http::response(FakeIdp::metadata());
        });
        $this->dns(['adfs.corp.example' => ['10.0.0.5']]);

        $this->import('https://adfs.corp.example/FederationMetadata/2007-06/FederationMetadata.xml')->assertOk();

        $this->assertTrue(Settings::ready());
        $this->assertCount(1, $sent);
        $this->assertFalse($sent[0]['allow_redirects']);
        // The connection goes to the address that was checked, even if the name says something else a moment later.
        $this->assertSame(['adfs.corp.example:443:10.0.0.5'], $sent[0]['curl'][CURLOPT_RESOLVE]);
    }

    #[Test]
    public function link_local_addresses_are_never_fetched()
    {
        Http::fake();
        $this->dns([
            'mixed.example.test' => ['203.0.113.10', '169.254.169.254'],
            'v6.example.test' => ['2001:db8::1', 'fe80::1'],
        ]);

        foreach ([
            'https://mixed.example.test/latest/meta-data',
            'https://v6.example.test/metadata',
            'https://169.254.169.254/latest/meta-data',
            'https://[fe80::1]/metadata',
            'https://[::ffff:169.254.169.254]/metadata',
            'https://nowhere.example.test/metadata',
        ] as $url) {
            $this->import($url)->assertUnprocessable()->assertJsonPath('message', self::FAILED);
        }

        Http::assertNothingSent();
        $this->assertFalse(Settings::ready());
    }

    #[Test]
    public function plain_http_is_only_for_an_identity_provider_on_this_machine()
    {
        Http::fake(['http://localhost:8495/*' => Http::response(FakeIdp::metadata())]);
        $this->dns(['idp.localhost' => ['203.0.113.10'], 'localhost' => ['127.0.0.1']]);

        $this->import('http://idp.localhost/metadata')->assertUnprocessable()->assertJsonPath('message', self::FAILED);
        Http::assertNothingSent();

        $this->import('http://localhost:8495/metadata')->assertOk();
        $this->assertTrue(Settings::ready());
    }

    #[Test]
    public function redirects_are_followed_only_to_addresses_that_are_allowed()
    {
        $this->dns(['idp.example.test' => ['203.0.113.10'], 'cloud.example.test' => ['169.254.169.254']]);
        Http::fake([
            'https://idp.example.test/moved' => Http::response('', 302, ['Location' => 'https://idp.example.test/metadata']),
            'https://idp.example.test/metadata' => Http::response(FakeIdp::metadata()),
            'https://idp.example.test/to-the-cloud' => Http::response('', 302, ['Location' => 'https://cloud.example.test/latest/meta-data']),
            'https://idp.example.test/to-http' => Http::response('', 302, ['Location' => 'http://idp.example.test/metadata']),
            'https://idp.example.test/round' => Http::response('', 302, ['Location' => '/round']),
        ]);

        foreach (['to-the-cloud', 'to-http', 'round'] as $path) {
            $this->import("https://idp.example.test/{$path}")->assertUnprocessable()->assertJsonPath('message', self::FAILED);
        }

        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'cloud.example.test') || str_starts_with($request->url(), 'http:'));
        $this->assertFalse(Settings::ready());

        $this->import('https://idp.example.test/moved')->assertOk();
        $this->assertTrue(Settings::ready());
    }

    #[Test]
    public function the_error_does_not_say_what_the_server_answered_but_the_log_does()
    {
        $this->dns(['idp.example.test' => ['203.0.113.10'], 'down.example.test' => ['203.0.113.11']]);
        Http::fake([
            'https://idp.example.test/*' => Http::response('<html>Internal details</html>', 500),
            'https://down.example.test/*' => Http::failedConnection('cURL error 7: Failed to connect to down.example.test port 443'),
        ]);
        $log = $this->captureLog();

        $this->import('https://idp.example.test/metadata')
            ->assertUnprocessable()
            ->assertExactJson(['message' => self::FAILED]);

        $this->import('https://down.example.test/metadata')
            ->assertUnprocessable()
            ->assertExactJson(['message' => self::FAILED]);

        $this->assertTrue(collect($log)->contains(fn ($line) => str_contains($line, 'https://idp.example.test/metadata') && str_contains($line, '500')));
        $this->assertTrue(collect($log)->contains(fn ($line) => str_contains($line, 'https://down.example.test/metadata') && str_contains($line, 'cURL error 7')));
    }

    #[Test]
    public function metadata_larger_than_two_megabytes_is_refused()
    {
        $this->dns(['idp.example.test' => ['203.0.113.10']]);
        Http::fake(['*' => Http::response(FakeIdp::metadata().str_repeat(' ', 2 * 1024 * 1024))]);

        $this->import('https://idp.example.test/metadata')
            ->assertUnprocessable()
            ->assertJsonPath('message', 'The metadata is larger than 2 MB. Paste the metadata of your identity provider only.');

        $this->assertFalse(Settings::ready());
    }
}
