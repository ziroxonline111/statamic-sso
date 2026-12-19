<?php

namespace KareliaLabs\Sso\Tests;

use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use KareliaLabs\Sso\KeyPair;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use KareliaLabs\Sso\Validation\IdpAddress;
use PHPUnit\Framework\Attributes\Test;
use Statamic\Facades\Role;

class ControlPanelTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->roles();
    }

    #[Test]
    public function the_overview_is_for_super_admins_only()
    {
        $this->configure();

        $this->actingAs($this->super())->get(cp_route('karelia-sso.index'))->assertOk();
        $this->actingAs($this->user('editor@example.com', ['editor']))->get(cp_route('karelia-sso.index'))->assertForbidden();
    }

    #[Test]
    public function the_settings_are_for_super_admins_only_even_for_people_who_may_configure_addons()
    {
        Role::make('site-admin')->title('Site admin')->permissions(['access cp', 'configure addons'])->save();

        // Statamic answers a page it refuses with a redirect and an error message.
        $this->actingAs($this->user('site-admin@example.com', ['site-admin']))
            ->get(Settings::addon()->settingsUrl())
            ->assertRedirect(cp_route('index'))
            ->assertSessionHas('error', 'This action is unauthorized.');

        $this->actingAs($this->user('site-admin@example.com', ['site-admin']))
            ->patchJson(Settings::addon()->settingsUrl(), ['idp_entity_id' => 'https://evil.example.test'])
            ->assertForbidden();

        $this->actingAs($this->super())->get(Settings::addon()->settingsUrl())->assertOk();
    }

    #[Test]
    public function metadata_can_be_imported_from_xml()
    {
        $this->actingAs($this->super())
            ->postJson(cp_route('karelia-sso.import'), ['xml' => FakeIdp::metadata()])
            ->assertOk()
            ->assertJsonPath('ready', true)
            ->assertJsonPath('idp.entityId', FakeIdp::ENTITY_ID);

        $this->assertSame(FakeIdp::SSO_URL, Settings::idpSsoUrl());
        $this->assertCount(1, Settings::idpCertificates());
    }

    #[Test]
    public function metadata_can_be_imported_from_an_https_address()
    {
        Http::fake(['https://idp.example.test/metadata' => Http::response(FakeIdp::metadata())]);
        $this->dns(['idp.example.test' => ['203.0.113.10']]);

        $this->actingAs($this->super())
            ->postJson(cp_route('karelia-sso.import'), ['url' => 'https://idp.example.test/metadata'])
            ->assertOk()
            ->assertJsonPath('idp.metadataUrl', 'https://idp.example.test/metadata');

        $this->assertTrue(Settings::ready());
    }

    #[Test]
    public function metadata_is_not_fetched_over_plain_http_from_another_machine()
    {
        Http::fake();

        $this->actingAs($this->super())
            ->postJson(cp_route('karelia-sso.import'), ['url' => 'http://idp.example.test/metadata'])
            ->assertUnprocessable();

        Http::assertNothingSent();
        $this->assertFalse(Settings::ready());
    }

    #[Test]
    public function metadata_that_cannot_be_used_safely_is_refused()
    {
        $admin = $this->super();

        foreach ([
            'no signing certificate' => FakeIdp::metadata(['certificate' => null]),
            'only an encryption certificate' => FakeIdp::metadata(['use' => 'encryption']),
            'no redirect binding' => FakeIdp::metadata(['binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST']),
            'a sign-in address over plain http' => FakeIdp::metadata(['location' => 'http://idp.example.test/sso']),
            'a document type declaration' => '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'.substr(FakeIdp::metadata(), 21),
            'not metadata' => '<html><body>Sign in</body></html>',
        ] as $case => $xml) {
            $this->actingAs($admin)
                ->postJson(cp_route('karelia-sso.import'), ['xml' => $xml])
                ->assertStatus(422, "Accepted metadata with {$case}.");
        }

        $this->assertFalse(Settings::ready());
    }

    #[Test]
    public function only_super_admins_can_import_metadata()
    {
        $this->actingAs($this->user('editor@example.com', ['editor']))
            ->postJson(cp_route('karelia-sso.import'), ['xml' => FakeIdp::metadata()])
            ->assertForbidden();

        $this->assertFalse(Settings::ready());
    }

    #[Test]
    public function plain_http_is_allowed_only_for_this_machine()
    {
        $this->assertTrue(IdpAddress::allowed('https://idp.example.test/metadata'));
        $this->assertTrue(IdpAddress::allowed('http://localhost:8080/metadata'));
        $this->assertTrue(IdpAddress::allowed('http://127.0.0.1:8495/metadata'));
        $this->assertFalse(IdpAddress::allowed('http://idp.example.test/metadata'));
        $this->assertFalse(IdpAddress::allowed('http://localhost.example.test/metadata'));
        $this->assertFalse(IdpAddress::allowed('ftp://idp.example.test/metadata'));
        $this->assertFalse(IdpAddress::allowed('file:///etc/passwd'));
    }

    #[Test]
    public function the_metadata_describes_this_site_and_nothing_private()
    {
        $xml = $this->get('/sso/metadata')->assertOk()->assertHeader('Content-Type', 'application/xml; charset=UTF-8')->getContent();

        $this->assertStringContainsString('entityID="https://cms.example.test/sso/metadata"', $xml);
        $this->assertStringContainsString('Location="https://cms.example.test/sso/acs"', $xml);
        $this->assertStringContainsString('AuthnRequestsSigned="true"', $xml);
        $this->assertStringContainsString('<md:KeyDescriptor use="signing">', $xml);
        $this->assertStringNotContainsString('use="encryption"', $xml);
        $this->assertStringNotContainsString('SingleLogoutService', $xml);
        $this->assertStringNotContainsString('PRIVATE', $xml);
        $this->assertStringNotContainsString('validUntil', $xml);
    }

    #[Test]
    public function the_key_pair_is_created_once_in_private_storage()
    {
        File::deleteDirectory(KeyPair::directory());

        $this->get('/sso/metadata')->assertOk();

        $this->assertSame(storage_path('app/private/karelia-sso'), KeyPair::directory());
        $this->assertStringContainsString('PRIVATE KEY', File::get(KeyPair::keyPath()));
        $certificate = File::get(KeyPair::certificatePath());

        $this->get('/sso/metadata')->assertOk();

        $this->assertSame($certificate, File::get(KeyPair::certificatePath()));
        $this->assertSame(['CN' => 'cms.example.test', 'O' => 'Statamic single sign-on'], openssl_x509_parse($certificate)['subject']);
    }
}
