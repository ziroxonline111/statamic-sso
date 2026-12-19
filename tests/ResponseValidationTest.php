<?php

namespace KareliaLabs\Sso\Tests;

use KareliaLabs\Sso\Saml\Assertion;
use KareliaLabs\Sso\Saml\ResponseValidator;
use KareliaLabs\Sso\Saml\SignInFailed;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;

/**
 * Every way a response can be wrong is refused, for the reason it is wrong.
 * Each test starts from a valid, signed response and changes one thing.
 */
class ResponseValidationTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->configure();
        $this->arm('_request');
    }

    private function validate(string $xml): Assertion
    {
        return app(ResponseValidator::class)->validate(base64_encode($xml));
    }

    private function assertRefused(string $reason, string $xml): SignInFailed
    {
        try {
            $this->validate($xml);
        } catch (SignInFailed $e) {
            $this->assertSame($reason, $e->reason, "Refused, but for another reason: {$e->detail}");

            return $e;
        }

        $this->fail("The response was accepted, but it should be refused ({$reason}).");
    }

    #[Test]
    public function it_accepts_a_response_with_a_signed_assertion()
    {
        $assertion = $this->validate(FakeIdp::response());

        $this->assertSame('noor', $assertion->nameId);
        $this->assertSame('_request', $assertion->requestId);
        $this->assertSame(FakeIdp::ENTITY_ID, $assertion->idp);
        $this->assertSame(['noor@example.com'], $assertion->values(FakeIdp::EMAIL));
        $this->assertSame(['web-editors'], $assertion->values(FakeIdp::GROUPS));
    }

    #[Test]
    public function it_accepts_a_response_that_is_signed_as_a_whole()
    {
        $assertion = $this->validate(FakeIdp::response(['sign_assertion' => false, 'sign_response' => true]));

        $this->assertSame('noor', $assertion->nameId);
    }

    #[Test]
    public function it_accepts_a_response_signed_with_either_of_two_certificates()
    {
        $this->configure(['idp_certificates' => FakeIdp::certificate('next')."\n".FakeIdp::certificate()]);

        $this->assertSame('noor', $this->validate(FakeIdp::response())->nameId);
    }

    #[Test]
    public function it_refuses_an_unsigned_response()
    {
        $this->assertRefused('unsigned', FakeIdp::response(['sign_assertion' => false]));
    }

    #[Test]
    public function it_refuses_an_unsigned_assertion_when_signed_assertions_are_required()
    {
        $this->configure(['require_signed_assertions' => true]);

        $this->assertRefused('unsigned', FakeIdp::response(['sign_assertion' => false, 'sign_response' => true]));
    }

    #[Test]
    public function it_refuses_a_signature_made_with_another_key()
    {
        $this->assertRefused('signature', FakeIdp::response(['key' => 'attacker']));
    }

    #[Test]
    public function it_refuses_a_response_changed_after_it_was_signed()
    {
        $xml = str_replace('>noor<', '>admin<', FakeIdp::response());

        $this->assertRefused('signature', $xml);
    }

    #[Test]
    public function it_refuses_a_signed_assertion_wrapped_next_to_a_forged_one()
    {
        $signed = FakeIdp::response(['name_id' => 'noor']);
        $forged = FakeIdp::response(['name_id' => 'admin', 'sign_assertion' => false]);

        preg_match('/<saml:Assertion .*<\/saml:Assertion>/s', $signed, $original);
        $xml = str_replace('</saml:Assertion></samlp:Response>', '</saml:Assertion>'.$original[0].'</samlp:Response>', $forged);

        $this->assertRefused('invalid', $xml);
    }

    #[Test]
    public function it_refuses_an_expired_assertion()
    {
        // Ten minutes old: well past the three minutes allowed for clock drift.
        $this->assertRefused('expired', FakeIdp::response([
            'not_before' => time() - 900,
            'not_on_or_after' => time() - 600,
        ]));
    }

    #[Test]
    public function it_refuses_an_assertion_that_is_not_valid_yet()
    {
        $this->assertRefused('expired', FakeIdp::response([
            'not_before' => time() + 600,
            'not_on_or_after' => time() + 900,
        ]));
    }

    #[Test]
    public function it_refuses_an_assertion_for_another_audience()
    {
        $this->assertRefused('audience', FakeIdp::response(['audience' => 'https://other.example.test/sso/metadata']));
    }

    #[Test]
    public function it_refuses_an_assertion_without_an_audience()
    {
        $this->assertRefused('audience', FakeIdp::response(['audience' => null]));
    }

    #[Test]
    public function it_refuses_a_response_for_another_destination()
    {
        $this->assertRefused('destination', FakeIdp::response(['destination' => 'https://other.example.test/sso/acs']));
    }

    #[Test]
    public function it_refuses_a_destination_that_only_starts_like_this_site()
    {
        $this->assertRefused('destination', FakeIdp::response(['destination' => 'https://cms.example.test/sso/acs.evil.test']));
    }

    #[Test]
    public function it_refuses_a_response_without_a_destination()
    {
        $this->assertRefused('destination', FakeIdp::response(['destination' => null]));
    }

    #[Test]
    public function it_refuses_an_assertion_for_another_recipient()
    {
        $this->assertRefused('recipient', FakeIdp::response(['recipient' => 'https://cms.example.test/sso/acs.evil.test']));
    }

    #[Test]
    public function it_refuses_an_assertion_for_a_recipient_on_another_site()
    {
        $e = $this->assertRefused('subject', FakeIdp::response(['recipient' => 'https://other.example.test/sso/acs']));

        $this->assertStringContainsString('SubjectConfirmation', $e->detail);
    }

    #[Test]
    public function it_refuses_a_replayed_assertion()
    {
        $xml = FakeIdp::response();
        $this->validate($xml);

        // Even if the request were somehow pending again, the assertion itself was used.
        $this->arm('_request');

        $this->assertRefused('replay', $xml);
    }

    #[Test]
    public function it_refuses_a_second_answer_to_the_same_request()
    {
        $this->validate(FakeIdp::response());

        $this->assertRefused('unknown_request', FakeIdp::response());
    }

    #[Test]
    public function it_refuses_an_unsolicited_response()
    {
        $this->assertRefused('unsolicited', FakeIdp::response(['in_response_to' => null, 'scd_in_response_to' => null]));
    }

    #[Test]
    public function it_refuses_an_answer_to_a_request_this_site_did_not_send()
    {
        $this->assertRefused('unknown_request', FakeIdp::response(['in_response_to' => '_someone-elses-request']));
    }

    #[Test]
    public function it_refuses_an_answer_to_a_request_older_than_ten_minutes()
    {
        $this->travel(11)->minutes();

        $this->assertRefused('unknown_request', FakeIdp::response());
    }

    #[Test]
    public function it_refuses_a_subject_confirmation_for_another_request()
    {
        $this->assertRefused('subject', FakeIdp::response(['scd_in_response_to' => '_other']));
    }

    #[Test]
    public function it_refuses_a_subject_confirmation_without_an_end_time()
    {
        $this->assertRefused('subject', FakeIdp::response(['scd_not_on_or_after' => null]));
    }

    #[Test]
    public function it_refuses_a_response_from_another_issuer()
    {
        $this->assertRefused('issuer', FakeIdp::response(['issuer' => 'https://other-idp.example.test/metadata']));
    }

    #[Test]
    public function it_refuses_a_sha1_signature()
    {
        $this->assertRefused('algorithm', FakeIdp::response(['sha1' => true]));
    }

    #[Test]
    public function it_refuses_a_failed_status()
    {
        $this->assertRefused('status', FakeIdp::response(['status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder']));
    }

    #[Test]
    public function it_refuses_a_transient_name_id()
    {
        $this->assertRefused('transient', FakeIdp::response(['name_id_format' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient']));
    }

    #[Test]
    public function it_refuses_a_document_type_declaration()
    {
        $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'.FakeIdp::response();

        $this->assertRefused('invalid', $xml);
    }

    #[Test]
    public function it_refuses_anything_when_no_identity_provider_is_set_up()
    {
        $this->configure(['idp_entity_id' => null, 'idp_sso_url' => null, 'idp_certificates' => null]);

        $this->assertRefused('not_configured', FakeIdp::response());
    }
}
