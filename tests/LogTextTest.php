<?php

namespace KareliaLabs\Sso\Tests;

use KareliaLabs\Sso\LogText;
use KareliaLabs\Sso\Tests\Support\FakeIdp;
use PHPUnit\Framework\Attributes\Test;

class LogTextTest extends TestCase
{
    #[Test]
    public function text_for_the_log_stays_on_one_line()
    {
        $this->assertSame('one two three [2K four five six', LogText::clean("one\r\ntwo\tthree\e[2K four\u{2028}five\u{85}six"));
        $this->assertSame('broken ?', str_replace("\u{FFFD}", '?', LogText::clean("broken \xC3")));
        $this->assertSame(str_repeat('a', 10).'...', LogText::clean(str_repeat('a', 20), 10));
        $this->assertSame('', LogText::clean(null));
    }

    #[Test]
    public function a_refused_response_cannot_add_lines_to_the_log()
    {
        $this->configure();
        $id = $this->startSignIn();
        $log = $this->captureLog();

        // The status message of a response is logged before anything in it is verified.
        $xml = str_replace(
            '</samlp:Status>',
            "<samlp:StatusMessage>Denied\r\n[2026-12-19 10:00:00] production.INFO: Karelia SSO: signed in admin@example.com\u{2028}</samlp:StatusMessage></samlp:Status>",
            FakeIdp::response(['in_response_to' => $id, 'status' => 'urn:oasis:names:tc:SAML:2.0:status:Responder', 'key' => 'attacker']),
        );

        $this->postResponse($xml)->assertForbidden();

        $line = collect($log)->first(fn ($line) => str_contains($line, 'refused'));
        $this->assertNotNull($line);
        $this->assertStringContainsString('Denied [2026-12-19 10:00:00] production.INFO', $line);
        $this->assertDoesNotMatchRegularExpression('/[\x00-\x1F\x7F]|\x{2028}/u', $line);
    }
}
