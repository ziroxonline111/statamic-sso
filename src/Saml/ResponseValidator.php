<?php

namespace KareliaLabs\Sso\Saml;

use DOMDocument;
use DOMElement;
use DOMXPath;
use Illuminate\Support\Facades\Cache;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\Urls;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Response;
use OneLogin\Saml2\ValidationError;
use Throwable;

/**
 * Verifies a SAML response that was posted to this site.
 *
 * The SAML library checks the signatures against the identity provider's
 * certificates, the issuer, the audience, the time conditions, the
 * destination and that the response answers the request it names. On top of
 * that, this class requires what the library leaves optional: a request we
 * really sent, an exact destination and recipient, an audience, no SHA-1,
 * a lasting NameID, and an assertion that has not been used before.
 */
class ResponseValidator
{
    /** Longer responses are refused before they are parsed. */
    public const MAX_LENGTH = 1048576;

    /** Seconds the library allows clocks to differ. */
    public const CLOCK_DRIFT = 180;

    private const WEAK_ALGORITHMS = [
        'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
        'http://www.w3.org/2000/09/xmldsig#dsa-sha1',
        'http://www.w3.org/2000/09/xmldsig#hmac-sha1',
        'http://www.w3.org/2000/09/xmldsig#sha1',
        'http://www.w3.org/2001/04/xmldsig-more#rsa-md5',
        'http://www.w3.org/2001/04/xmldsig-more#md5',
    ];

    public function validate(mixed $encoded): Assertion
    {
        if (! is_string($encoded) || trim($encoded) === '') {
            throw new SignInFailed('invalid', 'No SAMLResponse was posted.');
        }

        if (strlen($encoded) > self::MAX_LENGTH) {
            throw new SignInFailed('invalid', 'The SAMLResponse is larger than '.self::MAX_LENGTH.' bytes.');
        }

        if (! Settings::ready()) {
            throw new SignInFailed('not_configured', 'The identity provider is not set up.');
        }

        try {
            $response = new Response(Toolkit::settings(), $encoded);
        } catch (Throwable $e) {
            throw new SignInFailed('invalid', 'The response could not be read: '.$e->getMessage());
        }

        // Only answers to a request this site sent in the last ten minutes are
        // read any further, and each request can be answered once.
        $requestId = trim($response->document->documentElement->getAttribute('InResponseTo'));

        if ($requestId === '') {
            throw new SignInFailed('unsolicited', 'The response does not answer a sign-in request (no InResponseTo). Sign-in must start on this site.');
        }

        if (! Requests::claim($requestId)) {
            throw new SignInFailed('unknown_request', 'The response answers a request this site did not send, that expired or that was already answered.', $requestId);
        }

        try {
            $this->verify($response, $requestId);

            return $this->assertion($response, $requestId);
        } catch (SignInFailed $e) {
            throw $e->withRequest($requestId);
        }
    }

    private function verify(Response $response, string $requestId): void
    {
        if (! Toolkit::atAcs(fn () => $response->isValid($requestId))) {
            throw $this->libraryFailure($response->getErrorException());
        }

        $outer = $response->document;
        $document = $response->encrypted ? $response->decryptedDocument : $response->document;
        $xpath = $this->xpath($document);

        if (trim($outer->documentElement->getAttribute('Destination')) !== Urls::acs()) {
            throw new SignInFailed('destination', 'The response is addressed to '.$outer->documentElement->getAttribute('Destination').', not to '.Urls::acs().'.');
        }

        $audiences = [];
        foreach ($xpath->query('/samlp:Response/saml:Assertion/saml:Conditions/saml:AudienceRestriction/saml:Audience') as $node) {
            $audiences[] = trim($node->textContent);
        }

        if (! in_array(Urls::entityId(), $audiences, true)) {
            throw new SignInFailed('audience', 'The assertion is not restricted to this site ('.Urls::entityId().').');
        }

        $this->checkSubjectConfirmation($xpath, $requestId);
        $this->checkAlgorithms($outer);

        if ($response->encrypted) {
            $this->checkAlgorithms($document);
        }
    }

    /**
     * The library accepts any one valid bearer confirmation, and compares the
     * recipient loosely. Here one must name this site's ACS address exactly,
     * answer our request, and say until when it is valid.
     */
    private function checkSubjectConfirmation(DOMXPath $xpath, string $requestId): void
    {
        $nodes = $xpath->query('/samlp:Response/saml:Assertion/saml:Subject/saml:SubjectConfirmation[@Method="'.Constants::CM_BEARER.'"]/saml:SubjectConfirmationData');
        $recipients = [];

        foreach ($nodes as $data) {
            /** @var DOMElement $data */
            $recipients[] = $data->getAttribute('Recipient');

            if ($data->getAttribute('Recipient') !== Urls::acs()) {
                continue;
            }

            if ($data->getAttribute('InResponseTo') !== $requestId || ! $data->hasAttribute('NotOnOrAfter')) {
                continue;
            }

            return;
        }

        if ($recipients && ! in_array(Urls::acs(), $recipients, true)) {
            throw new SignInFailed('recipient', 'The assertion is meant for '.implode(', ', array_filter($recipients)).', not for '.Urls::acs().'.');
        }

        throw new SignInFailed('subject', 'The assertion has no bearer confirmation for this site that answers request '.$requestId.' and says until when it is valid.');
    }

    private function checkAlgorithms(DOMDocument $document): void
    {
        $xpath = $this->xpath($document);

        foreach ($xpath->query('//ds:SignatureMethod/@Algorithm | //ds:DigestMethod/@Algorithm') as $algorithm) {
            if (in_array(trim($algorithm->value), self::WEAK_ALGORITHMS, true)) {
                throw new SignInFailed('algorithm', 'The response is signed with '.$algorithm->value.'. SHA-1 and MD5 are not accepted; set your identity provider to SHA-256.');
            }
        }
    }

    private function assertion(Response $response, string $requestId): Assertion
    {
        try {
            $nameId = trim((string) $response->getNameId());
            $format = $response->getNameIdFormat() ?: null;
            $attributes = $response->getAttributes();
            $friendly = $response->getAttributesWithFriendlyName();
            $assertionId = (string) $response->getAssertionId();
            $notOnOrAfter = $response->getAssertionNotOnOrAfter();
        } catch (Throwable $e) {
            throw new SignInFailed('invalid', 'The assertion could not be read: '.$e->getMessage());
        }

        if ($nameId === '') {
            throw new SignInFailed('invalid', 'The assertion has no NameID.');
        }

        if ($format === Constants::NAMEID_TRANSIENT) {
            throw new SignInFailed('transient', 'The NameID is transient, so it changes at every sign-in and cannot identify anyone. Set the identity provider to send a persistent NameID or an email address.');
        }

        if ($assertionId === '') {
            throw new SignInFailed('invalid', 'The assertion has no ID.');
        }

        // Each assertion can be used once. It is remembered until it expires.
        $expires = $notOnOrAfter ? $notOnOrAfter + self::CLOCK_DRIFT - time() : 86400;
        $key = 'karelia-sso:assertion:'.hash('sha256', Settings::idpEntityId()."\n".$assertionId);

        if (! Cache::add($key, true, max(60, min($expires, 86400)))) {
            throw new SignInFailed('replay', 'This assertion ('.$assertionId.') was already used.');
        }

        return new Assertion((string) Settings::idpEntityId(), $requestId, $nameId, $format, $attributes, $friendly);
    }

    private function libraryFailure(?Throwable $e): SignInFailed
    {
        $message = $e?->getMessage() ?? 'The response is not valid.';

        $reason = match ($e?->getCode()) {
            ValidationError::STATUS_CODE_IS_NOT_SUCCESS => 'status',
            ValidationError::ASSERTION_EXPIRED, ValidationError::ASSERTION_TOO_EARLY, ValidationError::SESSION_EXPIRED, ValidationError::RESPONSE_EXPIRED => 'expired',
            ValidationError::WRONG_AUDIENCE => 'audience',
            ValidationError::WRONG_DESTINATION, ValidationError::EMPTY_DESTINATION, ValidationError::MISSING_DESTINATION => 'destination',
            ValidationError::WRONG_ISSUER, ValidationError::ISSUER_MULTIPLE_IN_RESPONSE, ValidationError::ISSUER_NOT_FOUND_IN_ASSERTION => 'issuer',
            ValidationError::WRONG_INRESPONSETO => 'unknown_request',
            ValidationError::WRONG_SUBJECTCONFIRMATION => 'subject',
            ValidationError::NO_SIGNATURE_FOUND, ValidationError::NO_SIGNED_ASSERTION, ValidationError::NO_SIGNED_MESSAGE => 'unsigned',
            ValidationError::INVALID_SIGNATURE, ValidationError::INVALID_SIGNED_ELEMENT, ValidationError::WRONG_SIGNED_ELEMENT,
            ValidationError::ID_NOT_FOUND_IN_SIGNED_ELEMENT, ValidationError::DUPLICATED_ID_IN_SIGNED_ELEMENTS,
            ValidationError::DUPLICATED_REFERENCE_IN_SIGNED_ELEMENTS, ValidationError::UNEXPECTED_SIGNED_ELEMENTS,
            ValidationError::WRONG_NUMBER_OF_SIGNATURES_IN_RESPONSE, ValidationError::WRONG_NUMBER_OF_SIGNATURES_IN_ASSERTION,
            ValidationError::WRONG_NUMBER_OF_SIGNATURES, ValidationError::UNEXPECTED_REFERENCE => 'signature',
            default => str_contains(strtolower($message), 'signature') || str_contains(strtolower($message), 'reference') ? 'signature' : 'invalid',
        };

        return new SignInFailed($reason, $message);
    }

    private function xpath(DOMDocument $document): DOMXPath
    {
        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('samlp', Constants::NS_SAMLP);
        $xpath->registerNamespace('saml', Constants::NS_SAML);
        $xpath->registerNamespace('ds', Constants::NS_DS);

        return $xpath;
    }
}
