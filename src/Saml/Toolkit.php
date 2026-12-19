<?php

namespace KareliaLabs\Sso\Saml;

use KareliaLabs\Sso\KeyPair;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\Urls;
use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Settings as SamlSettings;
use OneLogin\Saml2\Utils;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * Settings for the SAML library (onelogin/php-saml), always in strict mode.
 */
class Toolkit
{
    public static function config(bool $spOnly = false): array
    {
        $certificates = Settings::idpCertificates();

        $config = [
            'strict' => true,
            'debug' => false,
            'sp' => [
                'entityId' => Urls::entityId(),
                'assertionConsumerService' => [
                    'url' => Urls::acs(),
                    'binding' => Constants::BINDING_HTTP_POST,
                ],
                'NameIDFormat' => Constants::NAMEID_UNSPECIFIED,
                'x509cert' => KeyPair::certificate(),
                'privateKey' => KeyPair::privateKey(),
            ],
            'security' => [
                'authnRequestsSigned' => Settings::signRequests(),
                'logoutRequestSigned' => false,
                'logoutResponseSigned' => false,
                'signMetadata' => false,
                // A signature on the response or on the assertion is required either way.
                'wantMessagesSigned' => false,
                'wantAssertionsSigned' => Settings::requireSignedAssertions(),
                'wantAssertionsEncrypted' => false,
                'wantNameId' => true,
                'wantNameIdEncrypted' => false,
                'requestedAuthnContext' => false,
                'requireDestination' => true,
                'destinationStrictlyMatches' => true,
                'rejectUnsolicitedResponsesWithInResponseTo' => true,
                'allowRepeatAttributeName' => true,
                'wantXMLValidation' => true,
                'relaxDestinationValidation' => false,
                'lowercaseUrlencoding' => false,
                'signatureAlgorithm' => XMLSecurityKey::RSA_SHA256,
                'digestAlgorithm' => XMLSecurityDSig::SHA256,
            ],
        ];

        if (! $spOnly) {
            $config['idp'] = [
                'entityId' => (string) Settings::idpEntityId(),
                'singleSignOnService' => [
                    'url' => (string) Settings::idpSsoUrl(),
                    'binding' => Constants::BINDING_HTTP_REDIRECT,
                ],
                'x509cert' => $certificates[0] ?? '',
                'x509certMulti' => ['signing' => $certificates],
            ];
        }

        return $config;
    }

    public static function settings(): SamlSettings
    {
        return new SamlSettings(self::config());
    }

    public static function auth(): Auth
    {
        return new Auth(self::config());
    }

    public static function metadata(): string
    {
        $settings = new SamlSettings(self::config(true), true);
        $xml = $settings->getSPMetadata();

        // The library stamps metadata as valid for two days only. Identity providers
        // that keep a copy and honour that date would stop trusting this site, so
        // it is left out; the certificate itself is valid for ten years.
        $xml = preg_replace('/ validUntil="[^"]*"/', '', $xml, 1);

        if ($errors = $settings->validateMetadata($xml)) {
            throw new \RuntimeException('Invalid service provider metadata: '.implode(', ', $errors));
        }

        return $xml;
    }

    /**
     * Runs a check with the library's idea of "the current address" set to
     * this site's ACS address, whatever request we are in. The library reads
     * it from PHP's server globals; they are put back afterwards.
     */
    public static function atAcs(callable $callback)
    {
        $acs = parse_url(Urls::acs());
        $scheme = strtolower($acs['scheme'] ?? 'https');
        $saved = array_intersect_key($_SERVER, array_flip(['REQUEST_URI', 'QUERY_STRING']));

        Utils::setSelfProtocol($scheme);
        Utils::setSelfHost($acs['host'] ?? 'localhost');
        Utils::setSelfPort($acs['port'] ?? ($scheme === 'https' ? 443 : 80));
        Utils::setBaseURLPath(null);
        $_SERVER['REQUEST_URI'] = $acs['path'] ?? '/';
        unset($_SERVER['QUERY_STRING']);

        try {
            return $callback();
        } finally {
            Utils::setBaseURL(null);
            unset($_SERVER['REQUEST_URI'], $_SERVER['QUERY_STRING']);
            $_SERVER = array_merge($_SERVER, $saved);
        }
    }
}
