<?php

namespace KareliaLabs\Sso\Tests\Support;

use DOMDocument;
use DOMElement;
use KareliaLabs\Sso\Urls;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

/**
 * A pretend identity provider for the tests. Its keys are created in memory
 * when the tests run and are never written to disk or committed.
 */
class FakeIdp
{
    public const ENTITY_ID = 'https://idp.example.test/metadata';

    public const SSO_URL = 'https://idp.example.test/sso';

    public const EMAIL = 'urn:oid:0.9.2342.19200300.100.1.3';

    public const FIRST_NAME = 'urn:oid:2.5.4.42';

    public const LAST_NAME = 'urn:oid:2.5.4.4';

    public const DISPLAY_NAME = 'urn:oid:2.16.840.1.113730.3.1.241';

    public const GROUPS = 'urn:oid:1.3.6.1.4.1.5923.1.5.1.1';

    private static array $keys = [];

    /** @return array{key: string, cert: string} */
    public static function keys(string $name = 'idp'): array
    {
        return self::$keys[$name] ??= self::generate($name);
    }

    public static function certificate(string $name = 'idp'): string
    {
        return self::keys($name)['cert'];
    }

    /**
     * A SAML response as an identity provider would post it. By default the
     * assertion is signed with SHA-256 and everything is addressed to the
     * site under test; each option changes one thing.
     */
    public static function response(array $options = []): string
    {
        $o = array_merge([
            'id' => '_r'.bin2hex(random_bytes(16)),
            'assertion_id' => '_a'.bin2hex(random_bytes(16)),
            'in_response_to' => '_request',
            'destination' => Urls::acs(),
            'recipient' => Urls::acs(),
            'audience' => Urls::entityId(),
            'issuer' => self::ENTITY_ID,
            'name_id' => 'noor',
            'name_id_format' => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
            'not_before' => time() - 60,
            'not_on_or_after' => time() + 300,
            'status' => 'urn:oasis:names:tc:SAML:2.0:status:Success',
            'attributes' => self::attributes(),
            'sign_assertion' => true,
            'sign_response' => false,
            'key' => 'idp',
            'sha1' => false,
        ], $options);

        $o['scd_in_response_to'] = array_key_exists('scd_in_response_to', $options) ? $options['scd_in_response_to'] : $o['in_response_to'];
        $o['scd_not_on_or_after'] = array_key_exists('scd_not_on_or_after', $options) ? $options['scd_not_on_or_after'] : $o['not_on_or_after'];

        $assertion = self::assertion($o);

        if ($o['sign_assertion']) {
            $assertion = self::sign($assertion, $o);
        }

        $destination = $o['destination'] === null ? '' : ' Destination="'.self::e($o['destination']).'"';
        $inResponseTo = $o['in_response_to'] === null ? '' : ' InResponseTo="'.self::e($o['in_response_to']).'"';

        $response = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
            .' ID="'.self::e($o['id']).'" Version="2.0" IssueInstant="'.self::time(time()).'"'.$destination.$inResponseTo.'>'
            .'<saml:Issuer>'.self::e($o['issuer']).'</saml:Issuer>'
            .'<samlp:Status><samlp:StatusCode Value="'.self::e($o['status']).'"/></samlp:Status>'
            .$assertion
            .'</samlp:Response>';

        return $o['sign_response'] ? self::sign($response, $o) : $response;
    }

    public static function attributes(array $values = []): array
    {
        return array_merge([
            self::EMAIL => ['noor@example.com'],
            self::FIRST_NAME => ['Noor'],
            self::LAST_NAME => ['Lindqvist'],
            self::DISPLAY_NAME => ['Noor Lindqvist'],
            self::GROUPS => ['web-editors'],
        ], $values);
    }

    /** The identity provider's metadata, as it would publish it. */
    public static function metadata(array $options = []): string
    {
        $o = array_merge([
            'entity_id' => self::ENTITY_ID,
            'binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
            'location' => self::SSO_URL,
            'certificate' => self::certificate(),
            'use' => 'signing',
        ], $options);

        $body = trim(preg_replace('/-----[^-]+-----|\s+/', '', $o['certificate']));
        $key = $o['certificate'] === null ? '' : '<md:KeyDescriptor'.($o['use'] ? ' use="'.$o['use'].'"' : '').'><ds:KeyInfo><ds:X509Data><ds:X509Certificate>'.$body.'</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>';

        return '<?xml version="1.0"?>'
            .'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="'.self::e($o['entity_id']).'">'
            .'<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            .$key
            .'<md:SingleSignOnService Binding="'.$o['binding'].'" Location="'.self::e($o['location']).'"/>'
            .'</md:IDPSSODescriptor>'
            .'</md:EntityDescriptor>';
    }

    private static function assertion(array $o): string
    {
        $attributes = '';
        foreach ($o['attributes'] as $name => $values) {
            $attributes .= '<saml:Attribute Name="'.self::e($name).'" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">';
            foreach ((array) $values as $value) {
                $attributes .= '<saml:AttributeValue>'.self::e($value).'</saml:AttributeValue>';
            }
            $attributes .= '</saml:Attribute>';
        }

        $audience = $o['audience'] === null ? '' : '<saml:AudienceRestriction><saml:Audience>'.self::e($o['audience']).'</saml:Audience></saml:AudienceRestriction>';
        $scd = '<saml:SubjectConfirmationData'
            .($o['scd_not_on_or_after'] === null ? '' : ' NotOnOrAfter="'.self::time($o['scd_not_on_or_after']).'"')
            .($o['recipient'] === null ? '' : ' Recipient="'.self::e($o['recipient']).'"')
            .($o['scd_in_response_to'] === null ? '' : ' InResponseTo="'.self::e($o['scd_in_response_to']).'"')
            .'/>';

        return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="'.self::e($o['assertion_id']).'" Version="2.0" IssueInstant="'.self::time(time()).'">'
            .'<saml:Issuer>'.self::e($o['issuer']).'</saml:Issuer>'
            .'<saml:Subject>'
            .'<saml:NameID Format="'.self::e($o['name_id_format']).'">'.self::e($o['name_id']).'</saml:NameID>'
            .'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'.$scd.'</saml:SubjectConfirmation>'
            .'</saml:Subject>'
            .'<saml:Conditions NotBefore="'.self::time($o['not_before']).'" NotOnOrAfter="'.self::time($o['not_on_or_after']).'">'.$audience.'</saml:Conditions>'
            .'<saml:AuthnStatement AuthnInstant="'.self::time(time()).'" SessionIndex="_s'.bin2hex(random_bytes(8)).'">'
            .'<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>'
            .'</saml:AuthnStatement>'
            .($attributes ? '<saml:AttributeStatement>'.$attributes.'</saml:AttributeStatement>' : '')
            .'</saml:Assertion>';
    }

    /** Signs the root element, with the signature right after its Issuer as the schema requires. */
    private static function sign(string $xml, array $o): string
    {
        $keys = self::keys($o['key']);

        $dom = new DOMDocument;
        $dom->loadXML($xml);
        $root = $dom->documentElement;

        $key = new XMLSecurityKey($o['sha1'] ? XMLSecurityKey::RSA_SHA1 : XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
        $key->loadKey($keys['key']);

        $signature = new XMLSecurityDSig;
        $signature->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $signature->addReference(
            $root,
            $o['sha1'] ? XMLSecurityDSig::SHA1 : XMLSecurityDSig::SHA256,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
            ['id_name' => 'ID', 'overwrite' => false],
        );
        $signature->sign($key);
        $signature->add509Cert($keys['cert'], true);

        $issuer = null;
        foreach ($root->childNodes as $child) {
            if ($child instanceof DOMElement && $child->localName === 'Issuer') {
                $issuer = $child;
                break;
            }
        }

        $signature->insertSignature($root, $issuer ? $issuer->nextSibling : $root->firstChild);

        return $dom->saveXML($root);
    }

    private static function generate(string $name): array
    {
        $config = tempnam(sys_get_temp_dir(), 'karelia-sso-test');
        file_put_contents($config, "[req]\ndistinguished_name = dn\n[dn]\n");
        $options = ['config' => $config, 'digest_alg' => 'sha256'];

        try {
            $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            $csr = openssl_csr_new(['commonName' => 'Karelia SSO test only ('.$name.')'], $key, $options);
            $certificate = openssl_csr_sign($csr, null, $key, 30, $options, random_int(1, PHP_INT_MAX));
            openssl_pkey_export($key, $keyPem, null, $options);
            openssl_x509_export($certificate, $certificatePem);
        } finally {
            @unlink($config);
        }

        return ['key' => $keyPem, 'cert' => $certificatePem];
    }

    private static function time(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }
}
