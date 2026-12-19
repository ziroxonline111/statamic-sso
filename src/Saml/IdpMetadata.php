<?php

namespace KareliaLabs\Sso\Saml;

use DOMDocument;
use DOMXPath;
use Illuminate\Support\Facades\Http;
use KareliaLabs\Sso\Validation\Certificates;
use KareliaLabs\Sso\Validation\IdpAddress;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use RuntimeException;
use Throwable;

/**
 * Reads an identity provider's SAML metadata, from an address or pasted XML.
 * Failures are RuntimeExceptions with a message for the administrator.
 */
class IdpMetadata
{
    public const MAX_BYTES = 2097152;

    /** @return array{entity_id: string, sso_url: string, certificates: string[]} */
    public static function fromUrl(string $url): array
    {
        $url = trim($url);

        if (! IdpAddress::allowed($url)) {
            throw new RuntimeException(__('Use a metadata address that starts with https://.'));
        }

        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));

        try {
            // An https address may only redirect to https. Plain http is only
            // allowed for this computer, so it is not redirected anywhere.
            $response = Http::timeout(15)
                ->withOptions(['allow_redirects' => $scheme === 'https' ? ['max' => 3, 'protocols' => ['https']] : false])
                ->accept('application/samlmetadata+xml, application/xml, text/xml')
                ->get($url);
        } catch (Throwable $e) {
            throw new RuntimeException(__('The metadata could not be downloaded: :error', ['error' => $e->getMessage()]));
        }

        if (! $response->successful()) {
            throw new RuntimeException(__('The metadata address answered with HTTP status :status.', ['status' => $response->status()]));
        }

        return self::fromXml($response->body());
    }

    /** @return array{entity_id: string, sso_url: string, certificates: string[]} */
    public static function fromXml(string $xml): array
    {
        if (strlen($xml) > self::MAX_BYTES) {
            throw new RuntimeException(__('The metadata is larger than 2 MB. Paste the metadata of your identity provider only.'));
        }

        try {
            $dom = Utils::loadXML(new DOMDocument, trim($xml));
        } catch (Throwable $e) {
            throw new RuntimeException(__('The metadata is not valid XML: :error', ['error' => $e->getMessage()]));
        }

        if (! $dom) {
            throw new RuntimeException(__('The metadata is not valid XML.'));
        }

        $xpath = new DOMXPath($dom);
        $xpath->registerNamespace('md', Constants::NS_MD);
        $xpath->registerNamespace('ds', Constants::NS_DS);

        $descriptors = $xpath->query('//md:EntityDescriptor[md:IDPSSODescriptor]');

        if ($descriptors->length === 0) {
            throw new RuntimeException(__('This metadata does not describe an identity provider.'));
        }

        if ($descriptors->length > 1) {
            throw new RuntimeException(__('This metadata describes :count identity providers. Use the metadata of your own provider only.', ['count' => $descriptors->length]));
        }

        $entity = $descriptors->item(0);
        $entityId = trim($entity->getAttribute('entityID'));
        $idp = $xpath->query('md:IDPSSODescriptor', $entity)->item(0);

        if (! str_contains($idp->getAttribute('protocolSupportEnumeration'), Constants::NS_SAMLP)) {
            throw new RuntimeException(__('This identity provider does not support SAML 2.0.'));
        }

        $sso = $xpath->query('md:SingleSignOnService[@Binding="'.Constants::BINDING_HTTP_REDIRECT.'"]', $idp)->item(0);

        if (! $sso) {
            throw new RuntimeException(__('This identity provider has no sign-in address for the HTTP-Redirect binding, which Karelia SSO uses.'));
        }

        $ssoUrl = trim($sso->getAttribute('Location'));

        if (! IdpAddress::allowed($ssoUrl)) {
            throw new RuntimeException(__('The sign-in address in the metadata does not use https: :url', ['url' => $ssoUrl]));
        }

        $certificates = [];
        foreach ($xpath->query('md:KeyDescriptor[not(@use) or @use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate', $idp) as $node) {
            $body = preg_replace('/\s+/', '', $node->textContent);

            if ($body !== '' && Certificates::read($body)) {
                $certificates[] = $body;
            }
        }

        $certificates = array_values(array_unique($certificates));

        if ($entityId === '' || ! $certificates) {
            throw new RuntimeException(__('The metadata has no entity ID or no signing certificate.'));
        }

        return ['entity_id' => $entityId, 'sso_url' => $ssoUrl, 'certificates' => $certificates];
    }
}
