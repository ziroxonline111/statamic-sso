<?php

namespace KareliaLabs\Sso\Saml;

use DOMDocument;
use DOMXPath;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use GuzzleHttp\Psr7\Utils as Psr7Utils;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use KareliaLabs\Sso\LogText;
use KareliaLabs\Sso\Validation\Certificates;
use KareliaLabs\Sso\Validation\IdpAddress;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use Throwable;

/**
 * Reads an identity provider's SAML metadata, from an address or pasted XML.
 * Failures are RuntimeExceptions with a message for the administrator.
 *
 * Only super admins import metadata, but the download still runs on the
 * server, inside its network. It refuses link-local addresses, reads at most
 * 2 MB, and tells the administrator no more than that it failed.
 */
class IdpMetadata
{
    public const MAX_BYTES = 2097152;

    public const MAX_REDIRECTS = 3;

    /** @return array{entity_id: string, sso_url: string, certificates: string[]} */
    public static function fromUrl(string $url): array
    {
        $url = trim($url);

        if (! IdpAddress::allowed($url)) {
            throw new RuntimeException(__('Use a metadata address that starts with https://.'));
        }

        $tooLarge = false;

        try {
            $xml = self::download($url, $tooLarge);
        } catch (Throwable $e) {
            if ($tooLarge) {
                throw new RuntimeException(__('The metadata is larger than 2 MB. Paste the metadata of your identity provider only.'));
            }

            // One message for every failure. The details could tell what answers at
            // an address inside the network, so only the log gets them.
            Log::warning('Karelia SSO: the metadata could not be downloaded from '.LogText::clean($url).': '.LogText::clean($e->getMessage()));

            throw new RuntimeException(__('The metadata could not be downloaded. Check the address, or paste the metadata instead.'));
        }

        return self::fromXml($xml);
    }

    /**
     * Follows up to three redirects itself, so that every address on the way
     * is checked. An https address may only redirect to https. Plain http is
     * only allowed for this computer, so it is not redirected anywhere.
     */
    private static function download(string $url, bool &$tooLarge): string
    {
        for ($redirects = 0; ($response = self::get($url, $tooLarge))->redirect(); $redirects++) {
            $location = trim((string) $response->header('Location'));
            $next = $location !== '' ? (string) UriResolver::resolve(new Uri($url), new Uri($location)) : '';

            if (strtolower((string) parse_url($url, PHP_URL_SCHEME)) !== 'https' || strtolower((string) parse_url($next, PHP_URL_SCHEME)) !== 'https' || ! IdpAddress::allowed($next)) {
                throw new RuntimeException("HTTP status {$response->status()} redirects to an address that is not followed: {$location}");
            }

            if ($redirects === self::MAX_REDIRECTS) {
                throw new RuntimeException('There are more than '.self::MAX_REDIRECTS.' redirects.');
            }

            $url = $next;
        }

        if (! $response->successful()) {
            throw new RuntimeException("The address answered with HTTP status {$response->status()}.");
        }

        $body = $response->toPsrResponse()->getBody();

        if ($body->isSeekable()) {
            $body->rewind();
        }

        $xml = Psr7Utils::copyToString($body, self::MAX_BYTES + 1);

        if (strlen($xml) > self::MAX_BYTES) {
            $tooLarge = true;

            throw new RuntimeException('The metadata is larger than 2 MB.');
        }

        return $xml;
    }

    private static function get(string $url, bool &$tooLarge): Response
    {
        $parts = parse_url($url);
        $host = strtolower(trim($parts['host'], '[]'));
        $port = $parts['port'] ?? (strtolower($parts['scheme']) === 'https' ? 443 : 80);
        $literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
        $addresses = $literal ? [$host] : app(Dns::class)->addresses($host);

        if (! $addresses) {
            throw new RuntimeException("{$host} has no address.");
        }

        // Link-local addresses are where cloud servers hand out their own credentials.
        // Private addresses stay allowed: on-premises AD FS lives there.
        foreach ($addresses as $address) {
            if (Dns::isLinkLocal($address)) {
                throw new RuntimeException("{$host} has the link-local address {$address}, which is refused.");
            }

            // Plain http is for an identity provider on this machine only, whatever the name resolves to.
            if (strtolower($parts['scheme']) === 'http' && ! Dns::isLoopback($address)) {
                throw new RuntimeException("{$host} has the address {$address}, which is not on this machine, so plain http is refused.");
            }
        }

        $stop = function () use (&$tooLarge) {
            $tooLarge = true;

            throw new RuntimeException('The metadata is larger than 2 MB.');
        };

        $options = [
            'allow_redirects' => false,
            // Stop reading as soon as the document is too large, before it is all in memory.
            'on_headers' => function (ResponseInterface $response) use ($stop) {
                if ((int) $response->getHeaderLine('Content-Length') > self::MAX_BYTES) {
                    $stop();
                }
            },
            'progress' => function ($total, $downloaded) use ($stop) {
                if ($total > self::MAX_BYTES || $downloaded > self::MAX_BYTES) {
                    $stop();
                }
            },
        ];

        if (! $literal && defined('CURLOPT_RESOLVE')) {
            // Connect to the addresses that were checked, not to whatever the name resolves to a moment later.
            $pinned = implode(',', array_map(fn ($address) => str_contains($address, ':') ? "[{$address}]" : $address, $addresses));
            $options['curl'] = [CURLOPT_RESOLVE => ["{$host}:{$port}:{$pinned}"]];
        }

        return Http::timeout(15)
            ->withOptions($options)
            ->accept('application/samlmetadata+xml, application/xml, text/xml')
            ->get($url);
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
