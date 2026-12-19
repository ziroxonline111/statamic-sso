<?php

namespace KareliaLabs\Sso\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Inertia\Inertia;
use KareliaLabs\Sso\KeyPair;
use KareliaLabs\Sso\Links;
use KareliaLabs\Sso\LinksUnavailable;
use KareliaLabs\Sso\Saml\IdpMetadata;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\SignedIn;
use KareliaLabs\Sso\Urls;
use KareliaLabs\Sso\Validation\Certificates;
use RuntimeException;
use Statamic\Facades\CP\Toast;
use Statamic\Facades\User;
use Statamic\Http\Controllers\CP\CpController;
use Statamic\Statamic;

/**
 * Tools > Single Sign-On: what to give the identity provider, importing its
 * metadata, and a test sign-in. Super admins only.
 */
class OverviewController extends CpController
{
    public function index(Request $request)
    {
        $this->authorizeSuper();

        $addon = Settings::addon();
        $certificate = KeyPair::certificate();

        return Inertia::render('statamic-sso::Overview', [
            'ready' => Settings::ready(),
            'enforced' => Settings::enforced(),
            'pro' => Statamic::pro(),
            'signedInWithSso' => SignedIn::via($request) === 'sso',
            'sp' => [
                'entityId' => Urls::entityId(),
                'acsUrl' => Urls::acs(),
                'metadataUrl' => Urls::metadata(),
                'certificate' => trim($certificate),
                'certificateInfo' => KeyPair::info(),
                'keyFolder' => str_replace('\\', '/', str_replace(base_path().DIRECTORY_SEPARATOR, '', KeyPair::directory())),
                'signsRequests' => Settings::signRequests(),
            ],
            'idp' => $this->idp(),
            'mappingCount' => count(Settings::groupMappings()),
            'trustedDomains' => Settings::trustedDomains(),
            'createUsers' => Settings::createUsers(),
            'linkedCount' => $this->linkedCount(),
            'settingsUrl' => $addon->settingsUrl(),
            'importUrl' => cp_route('karelia-sso.import'),
            'testUrl' => Urls::login().'?test=1',
            'testResult' => $request->session()->get(SamlController::TEST_RESULT),
        ]);
    }

    public function import(Request $request)
    {
        $this->authorizeSuper();

        $data = $request->validate([
            'url' => ['nullable', 'string', 'max:2000'],
            'xml' => ['nullable', 'string'],
        ]);

        $url = trim((string) ($data['url'] ?? ''));
        $xml = trim((string) ($data['xml'] ?? ''));

        if ($url === '' && $xml === '') {
            return response()->json(['message' => __('Enter the metadata address or paste the metadata.')], 422);
        }

        try {
            $idp = $url !== '' ? IdpMetadata::fromUrl($url) : IdpMetadata::fromXml($xml);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        Settings::save([
            'idp_entity_id' => $idp['entity_id'],
            'idp_sso_url' => $idp['sso_url'],
            'idp_certificates' => implode('', array_map([Certificates::class, 'pem'], $idp['certificates'])),
            'idp_metadata_url' => $url !== '' ? $url : null,
        ]);

        return ['idp' => $this->idp(), 'ready' => Settings::ready()];
    }

    private function idp(): array
    {
        return [
            'entityId' => Settings::idpEntityId(),
            'ssoUrl' => Settings::idpSsoUrl(),
            'metadataUrl' => Settings::get('idp_metadata_url'),
            'certificates' => collect(Settings::idpCertificates())
                ->map(fn ($body) => Certificates::read($body))
                ->filter()
                ->values()
                ->all(),
        ];
    }

    private function linkedCount(): int
    {
        try {
            return Links::count();
        } catch (LinksUnavailable $e) {
            Log::error('Karelia SSO: '.$e->getMessage());
            Toast::error(__('The single sign-on links file could not be read, so every single sign-on is refused until it is fixed. The site log says why.'));

            return 0;
        }
    }

    private function authorizeSuper(): void
    {
        abort_unless(User::current()?->isSuper(), 403, __('Only super admins can set up single sign-on.'));
    }
}
