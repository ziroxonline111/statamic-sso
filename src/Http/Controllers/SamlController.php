<?php

namespace KareliaLabs\Sso\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Inertia\Inertia;
use KareliaLabs\Sso\LogText;
use KareliaLabs\Sso\Plan;
use KareliaLabs\Sso\Provisioner;
use KareliaLabs\Sso\Saml\Assertion;
use KareliaLabs\Sso\Saml\Requests;
use KareliaLabs\Sso\Saml\ResponseValidator;
use KareliaLabs\Sso\Saml\SignInFailed;
use KareliaLabs\Sso\Saml\Toolkit;
use KareliaLabs\Sso\Settings;
use KareliaLabs\Sso\SignedIn;
use KareliaLabs\Sso\Urls;
use Statamic\Facades\User;

/**
 * The SAML endpoints: start a sign-in, receive the answer, finish it, and
 * this site's metadata.
 *
 * The identity provider posts its answer from another site, so the browser
 * leaves out the session cookie. The ACS address therefore runs without a
 * session: it verifies the answer and parks the result for two minutes under
 * a random one-time key. A page on this site then sends the browser on to
 * finish, with its session, where the answer must match a request that this
 * same browser started.
 */
class SamlController extends Controller
{
    public const TEST_RESULT = 'karelia_sso.test_result';

    public function login(Request $request)
    {
        if (! Settings::ready()) {
            return $this->failed($request, new SignInFailed('not_configured', 'The identity provider is not set up.'));
        }

        $test = $request->boolean('test');

        if ($test) {
            $user = User::fromUser(Auth::guard(config('statamic.users.guards.cp', 'web'))->user());
            abort_unless($user && $user->isSuper(), 403);
        }

        $auth = Toolkit::auth();
        $url = $auth->login(Urls::base(), [], $test, false, true);

        Requests::remember($request, $auth->getLastRequestID(), $test);

        // A link in the Control Panel may arrive as an Inertia visit, which cannot follow a redirect to another site.
        if ($request->header('X-Inertia')) {
            return Inertia::location($url);
        }

        return redirect()->away($url)->header('Cache-Control', 'no-store');
    }

    public function acs(Request $request)
    {
        try {
            $parked = ['assertion' => app(ResponseValidator::class)->validate($request->input('SAMLResponse'))->toArray()];
        } catch (SignInFailed $e) {
            // The response was not verified: what it says is only logged, made safe for one log line.
            Log::warning('Karelia SSO: a sign-in response was refused ('.$e->reason.'): '.LogText::clean($e->detail));
            $parked = ['failure' => ['reason' => $e->reason, 'detail' => $e->detail, 'request' => $e->requestId]];
        }

        $state = Str::random(48);
        Cache::put(self::stateKey($state), $parked, 120);

        return response()
            ->view('statamic-sso::continue', ['url' => Urls::finish($state)])
            ->header('Cache-Control', 'no-store')
            ->header('Referrer-Policy', 'no-referrer');
    }

    public function finish(Request $request)
    {
        $state = (string) $request->query('state', '');
        $parked = $state !== '' ? Cache::pull(self::stateKey($state)) : null;

        if (! is_array($parked)) {
            return $this->failed($request, new SignInFailed('expired_state', 'The result of this sign-in was not found: it expired or was already used.'));
        }

        if (isset($parked['failure'])) {
            $failure = new SignInFailed($parked['failure']['reason'], $parked['failure']['detail'], $parked['failure']['request']);
            $pending = Requests::take($request, $failure->requestId);

            return $this->failed($request, $failure, (bool) ($pending['test'] ?? false), logged: true);
        }

        $assertion = Assertion::fromArray($parked['assertion']);

        if (! $pending = Requests::take($request, $assertion->requestId)) {
            return $this->failed($request, new SignInFailed('session', 'The answer is for a sign-in that was started in another browser or session.'));
        }

        $provisioner = app(Provisioner::class);
        $plan = $provisioner->plan($assertion);

        if ($pending['test'] ?? false) {
            return $this->testResult($request, $assertion, $plan);
        }

        try {
            $user = $provisioner->apply($plan);
        } catch (SignInFailed $e) {
            return $this->failed($request, $e);
        }

        Auth::guard(config('statamic.users.guards.cp', 'web'))->login($user);

        // A sign-in at the identity provider is a fresh sign-in, as with Statamic's own
        // OAuth sign-in. An account linked by email has no password its owner knows.
        $request->session()->elevate();
        $request->session()->regenerate();
        SignedIn::mark($request, $user, 'sso');

        Log::info('Karelia SSO: '.LogText::clean((string) $user->email()).' signed in with single sign-on ('.$plan->how.').');

        return redirect()->intended(cp_route('index'));
    }

    public function metadata(Request $request)
    {
        $headers = ['Content-Type' => 'application/xml; charset=UTF-8', 'Cache-Control' => 'no-cache'];

        if ($request->has('download')) {
            $headers['Content-Disposition'] = 'attachment; filename="'.(parse_url(Urls::base(), PHP_URL_HOST) ?: 'statamic').'-sso-metadata.xml"';
        }

        return response(Toolkit::metadata(), 200, $headers);
    }

    private function testResult(Request $request, Assertion $assertion, Plan $plan)
    {
        $request->session()->flash(self::TEST_RESULT, [
            'ok' => true,
            'nameId' => $assertion->nameId,
            'nameIdFormat' => $assertion->nameIdFormat,
            'attributes' => collect($assertion->attributes)->map(fn ($values, $name) => [
                'name' => $name,
                'friendly' => collect($assertion->friendly)->search(fn ($v) => $v === $values) ?: null,
                'values' => array_values((array) $values),
            ])->values()->all(),
            'plan' => $plan->toArray(),
        ]);

        return redirect(cp_route('karelia-sso.index'));
    }

    private function failed(Request $request, SignInFailed $e, bool $test = false, bool $logged = false)
    {
        if (! $logged) {
            Log::warning('Karelia SSO: a sign-in was refused ('.$e->reason.'): '.LogText::clean($e->detail));
        }

        if ($test) {
            $request->session()->flash(self::TEST_RESULT, ['ok' => false, 'reason' => $e->reason, 'detail' => $e->detail]);

            return redirect(cp_route('karelia-sso.index'));
        }

        return response()
            ->view('statamic-sso::failed', [
                'heading' => __('You were not signed in'),
                'message' => $e->userMessage(),
                'retry' => Settings::ready() ? Urls::login() : null,
                'back' => cp_route('login'),
            ], 403)
            ->header('Cache-Control', 'no-store');
    }

    private static function stateKey(string $state): string
    {
        return 'karelia-sso:result:'.hash('sha256', $state);
    }
}
