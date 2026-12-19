<?php

namespace KareliaLabs\Sso\Saml;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

/**
 * The sign-in requests this site sent. Each one is kept twice: on the server,
 * so a response can be matched to a request we really sent, and in the
 * session, so only the browser that started a sign-in can finish it.
 * Both are used once and expire after ten minutes.
 */
class Requests
{
    public const LIFETIME = 600;

    private const SESSION = 'karelia_sso.requests';

    public static function remember(Request $request, string $id, bool $test = false): void
    {
        Cache::put(self::key($id), ['at' => time()], self::LIFETIME);

        $pending = collect($request->session()->get(self::SESSION, []))
            ->filter(fn ($entry) => ($entry['at'] ?? 0) > time() - self::LIFETIME)
            ->put($id, ['at' => time(), 'test' => $test])
            ->sortByDesc('at')
            ->take(5)
            ->all();

        $request->session()->put(self::SESSION, $pending);
    }

    /** Server side: true once for a request this site sent in the last ten minutes. */
    public static function claim(string $id): bool
    {
        return (bool) Cache::pull(self::key($id));
    }

    /** Session side: the request if this browser started it, taken out of the session. */
    public static function take(Request $request, ?string $id): ?array
    {
        if (! $id) {
            return null;
        }

        $pending = $request->session()->get(self::SESSION, []);
        $entry = $pending[$id] ?? null;

        unset($pending[$id]);
        $request->session()->put(self::SESSION, $pending);

        if (! $entry || ($entry['at'] ?? 0) <= time() - self::LIFETIME) {
            return null;
        }

        return $entry;
    }

    private static function key(string $id): string
    {
        return 'karelia-sso:request:'.hash('sha256', $id);
    }
}
