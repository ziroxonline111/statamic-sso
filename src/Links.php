<?php

namespace KareliaLabs\Sso;

use Illuminate\Support\Facades\File;

/**
 * Which Statamic user each identity provider account belongs to, the way
 * Statamic's own OAuth sign-in keeps its links. An account is identified by
 * the provider's entity ID and the NameID it sends, stored only as a hash.
 * The file sits next to the key pair, out of git.
 */
class Links
{
    public static function path(): string
    {
        return KeyPair::directory().'/links.json';
    }

    public static function key(string $idp, string $subject): string
    {
        return hash('sha256', $idp."\n".$subject);
    }

    public static function find(string $idp, string $subject): ?string
    {
        return self::read()[self::key($idp, $subject)]['user'] ?? null;
    }

    public static function isLinked(string $userId): bool
    {
        return collect(self::read())->contains(fn ($link) => (string) ($link['user'] ?? '') === $userId);
    }

    public static function count(): int
    {
        return count(self::read());
    }

    public static function link(string $idp, string $subject, string $userId, string $how): void
    {
        self::update(function (array $links) use ($idp, $subject, $userId, $how) {
            $links[self::key($idp, $subject)] = ['user' => $userId, 'how' => $how, 'at' => now()->toIso8601String()];

            return $links;
        });
    }

    public static function forgetUser(string $userId): void
    {
        self::update(fn (array $links) => array_filter($links, fn ($link) => (string) ($link['user'] ?? '') !== $userId));
    }

    private static function read(): array
    {
        if (! File::exists($path = self::path())) {
            return [];
        }

        return json_decode((string) File::get($path), true) ?: [];
    }

    private static function update(callable $change): void
    {
        File::ensureDirectoryExists(KeyPair::directory(), 0700);

        $handle = fopen(self::path(), 'c+');
        flock($handle, LOCK_EX);

        try {
            $contents = stream_get_contents($handle);
            $links = $change(json_decode($contents ?: '{}', true) ?: []);

            ftruncate($handle, 0);
            rewind($handle);
            fwrite($handle, json_encode($links, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n");
            fflush($handle);
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
