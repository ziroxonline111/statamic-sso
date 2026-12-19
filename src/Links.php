<?php

namespace KareliaLabs\Sso;

use Illuminate\Support\Facades\File;
use JsonException;

/**
 * Which Statamic user each identity provider account belongs to, the way
 * Statamic's own OAuth sign-in keeps its links. An account is identified by
 * the provider's entity ID and the NameID it sends, stored only as a hash.
 * The file sits next to the key pair, out of git.
 *
 * A file that cannot be read, or does not hold links, is never taken to mean
 * "no links": that would let an existing account be matched by email again.
 * LinksUnavailable is thrown instead, and sign-ins are refused.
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
        return collect(self::read())->contains(fn ($link) => (string) $link['user'] === $userId);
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
        self::update(fn (array $links) => array_filter($links, fn ($link) => (string) $link['user'] !== $userId));
    }

    private static function read(): array
    {
        $path = self::path();

        if (! File::exists($path)) {
            return [];
        }

        $contents = @file_get_contents($path);

        if ($contents === false) {
            throw new LinksUnavailable("The links file {$path} could not be read.");
        }

        return self::decode($contents, $path);
    }

    private static function decode(string $contents, string $path): array
    {
        try {
            $links = json_decode($contents, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new LinksUnavailable("The links file {$path} is not valid JSON ({$e->getMessage()}). Restore it from a backup.");
        }

        if (! is_array($links)) {
            throw new LinksUnavailable("The links file {$path} does not hold links. Restore it from a backup.");
        }

        foreach ($links as $link) {
            if (! is_array($link) || ! isset($link['user']) || ! is_scalar($link['user'])) {
                throw new LinksUnavailable("The links file {$path} has an entry without a user. Restore it from a backup.");
            }
        }

        return $links;
    }

    /**
     * Read, change and write the file while holding a lock, so two sign-ins
     * never lose each other's links. The new file is written next to the old
     * one and then renamed over it, so nobody ever reads half a file.
     */
    private static function update(callable $change): void
    {
        File::ensureDirectoryExists(KeyPair::directory(), 0700);

        $path = self::path();
        $lock = @fopen($path.'.lock', 'c');

        if (! $lock || ! flock($lock, LOCK_EX)) {
            throw new LinksUnavailable("The links file {$path} could not be locked for writing.");
        }

        try {
            $links = $change(self::read());

            self::replace($path, json_encode($links, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)."\n");
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function replace(string $path, string $contents): void
    {
        $temp = $path.'.'.bin2hex(random_bytes(8)).'.tmp';
        $handle = @fopen($temp, 'x');

        if (! $handle) {
            throw new LinksUnavailable("The links file {$path} could not be written: {$temp} could not be created.");
        }

        try {
            @chmod($temp, 0600);
            $written = fwrite($handle, $contents) === strlen($contents) && fflush($handle);

            // Not every file system supports it; the rename keeps the old file whole either way.
            @fsync($handle);
        } finally {
            fclose($handle);
        }

        // On Windows, the rename fails for a moment while another request reads the file.
        for ($attempt = 1; ! ($written && @rename($temp, $path)); $attempt++) {
            if (! $written || $attempt === 10) {
                @unlink($temp);

                throw new LinksUnavailable("The links file {$path} could not be written.");
            }

            usleep(20000);
        }
    }
}
