<?php

namespace KareliaLabs\Sso\Validation;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;

/**
 * The identity provider's signing certificates: one or more X.509
 * certificates in PEM, or bare base64 as metadata carries them.
 */
class Certificates implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if ($value === null || trim((string) $value) === '') {
            return;
        }

        $certificates = self::split((string) $value);

        if (! $certificates) {
            $fail(__('Paste the certificate in PEM format, starting with -----BEGIN CERTIFICATE-----.'));

            return;
        }

        foreach ($certificates as $i => $certificate) {
            if (! self::read($certificate)) {
                $fail(__('Certificate :number cannot be read. Paste it again in PEM format.', ['number' => $i + 1]));

                return;
            }
        }
    }

    /** @return string[] Each certificate as one line of base64. */
    public static function split(string $text): array
    {
        $text = trim($text);

        if ($text === '') {
            return [];
        }

        if (str_contains($text, '-----BEGIN CERTIFICATE-----')) {
            preg_match_all('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $text, $matches);
            $bodies = $matches[1];
        } else {
            $bodies = preg_split('/\n\s*\n/', $text);
        }

        return collect($bodies)
            ->map(fn ($body) => preg_replace('/\s+/', '', $body))
            ->filter(fn ($body) => $body !== '' && preg_match('#^[A-Za-z0-9+/=]+$#', $body))
            ->unique()
            ->values()
            ->all();
    }

    public static function pem(string $body): string
    {
        return "-----BEGIN CERTIFICATE-----\n".chunk_split($body, 64, "\n")."-----END CERTIFICATE-----\n";
    }

    /** @return array{subject: string, expires: int, fingerprint: string}|null */
    public static function read(string $body): ?array
    {
        $certificate = @openssl_x509_read(self::pem($body));

        if (! $certificate) {
            return null;
        }

        $info = openssl_x509_parse($certificate) ?: [];

        return [
            'subject' => (string) ($info['subject']['CN'] ?? $info['name'] ?? ''),
            'expires' => (int) ($info['validTo_time_t'] ?? 0),
            'fingerprint' => implode(':', str_split(strtoupper(openssl_x509_fingerprint($certificate, 'sha256')), 2)),
        ];
    }
}
