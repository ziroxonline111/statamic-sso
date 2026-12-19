<?php

namespace KareliaLabs\Sso;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use RuntimeException;

/**
 * This site's own key pair, which signs its sign-in requests. It is created
 * the first time it is needed and kept in storage/app/private/karelia-sso,
 * which Laravel keeps out of git. It is never part of the addon.
 */
class KeyPair
{
    public static function directory(): string
    {
        return storage_path('app/private/karelia-sso');
    }

    public static function keyPath(): string
    {
        return self::directory().'/sp.key';
    }

    public static function certificatePath(): string
    {
        return self::directory().'/sp.crt';
    }

    public static function exists(): bool
    {
        return File::exists(self::keyPath()) && File::exists(self::certificatePath());
    }

    public static function privateKey(): string
    {
        self::ensure();

        return File::get(self::keyPath());
    }

    public static function certificate(): string
    {
        self::ensure();

        return File::get(self::certificatePath());
    }

    public static function ensure(): void
    {
        if (self::exists()) {
            return;
        }

        try {
            Cache::lock('karelia-sso:key-pair', 20)->block(10, function () {
                if (! self::exists()) {
                    self::generate();
                }
            });
        } catch (\Illuminate\Contracts\Cache\LockTimeoutException) {
            if (! self::exists()) {
                self::generate();
            }
        }
    }

    private static function generate(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 3072, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);

        if (! $key) {
            throw new RuntimeException('Karelia SSO could not create a key pair: '.openssl_error_string());
        }

        // A minimal OpenSSL configuration, so the subject holds only what is set
        // here and not the sample defaults of the system configuration.
        $config = tempnam(sys_get_temp_dir(), 'karelia-sso');
        file_put_contents($config, "[req]\ndistinguished_name = dn\n[dn]\n");
        $options = ['config' => $config, 'digest_alg' => 'sha256'];

        try {
            $host = parse_url(Urls::base(), PHP_URL_HOST) ?: 'statamic';
            $csr = openssl_csr_new(['commonName' => $host, 'organizationName' => 'Statamic single sign-on'], $key, $options);
            $certificate = $csr ? openssl_csr_sign($csr, null, $key, 3650, $options, random_int(1, PHP_INT_MAX)) : false;

            if (! $certificate || ! openssl_pkey_export($key, $keyPem, null, $options) || ! openssl_x509_export($certificate, $certificatePem)) {
                throw new RuntimeException('Karelia SSO could not create a certificate: '.openssl_error_string());
            }
        } finally {
            @unlink($config);
        }

        File::ensureDirectoryExists(self::directory(), 0700);
        self::write(self::keyPath(), $keyPem, 0600);
        self::write(self::certificatePath(), $certificatePem, 0644);
    }

    private static function write(string $path, string $contents, int $mode): void
    {
        $temporary = $path.'.'.bin2hex(random_bytes(6)).'.tmp';
        File::put($temporary, $contents);
        @chmod($temporary, $mode);
        File::move($temporary, $path);
    }

    /** @return array{expires: int, fingerprint: string}|null */
    public static function info(): ?array
    {
        $body = Validation\Certificates::split(self::certificate())[0] ?? null;

        return $body ? Validation\Certificates::read($body) : null;
    }
}
