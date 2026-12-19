<?php

namespace KareliaLabs\Sso\Saml;

/**
 * Looks up the addresses of a host before this site connects to it, so the
 * metadata download can refuse link-local addresses, where cloud servers
 * answer with their own secrets. Bound in the container, so tests can answer
 * for hosts that do not exist.
 */
class Dns
{
    /** @return string[] The IPv4 and IPv6 addresses of a host name. */
    public function addresses(string $host): array
    {
        $addresses = gethostbynamel($host) ?: [];

        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
            if (isset($record['ipv6'])) {
                $addresses[] = $record['ipv6'];
            }
        }

        return array_values(array_unique($addresses));
    }

    /** 169.254.0.0/16 and fe80::/10, also as an IPv4-mapped IPv6 address. Anything unreadable counts too. */
    public static function isLinkLocal(string $address): bool
    {
        $packed = self::pack($address);

        if ($packed === null) {
            return true;
        }

        return strlen($packed) === 4
            ? ord($packed[0]) === 169 && ord($packed[1]) === 254
            : ord($packed[0]) === 0xFE && (ord($packed[1]) & 0xC0) === 0x80;
    }

    /** 127.0.0.0/8 and ::1, also as an IPv4-mapped IPv6 address. */
    public static function isLoopback(string $address): bool
    {
        $packed = self::pack($address);

        return $packed !== null && (strlen($packed) === 4 ? ord($packed[0]) === 127 : $packed === str_repeat("\0", 15)."\1");
    }

    /** The address in binary, with an IPv4-mapped IPv6 address as IPv4. Null if it is not an address. */
    private static function pack(string $address): ?string
    {
        $packed = @inet_pton(trim($address, '[]'));

        if ($packed === false) {
            return null;
        }

        return strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10)."\xff\xff") ? substr($packed, 12) : $packed;
    }
}
