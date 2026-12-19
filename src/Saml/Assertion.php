<?php

namespace KareliaLabs\Sso\Saml;

/**
 * What a verified response says about the person: who they are at the
 * identity provider and the attributes it sent.
 */
class Assertion
{
    /**
     * @param  array<string, string[]>  $attributes  By attribute Name.
     * @param  array<string, string[]>  $friendly  By FriendlyName.
     */
    public function __construct(
        public readonly string $idp,
        public readonly string $requestId,
        public readonly string $nameId,
        public readonly ?string $nameIdFormat,
        public readonly array $attributes,
        public readonly array $friendly = [],
    ) {}

    /** @return string[] */
    public function values(?string $name): array
    {
        if ($name === null || $name === '') {
            return [];
        }

        $values = $this->attributes[$name] ?? $this->friendly[$name] ?? [];

        return array_values(array_filter(array_map(fn ($value) => trim((string) $value), (array) $values), fn ($value) => $value !== ''));
    }

    public function first(?string $name): ?string
    {
        return $this->values($name)[0] ?? null;
    }

    public function toArray(): array
    {
        return get_object_vars($this);
    }

    public static function fromArray(array $data): self
    {
        return new self($data['idp'], $data['requestId'], $data['nameId'], $data['nameIdFormat'], $data['attributes'], $data['friendly'] ?? []);
    }
}
