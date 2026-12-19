<?php

namespace KareliaLabs\Sso;

/**
 * Text from outside the site, such as values from a sign-in response that
 * has not been verified, made safe for one line of the site's log. Without
 * control characters and line breaks it cannot pretend to be other entries.
 */
class LogText
{
    public static function clean(?string $text, int $limit = 1000): string
    {
        $text = mb_scrub((string) $text, 'UTF-8');
        $text = preg_replace('/[\p{Cc}\x{2028}\x{2029}]+/u', ' ', $text) ?? '';

        return mb_strlen($text) > $limit ? mb_substr($text, 0, $limit).'...' : $text;
    }
}
