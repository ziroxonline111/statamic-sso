<?php

namespace KareliaLabs\Sso;

use RuntimeException;

/**
 * The links file could not be read or written. Sign-ins are refused until it
 * is fixed: guessing that there are no links could match the wrong account.
 */
class LinksUnavailable extends RuntimeException
{
}
