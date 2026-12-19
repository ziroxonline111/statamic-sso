<?php

namespace KareliaLabs\Sso\Saml;

use RuntimeException;

/**
 * A sign-in that was refused. The reason is a short code for tests and the
 * test sign-in; the detail is for the site's log and administrators only.
 */
class SignInFailed extends RuntimeException
{
    public function __construct(public readonly string $reason, public readonly string $detail = '', public readonly ?string $requestId = null)
    {
        parent::__construct($detail !== '' ? $detail : $reason);
    }

    public function withRequest(?string $requestId): self
    {
        return new self($this->reason, $this->detail, $requestId);
    }

    /** What the person who tried to sign in is told. Never includes the detail. */
    public function userMessage(): string
    {
        return match ($this->reason) {
            'not_configured' => __('Single sign-on is not set up yet.'),
            'expired_state', 'session' => __('This sign-in was started in another browser, took too long or was already used. Please try again.'),
            'status' => __('Your identity provider did not sign you in.'),
            'no_email' => __('Your identity provider did not send an email address, so no account can be found for you.'),
            'transient' => __('Your identity provider sends a temporary NameID, which cannot identify you from one sign-in to the next. An administrator needs to change this in the identity provider.'),
            'exists' => __('An account with your email address already exists here, but it is not linked to single sign-on. Ask an administrator for help.'),
            'not_created' => __('You do not have an account here. Ask an administrator for help.'),
            'no_access' => __('Your account has no access to the Control Panel. Ask an administrator for help.'),
            'pro' => __('Single sign-on needs Statamic Pro.'),
            'links', 'not_saved' => __('Single sign-on cannot be used right now. Ask an administrator for help.'),
            default => __('The answer from your identity provider could not be verified, so you were not signed in. Please try again. If it keeps happening, ask an administrator to check the single sign-on settings.'),
        };
    }
}
