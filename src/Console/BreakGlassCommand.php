<?php

namespace KareliaLabs\Sso\Console;

use Illuminate\Console\Command;
use KareliaLabs\Sso\BreakGlass;
use KareliaLabs\Sso\Settings;
use Statamic\Console\RunsInPlease;
use Statamic\Facades\User;

class BreakGlassCommand extends Command
{
    use RunsInPlease;

    protected $signature = 'sso:break-glass {email : The email address of a super admin who has a password}';

    protected $description = 'Create a one-time link that lets a super admin sign in with a password while single sign-on is enforced';

    public function handle(): int
    {
        $user = User::findByEmail(strtolower(trim($this->argument('email'))));

        if (! $user || ! $user->isSuper()) {
            $this->error('There is no super admin with that email address.');

            return self::FAILURE;
        }

        if (! $user->password()) {
            $this->error('This super admin has no password. Set one with php please make:user or under Users before you need it.');

            return self::FAILURE;
        }

        $url = BreakGlass::create($user);

        $this->line('Open this link within 15 minutes. It works once, in one browser, and unlocks the password form for '.$user->email().' only.');
        $this->newLine();
        $this->line($url);

        if (! Settings::enforced()) {
            $this->newLine();
            $this->comment('Single sign-on is not enforced at the moment, so the password form is open anyway.');
        }

        return self::SUCCESS;
    }
}
