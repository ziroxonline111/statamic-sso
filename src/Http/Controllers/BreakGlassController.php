<?php

namespace KareliaLabs\Sso\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use KareliaLabs\Sso\BreakGlass;

class BreakGlassController extends Controller
{
    public function __invoke(Request $request, string $token)
    {
        if (! BreakGlass::open($request, $token)) {
            return response()->view('statamic-sso::failed', [
                'heading' => __('This link does not work'),
                'message' => __('A break-glass link works once, for 15 minutes, and only for a super admin. Create a new one on the server with php please sso:break-glass.'),
                'retry' => null,
                'back' => cp_route('login'),
            ], 404)->header('Cache-Control', 'no-store');
        }

        return redirect(cp_route('login'));
    }
}
