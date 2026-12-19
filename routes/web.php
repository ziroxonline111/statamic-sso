<?php

use Illuminate\Support\Facades\Route;
use KareliaLabs\Sso\Http\Controllers\BreakGlassController;
use KareliaLabs\Sso\Http\Controllers\SamlController;

Route::prefix('sso')->name('karelia-sso.')->group(function () {
    Route::get('login', [SamlController::class, 'login'])->middleware('throttle:30,1')->name('login');
    Route::get('metadata', [SamlController::class, 'metadata'])->name('metadata');

    // The identity provider posts here from another site: no session, no CSRF token.
    Route::post('acs', [SamlController::class, 'acs'])
        ->withoutMiddleware(config('statamic.routes.middleware', 'web'))
        ->middleware('throttle:60,1')
        ->name('acs');

    Route::get('acs', [SamlController::class, 'finish'])->middleware('throttle:60,1')->name('finish');
    Route::get('break-glass/{token}', BreakGlassController::class)->middleware('throttle:10,1')->name('break-glass');
});
