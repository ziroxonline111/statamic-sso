<?php

use Illuminate\Support\Facades\Route;
use KareliaLabs\Sso\Http\Controllers\OverviewController;

Route::prefix('sso')->name('karelia-sso.')->group(function () {
    Route::get('/', [OverviewController::class, 'index'])->name('index');
    Route::post('import', [OverviewController::class, 'import'])->name('import');
});
