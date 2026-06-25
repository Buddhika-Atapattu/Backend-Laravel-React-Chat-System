<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\RefreshSession;

// User registration
Route::post('/signup', [AuthController::class, 'store']);
// User login
Route::post('/login', [AuthController::class, 'login']);

// Middleware guard for auth token
Route::middleware('jwt.auth')->group(function () {
    // Token refresh
    Route::post('/token/refresh', [RefreshSession::class, 'refresh']);
    // User logout
    Route::post('/logout', [AuthController::class, 'logout']);
});