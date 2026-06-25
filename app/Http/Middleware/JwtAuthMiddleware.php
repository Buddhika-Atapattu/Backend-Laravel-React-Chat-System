<?php

namespace App\Http\Middleware;


use App\Models\LoginSession;
use Closure;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class JwtAuthMiddleware
{
    /**
     * Handle an incoming request.
     *
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->bearerToken();

        if (!$token) {
            return response()->json([
                'status' => 'error',
                'message' => 'Authorization token is missing.',
            ], 401);
        }

        try {
            $payload = JWT::decode(
                $token,
                new Key(config('jwt.secret'), 'HS256')
            );

            if (!$payload) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Payload decode failed!',
                ], 404);
            }

            $session = LoginSession::where('token', $token)
                ->where('user_id', $payload->id)
                ->where('is_active', true)
                ->first();

            if (!$session) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Invalid login session.',
                ], 401);
            }

            if ($session->expireAt < now()) {

                $session->update([
                    'is_active' => false,
                    'logged_out_at' => now(),
                ]);

                return response()->json([
                    'status' => 'error',
                    'message' => 'Session expired.',
                ], 401);
            }

            $session->update([
                'last_seen_at' => now(),
            ]);

            $request->attributes->set('jwt', $payload);
            $request->attributes->set('loginSession', $session);

            return $next($request);

        } catch (\Exception $e) {
            return response()->json([
                'status' => 'error',
                'message' => $e->getMessage(),
            ], 500);
        }
    }
}