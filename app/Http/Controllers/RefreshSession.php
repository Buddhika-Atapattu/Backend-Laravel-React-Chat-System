<?php

namespace App\Http\Controllers;

use App\Models\LoginSession;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;

class RefreshSession extends Controller
{
    public function refresh(Request $request)
    {
        try {
            $oldToken = $request->bearerToken();

            if (!$oldToken) {
                return response()->json([
                    "status" => "error",
                    "message" => "Token is required",
                ], 401);
            }

            $decoded = JWT::decode(
                $oldToken,
                new Key(config('jwt.secret'), 'HS256')
            );

            $session = LoginSession::where("token", $oldToken)
                ->where("user_id", $decoded->id)
                ->where("username", $decoded->username)
                ->where("is_active", true)
                ->first();

            if (!$session) {
                return response()->json([
                    "status" => "error",
                    "message" => "Session is invalid",
                ], 401);
            }

            if ($session->expireAt && now()->greaterThan($session->expireAt)) {
                $session->update([
                    "is_active" => false,
                    "logged_out_at" => now(),
                ]);

                return response()->json([
                    "status" => "error",
                    "message" => "Session expired",
                ], 401);
            }

            $now = time();
            $expire = time() + 3600;

            $payload = [
                "id" => $session->user_id,
                "username" => $session->username,
                "iat" => $now,
                "exp" => $expire,
            ];

            $token = JWT::encode(
                $payload,
                config("jwt.secret"),
                "HS256"
            );

            $session->update([
                "token" => $token,
                "old_token" => $oldToken,
                "ip_address" => $request->ip(),
                "user_agent" => $request->userAgent(),
                "payload" => json_encode($payload),
                "last_seen_at" => now(),
                "expireAt" => Carbon::createFromTimestamp($expire),
            ]);

            return response()->json([
                "status" => "success",
                "message" => "Successfully refreshed the token",
                "token" => $token,
            ], 200);

        } catch (\Throwable $e) {
            return response()->json([
                "status" => "error",
                "message" => "Invalid or expired token",
            ], 401);
        }
    }
}
