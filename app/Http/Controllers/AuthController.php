<?php

namespace App\Http\Controllers;


use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use App\Models\LoginSession;
use Illuminate\Http\JsonResponse;

class AuthController extends Controller
{

    /**
     * Display a listing of the resource.
     */
    public function index()
    {
        //
    }


    /**
     * Show the form for creating a new resource.
     */
    public function create()
    {
        //
    }

    /**
     * Store a newly created resource in storage.
     */
    public function store(Request $request): JsonResponse
    {
        try {



            $request->merge([
                'name' => trim($request->name),
                'username' => trim($request->username),
                'email' => trim($request->email),
            ]);

            $validate = $request->validate([
                "name" => [
                    "required",
                    "string",
                    "regex:/^[a-zA-Z\s]{3,50}$/",
                    "min:3",
                    "max:50"
                ],
                'username' => [
                    'required',
                    'string',
                    'min:3',
                    'max:20',
                    'regex:/^[a-zA-Z0-9_]+$/',
                    'unique:users,username',
                ],
                "email" => [
                    "required",
                    "string",
                    "regex:/^[^\s@]+@[^\s@]+\.[^\s@]+$/",
                    "unique:users,email"
                ],
                'password' => [
                    'required',
                    'string',
                    'min:8',
                    Password::min(8)
                        ->mixedCase()
                        ->numbers()
                        ->symbols(),

                ],
                'confirmPassword' => [
                    'required',
                    'same:password',
                ],
                'image' => [
                    'nullable',
                    'image',
                    'mimes:jpg,jpeg,png',
                    'max:2048',
                ],
            ]);



            $email = trim($validate['email']);
            $username = trim($validate['username']);
            $password = trim($validate['password']);
            $confirmPassword = trim($validate['confirmPassword']);
            $imagePath = "";

            $isEmailExisted = User::where('email', $email)->first();
            if ($isEmailExisted) {
                return response()->json([
                    'status' => 'failed',
                    'message' => 'Email is already existed!',
                ], 400);
            }


            $isUsernameExisted = User::where('username', $username)->first();
            if ($isUsernameExisted) {
                return response()->json([
                    'status' => 'failed',
                    'message' => 'Username already existed!',
                ], 400);
            }

            if ($password != $confirmPassword) {
                return response()->json([
                    'status' => 'failed',
                    'message' => 'Password cannot confirm!',
                ], 400);
            }

            if ($request->hasFile('image')) {
                $image = $request->file('image');
                $extension = $image->getClientOriginalExtension();
                $filename = uniqid() . '_' . time() . '.' . $extension;
                $imagePath = $request->file('image')->storeAs('users', $filename, 'public');
            }


            $user = User::create([
                'name' => $validate['name'],
                'username' => $validate['username'],
                'email' => $validate['email'],
                'password' => Hash::make($validate['password']),
                'image' => $imagePath,

            ]);


            return response()->json([
                'status' => 'success',
                'message' => 'User created!',
                'data' => $user,
            ], 201);
        } catch (\Exception $e) {
            $error = $e->getMessage();
            return response()->json([
                'status' => 'failed',
                'message' => $error,
            ], 500);
        }
    }

    public function login(Request $request): JsonResponse
    {
        try {

            $ip = $request->ip();

            $validator = $request->validate([
                'username' => [
                    'required',
                    'string',
                    'min:3',
                    'max:20',
                    'regex:/^[a-zA-Z0-9_]+$/',
                    'exists:users,username',
                ],
                'password' => [
                    'required',
                    'string',
                ],
            ]);

            $user = User::where('username', $validator['username'])->first();

            if (!$user || !Hash::check($validator['password'], $user->password)) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Invalid username or password',
                ], 401);
            }

            $now = time();
            $expire = time() + 3600;


            $payload = [
                'id' => $user->id,
                'username' => $user->username,
                'iat' => $now,
                'exp' => $expire,
            ];

            $token = $this->generateJWT($payload);

            if (!$token) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Failed to generate token',
                ], 503);
            }


            $startSession = LoginSession::create([
                "user_id" => $user->id,
                "username" => $user->username,
                "token" => $token,
                "old_token" => null,
                "ip_address" => $ip,
                "user_agent" => null,
                "is_active" => true,
                "payload" => json_encode($payload),
                "last_seen_at" => now(),
                "expireAt" => Carbon::createFromTimestamp($expire),
                "logged_out_at" => null,
            ]);


            if (!$startSession) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Failed to open session!',
                ], 500);
            }

            return response()->json([
                'status' => 'success',
                'message' => 'Login successful',
                'token' => $token,
                'session' => $startSession,
                'user' => $user,
            ], 200);
        } catch (\Exception $e) {
            return response()->json([
                'status' => 'error',
                'message' => $e->getMessage(),
            ], 500);
        }
    }

    private function generateJWT(array $payload): string
    {
        $secret = config('jwt.secret');

        $token = JWT::encode(
            $payload,
            $secret,
            'HS256'
        );

        return $token;
    }

    public function logout(Request $request): JsonResponse
    {
        try {
            $token = $request->bearerToken();
            $secret = config('jwt.secret');
            $payload = JWT::decode(
                $token,
                new Key($secret, 'HS256')
            );


            if (!$payload) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Invalid token',
                ], 404);
            }

            $userId = $payload->id;
            $username = $payload->username;

            $session = LoginSession::where('user_id', $userId)
                ->where('username', $username)
                ->where('token', $token)
                ->first();

            if (!$session) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Failed to find login session',
                ], 404);
            }

            $session->delete();

            return response()->json([
                'status' => 'success',
                'message' => 'Successfully logout',
            ], 200);
        } catch (\Exception $e) {
            $error = $e->getMessage();
            return response()->json([
                'status' => 'error',
                'message' => $error,
            ], 500);
        }
    }

    /**
     * Display the specified resource.
     */
    public function show(User $user)
    {
        //
    }

    /**
     * Show the form for editing the specified resource.
     */
    public function edit(User $user)
    {
        //
    }

    /**
     * Update the specified resource in storage.
     */
    public function update(Request $request, User $user)
    {
        //
    }

    /**
     * Remove the specified resource from storage.
     */
    public function destroy(User $user)
    {
        //
    }
}
