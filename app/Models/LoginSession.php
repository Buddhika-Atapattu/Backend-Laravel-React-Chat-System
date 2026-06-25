<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class LoginSession extends Model
{
    protected $fillable = [
        "user_id",
        "username",
        "token",
        "refresh_token",
        "ip_address",
        "user_agent",
        "is_active",
        "payload",
        "last_seen_at",
        "expireAt",
        "logged_out_at",
    ];
}
