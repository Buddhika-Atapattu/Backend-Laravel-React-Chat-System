<?php

namespace App\Events;

use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcast;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

class TokenRotation implements ShouldBroadcast
{
    use Dispatchable, SerializesModels;

    public function __construct(
        public string $username,
        public string $message = 'Token should be refreshed'
    ) {}

    public function broadcastOn(): PrivateChannel
    {
        return new PrivateChannel('user.' . $this->username);
    }

    public function broadcastAs(): string
    {
        return 'token.rotate';
    }
}
