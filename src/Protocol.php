<?php
declare(strict_types=1);

namespace TacLink;

final class Protocol
{
    public const PRIORITIES = ['LOW', 'NORMAL', 'HIGH', 'CRITICAL'];

    public function __construct(
        private readonly string $hmacSecret
    ) {
    }

    public function buildFrame(
        string $msgId,
        int $seqNo,
        string $senderId,
        string $priority,
        string $payload
    ): array {
        $normalizedPriority = strtoupper($priority);
        if (!in_array($normalizedPriority, self::PRIORITIES, true)) {
            $normalizedPriority = 'NORMAL';
        }

        $frame = [
            'msg_id' => $msgId,
            'seq_no' => $seqNo,
            'sender_id' => $senderId,
            'priority' => $normalizedPriority,
            'payload' => $payload,
            'timestamp' => time(),
        ];

        $frame['hmac'] = $this->signFrame($frame);

        return $frame;
    }

    public function signFrame(array $frame): string
    {
        $copy = $frame;
        unset($copy['hmac']);
        ksort($copy);

        return hash_hmac('sha256', json_encode($copy, JSON_THROW_ON_ERROR), $this->hmacSecret);
    }

    public function verifyHmac(array $frame): bool
    {
        if (!isset($frame['hmac']) || !is_string($frame['hmac'])) {
            return false;
        }

        $expected = $this->signFrame($frame);

        return hash_equals($expected, $frame['hmac']);
    }
}