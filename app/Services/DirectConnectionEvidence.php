<?php

namespace App\Services;

class DirectConnectionEvidence
{
    private const REFERENCE = '~\A(cd1/(punch|punch-webrtc)/([0-9]{1,10})\.([0-9a-f]{64})\.[0-9a-f]{32})\.([0-9a-f]{64})\z~';

    public static function requestedPath(string $reference): ?string
    {
        return preg_match(self::REFERENCE, $reference, $parts) === 1 ? $parts[2] : null;
    }

    /**
     * hbbs binds the reference to the target's registered public key. The
     * controlled device signs the authorized connection with that key only
     * when its session is running over an IPv4 UDP/KCP stream.
     *
     * @return array{path: string, direct_evidence_id: string}|null
     */
    public static function verify(mixed $reference, mixed $signature, string $deviceId, int $connId, string $sessionId, string $peerId): ?array
    {
        if (! is_string($reference) || strlen($reference) > 192
            || ! is_string($signature) || strlen($signature) !== 88
            || $peerId === '' || preg_match('/\A[0-9]{1,20}\z/', $sessionId) !== 1
            || ! ServerLink::configured() || ! function_exists('sodium_crypto_sign_verify_detached')
            || preg_match(self::REFERENCE, $reference, $parts) !== 1) {
            return null;
        }

        [, $body, $path, $expiry, $publicKey, $mac] = $parts;
        if ((int) $expiry < now()->timestamp
            || ! hash_equals(hash_hmac('sha256', "$body\n$deviceId", ServerLink::secret()), $mac)) {
            return null;
        }

        $signature = base64_decode($signature, true);
        if ($signature === false || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return null;
        }

        $message = "cortendesk-direct-ipv4-udp-v1\n$reference\n$deviceId\n$connId\n$sessionId\n$peerId";
        if (! sodium_crypto_sign_verify_detached($signature, $message, hex2bin($publicKey))) {
            return null;
        }

        // Consume this reference once even if the authorized report is
        // replayed with a new HTTP nonce after the session closes.
        return ['path' => $path, 'direct_evidence_id' => hash('sha256', $reference)];
    }
}
