<?php

namespace App\Http\Controllers\AdminApi;

use App\Models\AddressBook;
use App\Models\ApiToken;
use App\Models\ConsoleAudit;
use App\Models\Device;
use App\Services\EmbeddedPeerIdentity;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use RuntimeException;

class DeviceEnrollmentController extends AdminApiController
{
    public function __construct(private EmbeddedPeerIdentity $identities) {}

    public function challenge(Request $request): JsonResponse
    {
        $token = $this->token($request);
        $identity = $this->currentPublicKey($token);
        if ($identity instanceof JsonResponse) {
            return $identity;
        }

        $nonce = bin2hex(random_bytes(32));
        $expires = now()->addMinute();
        $updated = $this->activeToken($token)->update([
            'enrollment_nonce_hash' => hash('sha256', $nonce),
            'enrollment_nonce_expires_at' => $expires,
        ]);

        return $updated ? $this->ok(['nonce' => $nonce]) : $this->fail('Enrollment token is no longer valid.', 401);
    }

    public function store(Request $request, AddressBook $addressBook): JsonResponse
    {
        $data = $request->validate([
            'rustdesk_id' => ['required', 'string', 'regex:'.EmbeddedPeerIdentity::ID_PATTERN],
            'note' => ['required', 'string', 'max:300'],
            'nonce' => ['required', 'string', 'regex:/\A[0-9a-f]{64}\z/'],
            'signature' => ['required', 'string', 'size:88'],
        ]);
        $token = $this->token($request);
        if ($data['rustdesk_id'] !== $token->enrollment_device_id) {
            return $this->fail('This token is bound to a different device.', 403);
        }
        $key = $this->currentPublicKey($token);
        if ($key instanceof JsonResponse) {
            return $key;
        }

        $nonce = $data['nonce'];
        $note = $data['note'];
        $noteHash = hash('sha256', $note);
        $message = "cortendesk-device-enrollment-v1\n$nonce\n{$addressBook->id}\n{$token->enrollment_device_id}\n$noteHash";
        $signature = base64_decode($data['signature'], true);
        if ($signature === false || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || ! sodium_crypto_sign_verify_detached($signature, $message, $key)) {
            return $this->fail('Device signature is invalid.', 403);
        }

        return DB::transaction(function () use ($token, $nonce, $note, $addressBook) {
            $consumed = $this->activeToken($token)->where('enrollment_nonce_hash', hash('sha256', $nonce))
                ->where('enrollment_nonce_expires_at', '>', now())
                ->update(['enrollment_nonce_hash' => null, 'enrollment_nonce_expires_at' => null]);
            if (! $consumed) {
                return $this->fail('Challenge is expired, replaced or already used.', 409);
            }

            $peer = $addressBook->entries()->createOrFirst(['rustdesk_id' => $token->enrollment_device_id], ['note' => $note]);
            if (! $peer->wasRecentlyCreated) {
                return $peer->note === $note ? $this->ok(['id' => $peer->id])
                    : $this->fail('This device already has a different note.', 409);
            }

            ConsoleAudit::record('address-book.peer-add', 'Enrolled '.$peer->rustdesk_id.' in '.$addressBook->name, 'address_book', $addressBook->guid);

            return $this->created(['id' => $peer->id]);
        });
    }

    private function currentPublicKey(ApiToken $token): string|JsonResponse
    {
        try {
            $peer = $this->identities->find($token->enrollment_device_id);
        } catch (RuntimeException) {
            return $this->fail('Embedded device identity is unavailable.', 503);
        }

        if (! $peer || ! hash_equals((string) $token->enrollment_peer_identity, $peer['identity'])
            || ! Device::where('rustdesk_id', $token->enrollment_device_id)->exists()) {
            return $this->fail('Device registration no longer matches the token.', 403);
        }

        return $peer['public_key'];
    }

    private function activeToken(ApiToken $token): Builder
    {
        return ApiToken::whereKey($token->id)->where('is_active', true)->where('expires_at', '>', now());
    }
}
