<?php

namespace App\Console\Commands;

use App\Models\AddressBook;
use App\Models\ApiToken;
use App\Models\ConsoleAudit;
use App\Models\Device;
use App\Models\User;
use App\Services\EmbeddedPeerIdentity;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use RuntimeException;

class IssueDeviceEnrollment extends Command
{
    protected $signature = 'cortendesk:issue-device-enrollment {operator : Console username} {book : Shared address book ID} {device : Verified RustDesk device ID}';

    protected $description = 'Issue a five-minute address book enrollment token for a verified embedded device';

    public function handle(EmbeddedPeerIdentity $identities): int
    {
        $operator = User::where('username', $this->argument('operator'))->first();
        $book = AddressBook::where('is_personal', false)->find($this->argument('book'));
        $deviceId = (string) $this->argument('device');
        if (! $operator?->is_active || ! $operator->consoleAllows('token', 'rw')
            || ! $operator->consoleAllows('address_book', 'rw') || ! $book
            || ! preg_match(EmbeddedPeerIdentity::ID_PATTERN, $deviceId)
            || ! Device::where('rustdesk_id', $deviceId)->exists()) {
            $this->error('An authorized operator, shared address book and registered device are required.');

            return self::FAILURE;
        }

        try {
            $identity = $identities->find($deviceId);
        } catch (RuntimeException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }
        if (! $identity) {
            $this->error('The embedded ID server has no public key for this device.');

            return self::FAILURE;
        }

        $plaintext = DB::transaction(function () use ($operator, $book, $deviceId, $identity) {
            [$token, $plaintext] = ApiToken::issue($operator, 'Device enrollment '.$deviceId, [], now()->addMinutes(5), [$book->id]);
            $token->forceFill([
                'enrollment_device_id' => $deviceId,
                'enrollment_peer_identity' => $identity['identity'],
            ])->save();
            ConsoleAudit::system('api-token.create', 'Issued enrollment for '.$deviceId.' as '.$operator->username, 'api_token', (string) $token->id);

            return $plaintext;
        });
        $this->line($plaintext);

        return self::SUCCESS;
    }
}
