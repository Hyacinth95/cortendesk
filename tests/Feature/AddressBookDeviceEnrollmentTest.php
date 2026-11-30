<?php

use App\Models\AddressBook;
use App\Models\ApiToken;
use App\Models\Device;
use App\Models\User;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Hash;

beforeEach(function () {
    $this->identityDir = sys_get_temp_dir().'/cortendesk-enrollment-'.bin2hex(random_bytes(8));
    mkdir($this->identityDir, 0700);
    config(['cortendesk.embedded_server' => true, 'cortendesk.rustdesk_dir' => $this->identityDir]);
    $this->peerDb = new PDO('sqlite:'.$this->identityDir.'/db_v2.sqlite3');
    $this->peerDb->exec('create table peer (id text primary key, guid blob not null, pk blob not null)');
    $insert = $this->peerDb->prepare('insert into peer (id, guid, pk) values (?, ?, ?)');
    $this->deviceKeys = [];
    foreach (['100000001', '100000002'] as $id) {
        Device::create(['rustdesk_id' => $id, 'uuid' => 'device-'.$id, 'status' => Device::STATUS_PENDING]);
        $key = sodium_crypto_sign_keypair();
        $insert->bindValue(1, $id);
        $insert->bindValue(2, random_bytes(16), PDO::PARAM_LOB);
        $insert->bindValue(3, sodium_crypto_sign_publickey($key), PDO::PARAM_LOB);
        $insert->execute();
        $this->deviceKeys[$id] = sodium_crypto_sign_secretkey($key);
    }
    $this->operator = User::factory()->admin()->create();
    $this->owner = User::factory()->create(['password' => Hash::make('device-enrollment-test-password')]);
    $this->book = AddressBook::create(['name' => 'Enrollment', 'owner_user_id' => $this->owner->id, 'is_personal' => false]);
    $this->path = "/api/v1/address-books/{$this->book->id}";
    expect(Artisan::call('cortendesk:issue-device-enrollment', [
        'operator' => $this->operator->username, 'book' => $this->book->id, 'device' => '100000001',
    ]))->toBe(0);
    $this->headers = ['Authorization' => 'Bearer '.trim(Artisan::output())];
});

afterEach(function () {
    unset($this->peerDb);
    if (isset($this->identityDir)) {
        unlink($this->identityDir.'/db_v2.sqlite3');
        rmdir($this->identityDir);
    }
});

function signedEnrollment(string $nonce, int $book, string $note, string $secretKey, string $device = '100000001'): array
{
    $message = "cortendesk-device-enrollment-v1\n$nonce\n$book\n$device\n".hash('sha256', $note);

    return ['rustdesk_id' => $device, 'note' => $note, 'nonce' => $nonce,
        'signature' => base64_encode(sodium_crypto_sign_detached($message, $secretKey))];
}

it('binds both the issued identity and signature to the requested device and book', function () {
    $nonce = $this->postJson($this->path.'/enrollment-challenge', [], $this->headers)->assertOk()->json('data.nonce');
    $other = AddressBook::create(['name' => 'Other', 'owner_user_id' => $this->operator->id, 'is_personal' => false]);
    $path = $this->path.'/enrollment';
    $payload = signedEnrollment($nonce, $this->book->id, 'Front desk', $this->deviceKeys['100000001']);

    $this->postJson($path, signedEnrollment($nonce, $this->book->id, 'Front desk', $this->deviceKeys['100000002'], '100000002'), $this->headers)->assertForbidden();
    $this->postJson($path, signedEnrollment($nonce, $this->book->id, 'Front desk', $this->deviceKeys['100000002']), $this->headers)->assertForbidden();
    $this->postJson($path, array_replace($payload, ['note' => 'Altered note']), $this->headers)->assertForbidden();
    $this->postJson("/api/v1/address-books/{$other->id}/enrollment", $payload, $this->headers)->assertForbidden();
    $this->postJson($this->path.'/peers', $payload, $this->headers)->assertForbidden();
    $this->getJson($this->path.'/peers', $this->headers)->assertForbidden();
    $this->postJson($path, $payload, $this->headers)->assertCreated();

    $peers = '/api/ab/peers?ab='.$this->book->guid;
    $this->postJson($peers)->assertUnauthorized();
    $controllerToken = $this->postJson('/api/login', [
        'username' => $this->owner->username, 'password' => 'device-enrollment-test-password',
        'type' => 'account', 'deviceInfo' => ['id' => '100000003'],
    ])->assertOk()->json('access_token');
    $this->postJson($peers, [], ['Authorization' => 'Bearer '.$controllerToken])
        ->assertOk()->assertJsonPath('data.0.id', '100000001')->assertJsonPath('data.0.note', 'Front desk');

    expect($this->book->entries()->sole()->note)->toBe('Front desk')
        ->and(Device::where('rustdesk_id', '100000001')->sole()->status)->toBe(Device::STATUS_PENDING);
});

it('consumes the challenge once and confirms a fresh signed retry without overwriting the note', function () {
    $request = function (string $note): array {
        $nonce = $this->postJson($this->path.'/enrollment-challenge', [], $this->headers)->assertOk()->json('data.nonce');

        return signedEnrollment($nonce, $this->book->id, $note, $this->deviceKeys['100000001']);
    };
    $path = $this->path.'/enrollment';
    $payload = $request('Front desk');
    $id = $this->postJson($path, $payload, $this->headers)->assertCreated()->json('data.id');
    $this->postJson($path, $payload, $this->headers)->assertConflict();
    $this->postJson($path, $request('Front desk'), $this->headers)->assertOk()->assertJsonPath('data.id', $id);
    $this->postJson($path, $request('Different note'), $this->headers)->assertConflict();

    expect($this->book->entries()->sole()->note)->toBe('Front desk');
});

it('rejects expired and revoked credentials and an identity changed after issuance', function () {
    $path = $this->path.'/enrollment';
    $challenge = $this->path.'/enrollment-challenge';
    $nonce = $this->postJson($challenge, [], $this->headers)->assertOk()->json('data.nonce');
    $payload = signedEnrollment($nonce, $this->book->id, 'Front desk', $this->deviceKeys['100000001']);
    $this->travel(61)->seconds();
    $this->postJson($path, $payload, $this->headers)->assertConflict();
    $this->travelBack();

    $this->peerDb->prepare('update peer set pk = ? where id = ?')
        ->execute([random_bytes(32), '100000001']);
    $this->postJson($challenge, [], $this->headers)->assertForbidden();
    $this->travel(6)->minutes();
    $this->postJson($challenge, [], $this->headers)->assertUnauthorized();
    $this->travelBack();
    ApiToken::where('enrollment_device_id', '100000001')->sole()->delete();
    $this->postJson($challenge, [], $this->headers)->assertUnauthorized();

    expect($this->book->entries()->count())->toBe(0);
});
