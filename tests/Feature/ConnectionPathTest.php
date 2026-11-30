<?php

use App\Livewire\ConnectionLog;
use App\Models\AuditConnection;
use App\Models\RelaySession;
use App\Models\User;
use App\Services\ConnectionPath;
use Illuminate\Testing\TestResponse;
use Livewire\Livewire;

/*
 * How each connection got through (issue #130): hbbs's tag, echoed by the
 * device in its connection audit, and the sessions hbbr reports it carried.
 *
 * A punch tag is only the attempt the controller started. The relay is the
 * only proof of a relayed session, and a controlled-side close may be
 * missing or late. These tests exercise the real audit and hbbr HTTP
 * endpoints, including the exact 65 s / 759861 B pilot scenario and the
 * losing 2 s / 117 B parallel attempt.
 */

const PATH_SECRET = 'path-test-secret';

beforeEach(function () {
    config(['cortendesk.server_secret' => PATH_SECRET]);
    $this->travelTo(now()->startOfMinute());
});

function relayReport(array $session): TestResponse
{
    return test()->postJson('/api/server/relay-sessions', ['sessions' => [$session + [
        'uuid' => 'r-1', 'id' => '111111111', 'conn_type' => 0,
        'controller_ip' => '203.0.113.5', 'device_ip' => '198.51.100.7',
        'started_at' => now()->timestamp,
    ]]], ['Authorization' => 'Bearer '.PATH_SECRET]);
}

function connNew(int $connId, ?string $tag = null, string $id = '111111111'): void
{
    test()->postJson('/api/audit/conn', array_filter([
        'action' => 'new', 'ip' => '203.0.113.5', 'id' => $id, 'uuid' => 'u',
        'conn_id' => $connId, 'session_id' => 0, 'conn_audit_ref' => $tag,
    ], fn ($v) => $v !== null))->assertOk();
}

function connAuthorized(int $connId, int $type = 0, string $id = '111111111', string $peer = '222222222'): void
{
    test()->postJson('/api/audit/conn', [
        'peer' => [$peer, 'Front Desk'], 'type' => $type,
        'id' => $id, 'uuid' => 'u', 'conn_id' => $connId, 'session_id' => 77,
    ])->assertOk();
}

function signedDirectReport(int $connId, ?int $expiry = null, string $secret = PATH_SECRET): array
{
    $id = '111111111';
    $peer = '222222222';
    $sessionId = '18446744073709551615';
    $key = sodium_crypto_sign_keypair();
    $publicKey = bin2hex(sodium_crypto_sign_publickey($key));
    $nonce = bin2hex(random_bytes(16));
    $expiry ??= now()->timestamp + 600;
    $body = "cd1/punch/$expiry.$publicKey.$nonce";
    $reference = $body.'.'.hash_hmac('sha256', "$body\n$id", $secret);
    $message = "cortendesk-direct-ipv4-udp-v1\n$reference\n$id\n$connId\n$sessionId\n$peer";
    $signature = sodium_crypto_sign_detached($message, sodium_crypto_sign_secretkey($key));

    return [
        'id' => $id, 'conn_id' => $connId, 'session_id' => $sessionId,
        'type' => 0, 'peer' => [$peer, 'Front Desk'],
        'direct_audit_ref' => $reference, 'direct_audit_signature' => base64_encode($signature),
    ];
}

function connClose(int $connId, string $id = '111111111'): void
{
    test()->postJson('/api/audit/conn', [
        'action' => 'close', 'id' => $id, 'uuid' => 'u', 'conn_id' => $connId, 'session_id' => 77,
    ])->assertOk();
}

function connRow(int $connId, string $id = '111111111'): AuditConnection
{
    return AuditConnection::where('rustdesk_id', $id)->where('conn_id', $connId)->sole();
}

function relayFor(string $uuid): RelaySession
{
    return RelaySession::where('uuid', $uuid)->sole();
}

it('only takes relay reports with the server secret', function () {
    test()->postJson('/api/server/relay-sessions', ['sessions' => []])->assertUnauthorized();
    test()->postJson('/api/server/relay-sessions', ['sessions' => []], ['Authorization' => 'Bearer wrong'])->assertUnauthorized();

    expect(RelaySession::count())->toBe(0);
});

it('stores relay sessions by uuid, in the console session types', function () {
    relayReport(['conn_type' => 5])->assertOk()->assertJson(['stored' => 1]);
    relayReport(['conn_type' => 5, 'ended_at' => now()->addMinutes(3)->timestamp, 'bytes' => 5000])->assertOk();
    // A late copy of the open does not reopen it.
    relayReport(['conn_type' => 5])->assertOk();

    $relay = RelaySession::sole();
    expect($relay->rustdesk_id)->toBe('111111111')
        ->and($relay->conn_type)->toBe(4)
        ->and($relay->controller_ip)->toBe('203.0.113.5')
        ->and($relay->bytes)->toBe(5000)
        ->and($relay->ended_at)->not->toBeNull()
        ->and($relay->ended_at->lte(now()))->toBeTrue('a clock ahead is clamped to now');
});

it('keeps the path hbbs tagged the connection with, without inventing direct', function () {
    connNew(1, 'cd1/punch-webrtc');
    connNew(2, 'cd1/lan');
    connNew(3, 'something-else');
    connNew(4);
    connNew(5, 'cd1/relay');

    expect(connRow(1)->path)->toBe('punch-webrtc')
        ->and(connRow(1)->transport())->toBe('unknown')
        ->and(connRow(2)->transport())->toBe('lan')
        ->and(connRow(3)->path)->toBeNull()
        ->and(connRow(3)->transport())->toBe('unknown')
        ->and(connRow(4)->transport())->toBe('unknown')
        // An explicit relay tag is visible on the row as requested, but it is
        // not confirmation: transport, filters, CSV and overview say unknown.
        ->and(connRow(5)->transport())->toBe('unknown')
        ->and(connRow(5)->relayConfirmed())->toBeFalse();
});

it('projects verified UDP as direct while linking a concurrent relay to its own session', function () {
    $direct = signedDirectReport(1);
    connNew(1, $direct['direct_audit_ref']);
    connNew(2, 'cd1/punch');
    connAuthorized(2);
    $this->postJson('/api/audit/conn', $direct)->assertOk();

    $start = now();
    $this->travel(65)->seconds();
    relayReport(['started_at' => $start->timestamp, 'ended_at' => now()->timestamp, 'bytes' => 759861])->assertOk();
    connClose(1);
    connClose(2);

    expect(connRow(1)->transport())->toBe('direct')
        ->and(connRow(1)->path)->toBe('punch')
        ->and(connRow(1)->relay_session_id)->toBeNull()
        ->and(connRow(2)->transport())->toBe('relay');

    $admin = User::factory()->admin()->create();
    $log = Livewire::actingAs($admin)->test(ConnectionLog::class)->set('path', 'direct');
    expect($log->viewData('connections')->pluck('conn_id')->all())->toBe([1]);
    $export = $log->call('export')->assertFileDownloaded('connection-log.csv');
    expect(base64_decode($export->effects['download']['content']))->toContain(',direct,')->not->toContain(',relay,');
    $this->actingAs($admin)->get('/?range=14')->assertOk()->assertSee(e(route('logs.connections', [
        'path' => 'direct', 'dateFrom' => now()->subDays(13)->toDateString(),
    ])), false);
});

it('requires an authentic fresh report bound to this connection and consumes its reference once', function () {
    $direct = signedDirectReport(1);
    connNew(1, $direct['direct_audit_ref']);

    $this->postJson('/api/audit/conn', array_replace($direct, ['direct_audit_signature' => base64_encode(random_bytes(64))]))->assertOk();
    expect(connRow(1)->transport())->toBe('unknown');

    $this->postJson('/api/audit/conn', signedDirectReport(1, secret: 'untrusted-issuer'))->assertOk();
    expect(connRow(1)->transport())->toBe('unknown');

    $this->postJson('/api/audit/conn', array_replace($direct, ['session_id' => '78']))->assertOk();
    expect(connRow(1)->transport())->toBe('unknown');

    $this->postJson('/api/audit/conn', signedDirectReport(1, now()->timestamp - 1))->assertOk();
    expect(connRow(1)->transport())->toBe('unknown');

    $this->postJson('/api/audit/conn', $direct)->assertOk();
    $this->postJson('/api/audit/conn', array_replace($direct, ['peer' => ['333333333', 'Other']]))->assertOk();
    expect(connRow(1)->from_peer)->toBe('222222222');

    connClose(1);
    $this->postJson('/api/audit/conn', $direct + ['nonce' => 'retry-after-close'])->assertOk();
    expect(connRow(1)->transport())->toBe('direct');
});

it('labels a relay tag as requested and keeps it out of confirmed stats', function () {
    connNew(1, 'cd1/relay');
    connAuthorized(1);

    $admin = User::factory()->admin()->create();
    $log = Livewire::actingAs($admin)->test(ConnectionLog::class)
        ->assertSee(__('logs.path_relay_requested'))
        ->assertSee(__('logs.path_relay_requested_hint'));

    expect(connRow(1)->transport())->toBe('unknown')
        ->and(connRow(1)->relayConfirmed())->toBeFalse();

    // Filters and CSV use the confirmed outcome, not the requested tag.
    $log->set('path', 'relay');
    expect($log->viewData('connections')->total())->toBe(0);
    $log->set('path', 'unknown');
    expect($log->viewData('connections')->total())->toBe(1);

    $export = $log->call('export')->assertFileDownloaded('connection-log.csv');
    $csv = base64_decode($export->effects['download']['content']);
    expect($csv)->toContain(',Path,')->toContain(',unknown,')->not->toContain(',relay,');

    // The overview counts it unknown, and links to that filter.
    $from = now()->subDays(13)->toDateString();
    $this->actingAs($admin)->get('/?range=14')->assertOk()
        ->assertSee(e(route('logs.connections', ['path' => 'unknown', 'dateFrom' => $from])), false)
        ->assertDontSee(e(route('logs.connections', ['path' => 'relay', 'dateFrom' => $from])), false);
});

it('does not confirm a stale pre-P0 weak relay link without new evidence', function () {
    // Old rows have a relay_session_id but no relay_confirmed_at. The old
    // same-close rule could have attached a 2 s / 117 B losing handshake.
    $row = AuditConnection::create([
        'action' => 'close', 'conn_id' => 1, 'rustdesk_id' => '111111111',
        'from_peer' => '222222222', 'conn_type' => 0, 'path' => 'punch',
        'closed_at' => now()->addSeconds(8),
    ]);
    $relay = RelaySession::forceCreate([
        'uuid' => 'stale', 'rustdesk_id' => '111111111', 'conn_type' => 0,
        'started_at' => now(), 'ended_at' => now()->addSeconds(2), 'bytes' => 117,
    ]);
    $row->forceFill(['relay_session_id' => $relay->id])->saveQuietly();

    expect($row->fresh()->relayConfirmed())->toBeFalse()
        ->and($row->fresh()->transport())->toBe('unknown')
        ->and(AuditConnection::whereTransport(AuditConnection::query(), 'relay')->count())->toBe(0)
        ->and(AuditConnection::whereTransport(AuditConnection::query(), 'unknown')->count())->toBe(1);
});

it('keeps an open relay provisional instead of showing it as carried', function () {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    relayReport(['uuid' => 'open', 'started_at' => $start->timestamp]);

    // Linked for the linker, but it can still lose the race.
    expect(connRow(1)->relay_session_id)->not->toBeNull()
        ->and(connRow(1)->relayConfirmed())->toBeFalse()
        ->and(connRow(1)->transport())->toBe('unknown');

    $admin = User::factory()->admin()->create();
    $log = Livewire::actingAs($admin)->test(ConnectionLog::class);
    $log->assertSee(__('logs.path_unknown_hint'))->assertDontSee(__('logs.path_direct_hint'));
    expect($log->viewData('connections')->pluck('conn_id')->all())->toBe([1]);
    $log->set('path', 'relay');
    expect($log->viewData('connections')->pluck('conn_id')->all())->toBe([]);
    $log->set('path', 'unknown');
    expect($log->viewData('connections')->pluck('conn_id')->all())->toBe([1]);
});

it('retains the 65s/759861B relay when the controlled close never arrives', function (string $order) {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1);

    if ($order === 'losing-completes-first') {
        // The losing candidate is entirely reported before the winner's open.
        relayReport(['uuid' => 'lose', 'started_at' => $start->timestamp]);
        $this->travelTo($start->copy()->addSeconds(2));
        relayReport(['uuid' => 'lose', 'ended_at' => now()->timestamp, 'bytes' => 117]);

        relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);
        $this->travelTo($start->copy()->addSeconds(65));
        relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);
    } else {
        relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);
        relayReport(['uuid' => 'lose', 'started_at' => $start->timestamp]);

        if ($order === 'losing-ends-first') {
            $this->travelTo($start->copy()->addSeconds(2));
            relayReport(['uuid' => 'lose', 'ended_at' => now()->timestamp, 'bytes' => 117]);
            $this->travelTo($start->copy()->addSeconds(65));
            relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);
        } else {
            $this->travelTo($start->copy()->addSeconds(65));
            relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);
            // The losing end arrives last, as an old duplicate.
            relayReport(['uuid' => 'lose', 'ended_at' => $start->copy()->addSeconds(2)->timestamp, 'bytes' => 117]);
        }
    }

    $win = relayFor('win');
    $lose = relayFor('lose');

    expect(connRow(1)->relay_session_id)->toBe($win->id)
        ->and(connRow(1)->relayConfirmed())->toBeTrue()
        ->and(connRow(1)->transport())->toBe('relay')
        ->and(connRow(1)->closed_at)->toBeNull('hbbr end must not forge the endpoint close')
        ->and($win->bytes)->toBe(759_861)
        ->and($lose->bytes)->toBe(117)
        ->and(AuditConnection::where('relay_session_id', $lose->id)->exists())->toBeFalse();
})->with(['losing-ends-first', 'winning-ends-first', 'losing-completes-first']);

it('keeps a 65s/759861B relay when the controlled close arrives minutes late', function () {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);

    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);

    $this->travelTo($start->copy()->addMinutes(10));
    connClose(1);

    expect(connRow(1)->relay_session_id)->toBe(relayFor('win')->id)
        ->and(connRow(1)->relayConfirmed())->toBeTrue()
        ->and(connRow(1)->transport())->toBe('relay');
});

it('keeps the relay when the device closes before the relay reports the end', function () {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);

    $this->travelTo($start->copy()->addSeconds(60));
    connClose(1);
    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 400_000]);

    expect(connRow(1)->relay_session_id)->toBe(relayFor('win')->id)
        ->and(connRow(1)->relayConfirmed())->toBeTrue()
        ->and(connRow(1)->transport())->toBe('relay');
});

it('does not promote a 2s/117B relay that merely ends near a real close', function (string $tag) {
    $start = now();
    connNew(1, $tag);
    connAuthorized(1);
    relayReport(['uuid' => 'lose', 'started_at' => $start->timestamp]);

    $this->travelTo($start->copy()->addSeconds(2));
    relayReport(['uuid' => 'lose', 'ended_at' => now()->timestamp, 'bytes' => 117]);

    // The authorised row closes six seconds later, inside END_SLACK_SECONDS.
    $this->travelTo($start->copy()->addSeconds(8));
    connClose(1);

    $lose = relayFor('lose');

    expect(connRow(1)->relay_session_id)->toBeNull()
        ->and(connRow(1)->relayConfirmed())->toBeFalse()
        ->and(connRow(1)->transport())->toBe('unknown')
        ->and(AuditConnection::where('relay_session_id', $lose->id)->exists())->toBeFalse();
})->with(['cd1/punch', 'cd1/relay']);

it('does not let a relay that outlives a short row claim it', function () {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    relayReport(['uuid' => 'late', 'started_at' => $start->timestamp]);

    $this->travelTo($start->copy()->addSeconds(8));
    connClose(1);

    // The same relay lives for 65 seconds and ends well after that close.
    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'late', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);

    expect(connRow(1)->relay_session_id)->toBeNull()
        ->and(connRow(1)->transport())->toBe('unknown');
});

it('does not count a relay attempt that lost the race to a direct one', function () {
    // The direct attempt logs in; the relay attempt is its own connection.
    connNew(1, 'cd1/punch');
    connNew(2, 'cd1/punch');
    relayReport([]);
    connAuthorized(1);

    $this->travel(3)->seconds();
    connClose(2);
    relayReport(['ended_at' => now()->timestamp, 'bytes' => 2_000]);

    $this->travel(20)->minutes();
    connClose(1);

    // No authoritative direct outcome exists in this API, so it is unknown,
    // not direct. The 3 s / 2000 B relay is not a carried session.
    expect(connRow(1)->transport())->toBe('unknown')
        ->and(connRow(1)->relay_session_id)->toBeNull();
});

it('counts a relay that carried real traffic even when the close came late', function () {
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    relayReport([]);

    $this->travel(10)->minutes();
    relayReport(['ended_at' => now()->timestamp, 'bytes' => 50_000_000]);
    // The device never said; the heartbeat sweep closes it much later.
    $this->travel(10)->minutes();
    connRow(1)->update(['action' => 'close', 'closed_at' => now()]);
    ConnectionPath::refresh(connRow(1));

    expect(connRow(1)->transport())->toBe('relay')
        ->and(connRow(1)->relayConfirmed())->toBeTrue();
});

it('does not match a relay session of another kind or another device', function () {
    connNew(1, 'cd1/punch');
    connAuthorized(1, 0);
    relayReport(['conn_type' => 1]);
    relayReport(['uuid' => 'r-2', 'id' => '999999999']);

    expect(connRow(1)->relay_session_id)->toBeNull()
        ->and(connRow(1)->transport())->toBe('unknown');
});

it('leaves a relay unknown when two authorised rows are equally plausible', function () {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1, 0, '111111111', '222222222');
    connNew(2, 'cd1/punch');
    connAuthorized(2, 0, '111111111', '333333333');

    relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);
    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);

    expect(connRow(1)->relay_session_id)->toBeNull()
        ->and(connRow(2)->relay_session_id)->toBeNull()
        ->and(connRow(1)->transport())->toBe('unknown')
        ->and(connRow(2)->transport())->toBe('unknown');
});

it('is idempotent when the relay end and the audit close are replayed', function () {
    $start = now();
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);

    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);

    $this->travelTo($start->copy()->addSeconds(70));
    connClose(1);

    // A duplicated old end and a late copy of the open must not move it.
    relayReport(['uuid' => 'win', 'ended_at' => $start->copy()->addSeconds(65)->timestamp, 'bytes' => 759_861]);
    relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);
    connClose(1);

    $relay = relayFor('win');

    expect($relay->ended_at->timestamp)->toBe($start->copy()->addSeconds(65)->timestamp)
        ->and($relay->bytes)->toBe(759_861)
        ->and(connRow(1)->relay_session_id)->toBe($relay->id)
        ->and(connRow(1)->relayConfirmed())->toBeTrue()
        ->and(connRow(1)->transport())->toBe('relay');
});

it('filters and exports the connection log by the confirmed path only', function () {
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    connNew(2, 'cd1/lan');
    connAuthorized(2);
    connNew(3);
    connAuthorized(3);
    connNew(4, 'cd1/punch');
    connAuthorized(4);
    connNew(5, 'cd1/punch'); // never logged in

    // Conns 1-3 logged in first and match too; keep the relay on 4 only.
    foreach ([1, 2, 3] as $id) {
        connRow($id)->forceFill(['created_at' => now()->subMinutes(5)])->save();
    }

    $start = now();
    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'r-4', 'started_at' => $start->timestamp, 'ended_at' => now()->timestamp, 'bytes' => 759_861]);

    $admin = User::factory()->admin()->create();
    $log = Livewire::actingAs($admin)->test(ConnectionLog::class);

    $ids = fn () => $log->viewData('connections')->pluck('conn_id')->sort()->values()->all();
    expect($ids())->toBe([1, 2, 3, 4, 5]);
    $log->set('path', 'relay');
    expect($ids())->toBe([4]);
    $log->set('path', 'direct');
    expect($ids())->toBe([]);
    $log->set('path', 'lan');
    expect($ids())->toBe([2]);
    $log->set('path', 'unknown');
    expect($ids())->toBe([1, 3]);

    // The direct filter is available before any device reports a verified outcome.
    $log->assertSee('value="direct"', false);
    $old = Livewire::actingAs($admin)->withQueryParams(['path' => 'direct'])->test(ConnectionLog::class);
    expect($old->viewData('connections')->total())->toBe(0);

    $log->set('path', '')->assertSee(__('logs.path_relay'))->assertSee(__('logs.path_lan'));

    $export = $log->call('export')->assertFileDownloaded('connection-log.csv');
    $csv = base64_decode($export->effects['download']['content']);
    expect($csv)->toContain(',Path,')->toContain(',relay,')->toContain(',unknown,')
        ->not->toContain(',direct,');
});

it('counts confirmed relay, LAN and unknown separately on the dashboard', function () {
    $start = now();
    connNew(1, 'cd1/lan');
    connAuthorized(1);
    connNew(2, 'cd1/punch');
    connAuthorized(2);
    connNew(3, 'cd1/relay');
    connAuthorized(3);

    // Keep the relay's candidate set to row 2; rows 1 and 3 are older, and
    // row 3's relay tag has no hbbr confirmation.
    foreach ([1, 3] as $id) {
        connRow($id)->forceFill(['created_at' => $start->copy()->subMinutes(5)])->saveQuietly();
    }

    relayReport(['uuid' => 'win', 'started_at' => $start->timestamp]);
    $this->travelTo($start->copy()->addSeconds(65));
    relayReport(['uuid' => 'win', 'ended_at' => now()->timestamp, 'bytes' => 759_861]);

    expect(connRow(1)->transport())->toBe('lan')
        ->and(connRow(2)->transport())->toBe('relay')
        ->and(connRow(3)->transport())->toBe('unknown');

    $from = now()->subDays(13)->toDateString();
    $admin = User::factory()->admin()->create();
    $this->actingAs($admin)->get('/?range=14')->assertOk()
        ->assertSee(e(route('logs.connections', ['path' => 'relay', 'dateFrom' => $from])), false)
        ->assertSee(e(route('logs.connections', ['path' => 'lan', 'dateFrom' => $from])), false)
        ->assertSee(e(route('logs.connections', ['path' => 'unknown', 'dateFrom' => $from])), false);
});

it('shows unknown on the dashboard when every completed transport is unknown', function () {
    $admin = User::factory()->admin()->create();

    $this->actingAs($admin)->get('/')->assertOk()->assertDontSee(__('overview.how_sessions_connected'));

    connNew(1, 'cd1/punch');
    connAuthorized(1);

    $from = now()->subDays(13)->toDateString();
    $this->actingAs($admin)->get('/?range=14')->assertOk()
        ->assertSee(__('overview.how_sessions_connected'))
        ->assertSee(__('logs.path_unknown'))
        ->assertSee(e(route('logs.connections', ['path' => 'unknown', 'dateFrom' => $from])), false);
});

it('opens the log with the same rows the dashboard counts (issue #169)', function () {
    connNew(1, 'cd1/punch');
    connAuthorized(1);
    connNew(2, 'cd1/punch');
    connAuthorized(2, 1); // a file transfer
    connNew(3, 'cd1/punch'); // never logged in
    connNew(4, 'cd1/punch');
    connAuthorized(4);
    connRow(4)->forceFill(['created_at' => now()->subDays(20)])->save(); // before the 14 days

    $admin = User::factory()->admin()->create();
    $from = now()->subDays(13)->toDateString();
    $this->actingAs($admin)->get('/?range=14')->assertOk()
        ->assertSee(e(route('logs.connections', ['path' => 'unknown', 'dateFrom' => $from])), false);

    $log = Livewire::actingAs($admin)->withQueryParams(['path' => 'unknown', 'dateFrom' => $from])->test(ConnectionLog::class);
    expect($log->viewData('connections')->pluck('conn_id')->sort()->values()->all())->toBe([1, 2]);
});
