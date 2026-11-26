<?php

use App\Contracts\TcpProbe;
use App\Livewire\SettingsPage;
use App\Models\AddressBook;
use App\Models\AddressBookEntry;
use App\Models\AddressBookRule;
use App\Models\ClientToken;
use App\Models\ConsoleAudit;
use App\Models\Device;
use App\Models\DeviceGroup;
use App\Models\GroupAccess;
use App\Models\Setting;
use App\Models\User;
use App\Models\UserGroup;
use App\Services\FleetDiagnostics;
use App\Services\ServerLink;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Livewire\Livewire;

/*
 * The link with CortenDesk Server (issues #81, #82, #76): the policy hbbs
 * pulls, the LAN addresses it posts, the web client ticket, and where the
 * console shows the link's state. Contract: docs/server-link.md.
 */

const LINK_SECRET = 'link-test-secret';

function linkOn(): void
{
    config(['cortendesk.server_secret' => LINK_SECRET]);
}

function linkHeaders(string $secret = LINK_SECRET): array
{
    return ['Authorization' => 'Bearer '.$secret, 'User-Agent' => 'cortendesk-server/1.1.0'];
}

function linkDevice(string $id, array $attrs = []): Device
{
    return Device::create(['rustdesk_id' => $id, 'uuid' => 'u-'.$id] + $attrs);
}

// ---- GET /api/server/policy ------------------------------------------------

it('does not exist while no secret is configured', function () {
    config(['cortendesk.server_secret' => '']);

    $this->getJson('/api/server/policy', linkHeaders())->assertNotFound();
    $this->postJson('/api/server/local-addrs', ['addrs' => []], linkHeaders())->assertNotFound();
});

it('rejects a missing or wrong secret', function () {
    linkOn();

    $this->getJson('/api/server/policy')->assertUnauthorized();
    $this->getJson('/api/server/policy', linkHeaders('wrong'))->assertUnauthorized();
    $this->postJson('/api/server/local-addrs', ['addrs' => []], linkHeaders('wrong'))->assertUnauthorized();
});

it('lists approved devices by whether they may start sessions', function () {
    linkOn();
    linkDevice('100000001');
    linkDevice('100000002')->update(['can_initiate' => false]);
    linkDevice('100000003', ['status' => Device::STATUS_PENDING]);
    linkDevice('100000004')->delete();

    $policy = $this->getJson('/api/server/policy', linkHeaders())->assertOk()->json();

    expect($policy['mode'])->toBe('open')
        ->and($policy['allow'])->toBe(['100000001'])
        ->and($policy['incoming_only'])->toBe(['100000002']);
});

it('sends the approved-only mode', function () {
    linkOn();
    Setting::put('server_access_mode', ServerLink::MODE_APPROVED);

    expect($this->getJson('/api/server/policy', linkHeaders())->json('mode'))->toBe('approved');
});

it('sends ip_match off unless settings turn it on', function () {
    linkOn();
    expect($this->getJson('/api/server/policy', linkHeaders())->json('ip_match'))->toBeFalse();

    Setting::put('server_ip_match', '1');
    expect($this->getJson('/api/server/policy', linkHeaders())->json('ip_match'))->toBeTrue();
});

it('maps hashed access tokens to the device they were issued to', function () {
    linkOn();
    $user = User::factory()->create();
    $live = ClientToken::issue($user, ['id' => '100000001']);
    ClientToken::issue($user, ['id' => '100000002'])->update(['expires_at' => now()->subDay()]);
    ClientToken::issue($user);

    $tokens = $this->getJson('/api/server/policy', linkHeaders())->json('tokens');

    expect($tokens)->toBe([hash('sha256', $live->token) => '100000001']);
});

// ---- ACL v2 (strict session admission, ACL v2-capable server) ----------------

/**
 * The decision hbbs makes from an ACL v2 snapshot: an admin sees every
 * approved target, a device owner their own, and a user the targets in a
 * device group they were granted (directly, through a user group, or through
 * group_accesses). Kept in the test so a change to either side stands out.
 */
function aclCovers(array $acl, string $userId, string $deviceId): bool
{
    $principal = $acl['principals'][$userId] ?? null;
    $device = $acl['devices'][$deviceId] ?? null;

    if ($principal === null || $device === null) {
        return false;
    }
    if ($principal['all_devices']) {
        return true;
    }
    if (($device['owner_id'] ?? null) === $userId) {
        return true;
    }

    return $device['group_id'] !== null
        && in_array($device['group_id'], $principal['group_ids'], true);
}

it('publishes ACL v2 principals, approved targets and active credentials', function () {
    linkOn();

    $admin = User::factory()->admin()->create();
    $alice = User::factory()->create();                 // direct grants, attached out of order
    $bob = User::factory()->create();                   // indirect through a user group
    $carol = User::factory()->create();                 // owns a device, no group grants
    $dave = User::factory()->create();                  // granted through group_accesses
    $disabled = User::factory()->create(['is_active' => false]);

    $first = DeviceGroup::create(['name' => 'First']);
    $second = DeviceGroup::create(['name' => 'Second']);
    $alice->deviceGroups()->attach([$second->id, $first->id]);

    $team = UserGroup::create(['name' => 'Team']);
    $team->users()->attach($bob);
    $team->deviceGroups()->attach($first);

    $daveTeam = UserGroup::create(['name' => 'Dave Team']);
    $daveTeam->users()->attach($dave);
    $second->syncAccessorUserGroups([$daveTeam->id]);

    $aliceDesk = linkDevice('100000201', ['user_id' => $alice->id, 'device_group_id' => $first->id]);
    $carolsDesk = linkDevice('100000202', ['user_id' => $carol->id]);
    $unowned = linkDevice('100000203');
    $inFirst = linkDevice('100000204', ['device_group_id' => $first->id]);
    $inSecond = linkDevice('100000205', ['device_group_id' => $second->id]);
    $pending = linkDevice('100000206', ['status' => Device::STATUS_PENDING, 'device_group_id' => $first->id]);
    $recycled = linkDevice('100000207', ['device_group_id' => $first->id]);
    $recycled->delete();

    // A shared address book anyone may read is not session authorization.
    $book = AddressBook::create(['name' => 'Shared', 'owner_user_id' => $admin->id, 'is_personal' => false]);
    AddressBookRule::create([
        'address_book_id' => $book->id,
        'subject_type' => 'everyone',
        'subject_id' => null,
        'permission' => AddressBookRule::PERM_READ,
    ]);
    AddressBookEntry::create(['address_book_id' => $book->id, 'rustdesk_id' => $inFirst->rustdesk_id]);

    $live = ClientToken::issue($alice, ['id' => $aliceDesk->rustdesk_id]);
    $expired = ClientToken::issue($alice, ['id' => $aliceDesk->rustdesk_id]);
    $expired->update(['expires_at' => now()->subDay()]);
    $unbound = ClientToken::issue($alice);
    $disabledToken = ClientToken::issue($disabled, ['id' => $unowned->rustdesk_id]);

    $policy = $this->getJson('/api/server/policy', linkHeaders())->assertOk();
    $acl = $policy->json('acl');

    expect($acl['schema'])->toBe(ServerLink::ACL_SCHEMA)
        ->and($acl['principals'][(string) $alice->id]['all_devices'])->toBeFalse()
        // Sorted numerically, even though the grants were attached the other way.
        ->and($acl['principals'][(string) $alice->id]['group_ids'])
            ->toBe([(string) $first->id, (string) $second->id])
        ->and(array_keys($acl['principals'][(string) $alice->id]))->toBe(['all_devices', 'group_ids'])
        ->and($acl['principals'][(string) $admin->id]['all_devices'])->toBeTrue()
        ->and($acl['principals'])->not->toHaveKey((string) $disabled->id);

    // Direct, user-group and group_accesses grants all reach the principal.
    expect($acl['principals'][(string) $bob->id]['group_ids'])->toBe([(string) $first->id])
        ->and($acl['principals'][(string) $dave->id]['group_ids'])->toBe([(string) $second->id])
        ->and($acl['principals'][(string) $carol->id]['group_ids'])->toBe([]);

    // Targets are approved, non-recycled devices with owner/group as stored.
    $targetIds = array_map('strval', array_keys($acl['devices']));
    expect($targetIds)->toContain($inFirst->rustdesk_id)
        ->and($targetIds)->not->toContain($pending->rustdesk_id)
        ->and($targetIds)->not->toContain($recycled->rustdesk_id)
        ->and($acl['devices'][$carolsDesk->rustdesk_id]['owner_id'])->toBe((string) $carol->id)
        ->and($acl['devices'][$carolsDesk->rustdesk_id]['group_id'])->toBeNull()
        ->and($acl['devices'][$inFirst->rustdesk_id]['group_id'])->toBe((string) $first->id)
        ->and($acl['devices'][$unowned->rustdesk_id]['owner_id'])->toBeNull();

    // Valid bound tokens still map to their device; only active accounts get a
    // credential_users entry, so a disabled user cannot resolve as an identity.
    $tokens = $policy->json('tokens');
    expect($tokens)->toHaveCount(2)
        ->and($tokens[hash('sha256', $live->token)])->toBe((string) $aliceDesk->rustdesk_id)
        ->and($tokens[hash('sha256', $disabledToken->token)])->toBe((string) $unowned->rustdesk_id)
        ->and($tokens)->not->toHaveKey(hash('sha256', $expired->token))
        ->and($tokens)->not->toHaveKey(hash('sha256', $unbound->token));

    $credentials = $acl['credential_users'];
    expect($credentials)->toHaveCount(1)
        ->and($credentials[hash('sha256', $live->token)])->toBe((string) $alice->id)
        ->and($credentials)->not->toHaveKey(hash('sha256', $disabledToken->token))
        ->and($credentials)->not->toHaveKey(hash('sha256', $expired->token))
        ->and($credentials)->not->toHaveKey(hash('sha256', $unbound->token));

    // The published decision is exactly the console's visibility decision.
    $approvedIds = Device::query()->approved()->orderBy('id')->pluck('rustdesk_id')->all();
    foreach (User::query()->where('is_active', true)->get() as $user) {
        foreach ($approvedIds as $deviceId) {
            $visible = Device::query()->visibleTo($user)->where('rustdesk_id', $deviceId)->exists();
            expect(aclCovers($acl, (string) $user->id, (string) $deviceId))->toBe(
                $visible,
                "ACL and visibleTo disagree for user {$user->id}, device {$deviceId}",
            );
        }

        // The bulk principal build and the single-user accessor still agree.
        $groups = $user->accessibleDeviceGroupIds();
        sort($groups, SORT_NUMERIC);
        expect($acl['principals'][(string) $user->id]['group_ids'])
            ->toBe(array_map('strval', $groups));
    }

    // Carol can read the shared book, but it grants her no session access.
    expect($book->permissionFor($carol->fresh()))->toBeGreaterThan(0)
        ->and(aclCovers($acl, (string) $carol->id, $inFirst->rustdesk_id))->toBeFalse()
        ->and(Device::query()->visibleTo($carol->fresh())->whereKey($inFirst->id)->exists())->toBeFalse();
});

it('serializes empty ACL maps as objects and keeps the ETag stable', function () {
    linkOn();
    $user = User::factory()->create();
    $first = DeviceGroup::create(['name' => 'First']);
    $second = DeviceGroup::create(['name' => 'Second']);
    $user->deviceGroups()->attach([$second, $first]);
    linkDevice('100000301', ['device_group_id' => $first->id, 'user_id' => $user->id]);
    linkDevice('100000302', ['device_group_id' => $second->id]);

    $one = $this->getJson('/api/server/policy', linkHeaders())->assertOk();
    $two = $this->getJson('/api/server/policy', linkHeaders())->assertOk();

    expect($two->getContent())->toBe($one->getContent())
        ->and($one->getContent())->toContain('"credential_users":{}')
        ->and($one->getContent())->toContain('"tokens":{}');

    $etag = $one->headers->get('ETag');
    expect($etag)->not->toBeEmpty()
        ->and($this->getJson('/api/server/policy', linkHeaders() + ['If-None-Match' => $etag])->status())
            ->toBe(304);
});

it('batches ACL grant queries instead of four per active user', function () {
    linkOn();

    $folder = DeviceGroup::create(['name' => 'Folder']);
    $team = UserGroup::create(['name' => 'Team']);
    $team->deviceGroups()->attach($folder);

    $makeUser = function (int $n) use ($folder, $team): User {
        $user = User::factory()->create();

        if ($n % 3 === 0) {
            $user->deviceGroups()->attach($folder);          // direct grant
        } elseif ($n % 3 === 1) {
            $team->users()->attach($user);                   // user-group grant
        } else {
            GroupAccess::create([                            // group_accesses grant
                'accessor_type' => GroupAccess::ACCESSOR_USER,
                'accessor_id' => $user->id,
                'target_type' => GroupAccess::TARGET_DEVICE_GROUP,
                'target_id' => $folder->id,
            ]);
        }

        return $user;
    };

    for ($i = 0; $i < 3; $i++) {
        $makeUser($i);
    }
    linkDevice('100000401', ['device_group_id' => $folder->id]);

    // Warm any request-scoped caches before counting.
    app(ServerLink::class)->policy();

    DB::enableQueryLog();
    DB::flushQueryLog();
    app(ServerLink::class)->policy();
    $small = count(DB::getQueryLog());

    for ($i = 0; $i < 12; $i++) {
        $makeUser($i);
    }

    DB::flushQueryLog();
    app(ServerLink::class)->policy();
    $large = count(DB::getQueryLog());
    DB::disableQueryLog();

    // The fleet grew, but the grant queries are a fixed set, not per user.
    expect($large)->toBe($small);
});

it('answers 304 while the policy is unchanged', function () {
    linkOn();
    linkDevice('100000001');

    $first = $this->getJson('/api/server/policy', linkHeaders())->assertOk();
    $etag = $first->headers->get('ETag');
    expect($etag)->not->toBeEmpty();

    $this->getJson('/api/server/policy', linkHeaders() + ['If-None-Match' => $etag])
        ->assertStatus(304);

    Device::where('rustdesk_id', '100000001')->update(['can_initiate' => false]);
    $this->getJson('/api/server/policy', linkHeaders() + ['If-None-Match' => $etag])
        ->assertOk()
        ->assertJsonPath('incoming_only', ['100000001']);
});

it('records the pull for settings and diagnostics', function () {
    linkOn();
    expect(ServerLink::status()['last_pull_at'])->toBeNull();

    $this->getJson('/api/server/policy', linkHeaders())->assertOk();

    $status = ServerLink::status();
    expect($status['fresh'])->toBeTrue()
        ->and($status['ok'])->toBeTrue()
        ->and($status['agent'])->toBe('cortendesk-server/1.1.0');
});

it('is rate limited', function () {
    $route = Route::getRoutes()->match(Request::create('/api/server/local-addrs', 'POST'));

    expect($route->gatherMiddleware())->toContain('throttle:600,1,server-link');
});

// ---- POST /api/server/local-addrs -------------------------------------------

it('stores the reported LAN address', function () {
    linkOn();
    $device = linkDevice('100000001');
    $seen = now()->subMinute()->startOfSecond();

    $this->postJson('/api/server/local-addrs', ['addrs' => [
        ['id' => '100000001', 'ip' => '192.168.1.20', 'seen_at' => $seen->timestamp],
        ['id' => '999999999', 'ip' => '10.0.0.9', 'seen_at' => $seen->timestamp],
    ]], linkHeaders())->assertOk()->assertJson(['updated' => 1]);

    $device->refresh();
    expect($device->lan_ip)->toBe('192.168.1.20')
        ->and($device->lan_ip_seen_at->timestamp)->toBe($seen->timestamp);
});

it('ignores recycled devices and older reports', function () {
    linkOn();
    $device = linkDevice('100000001');
    $device->forceFill(['lan_ip' => '192.168.1.30', 'lan_ip_seen_at' => now()])->saveQuietly();
    linkDevice('100000002')->delete();

    $this->postJson('/api/server/local-addrs', ['addrs' => [
        ['id' => '100000001', 'ip' => '192.168.1.20', 'seen_at' => now()->subHour()->timestamp],
        ['id' => '100000002', 'ip' => '192.168.1.21'],
    ]], linkHeaders())->assertOk()->assertJson(['updated' => 0]);

    expect($device->fresh()->lan_ip)->toBe('192.168.1.30')
        ->and(Device::withTrashed()->where('rustdesk_id', '100000002')->value('lan_ip'))->toBeNull();
});

it('clamps a report from the future to now', function () {
    linkOn();
    $device = linkDevice('100000001');

    $this->postJson('/api/server/local-addrs', ['addrs' => [
        ['id' => '100000001', 'ip' => 'fd00::20', 'seen_at' => now()->addDay()->timestamp],
    ]], linkHeaders())->assertOk();

    expect($device->fresh()->lan_ip)->toBe('fd00::20')
        ->and($device->fresh()->lan_ip_seen_at->lte(now()))->toBeTrue();
});

it('validates reports', function () {
    linkOn();

    $this->postJson('/api/server/local-addrs', [], linkHeaders())->assertUnprocessable();
    $this->postJson('/api/server/local-addrs', ['addrs' => [['id' => '1', 'ip' => 'not-an-ip']]], linkHeaders())
        ->assertUnprocessable();
    $this->postJson('/api/server/local-addrs', ['addrs' => [['ip' => '10.0.0.1']]], linkHeaders())
        ->assertUnprocessable();

    $tooMany = array_fill(0, 501, ['id' => '1', 'ip' => '10.0.0.1']);
    $this->postJson('/api/server/local-addrs', ['addrs' => $tooMany], linkHeaders())->assertUnprocessable();
});

// ---- web client ticket ------------------------------------------------------

it('hands the web client a ticket signed with the secret', function () {
    linkOn();
    $user = User::factory()->admin()->create();

    $html = $this->actingAs($user)->get('/webclient?id=100000001')->assertOk()->getContent();

    preg_match('/signalToken: "([^"]+)"/', $html, $m);
    expect($m)->toHaveCount(2);
    [$prefix, $expiry, $subject, $sig] = explode('.', $m[1]);
    expect($prefix)->toBe('cdw1')
        ->and($subject)->toBe('web-'.$user->id)
        ->and((int) $expiry)->toBeGreaterThan(time())
        ->and($sig)->toBe(hash_hmac('sha256', "cdw1.$expiry.$subject", LINK_SECRET));
});

it('hands out no ticket without a secret', function () {
    config(['cortendesk.server_secret' => '']);
    $user = User::factory()->admin()->create();

    $this->actingAs($user)->get('/webclient')->assertOk()->assertSee('signalToken: ""', false);
});

// ---- settings ----------------------------------------------------------------

it('saves the server access mode and audits the change', function () {
    $admin = User::factory()->admin()->create();

    Livewire::actingAs($admin)->test(SettingsPage::class)
        ->assertSet('serverAccessMode', 'open')
        ->set('serverAccessMode', 'approved')
        ->call('save')
        ->assertHasNoErrors();

    expect(ServerLink::mode())->toBe('approved')
        ->and(ConsoleAudit::where('action', 'settings.server-access')->count())->toBe(1);
});

it('saves IP matching for signed-out devices and audits the change', function () {
    $admin = User::factory()->admin()->create();

    Livewire::actingAs($admin)->test(SettingsPage::class)
        ->assertSet('serverIpMatch', false)
        ->set('serverIpMatch', true)
        ->call('save')
        ->assertHasNoErrors();

    expect(ServerLink::ipMatch())->toBeTrue()
        ->and(ConsoleAudit::where('action', 'settings.server-ip-match')->count())->toBe(1);
});

it('rejects an unknown server access mode', function () {
    $admin = User::factory()->admin()->create();

    Livewire::actingAs($admin)->test(SettingsPage::class)
        ->set('serverAccessMode', 'locked')
        ->call('save')
        ->assertHasErrors(['serverAccessMode' => 'in']);

    expect(ServerLink::mode())->toBe('open');
});

it('warns in settings when the mode needs a link that is missing', function () {
    config(['cortendesk.server_secret' => '']);
    $admin = User::factory()->admin()->create();
    Setting::put('server_access_mode', 'approved');

    Livewire::actingAs($admin)->test(SettingsPage::class)
        ->assertSee('Approved-only mode and incoming-only devices are not enforced.')
        ->assertSee('Needs CortenDesk Server 1.1.0 or later');
});

// ---- diagnostics -------------------------------------------------------------

it('reports the link state in diagnostics', function () {
    $this->app->instance(TcpProbe::class, new class implements TcpProbe
    {
        public function check(string $host, int $port, float $timeout): array
        {
            return ['ok' => true, 'latency_ms' => 1, 'error' => null];
        }
    });
    $admin = User::factory()->admin()->create();

    config(['cortendesk.server_secret' => '']);
    expect(app(FleetDiagnostics::class)->report()['server_link']['ok'])->toBeNull();

    // Something to enforce and nobody enforcing it.
    linkDevice('100000001')->update(['can_initiate' => false]);
    expect(app(FleetDiagnostics::class)->report()['server_link']['ok'])->toBeFalse();

    linkOn();
    expect(app(FleetDiagnostics::class)->report()['server_link']['ok'])->toBeFalse();
    $this->getJson('/api/server/policy', linkHeaders())->assertOk();
    $report = app(FleetDiagnostics::class)->report();
    expect($report['server_link']['ok'])->toBeTrue()
        ->and($report['server_link']['mode'])->toBe('open');

    $this->actingAs($admin)->get('/diagnostics')
        ->assertOk()
        ->assertSee('ID server link')
        ->assertSee('cortendesk-server/1.1.0');

    $this->travel(2)->minutes();
    expect(app(FleetDiagnostics::class)->report()['server_link']['ok'])->toBeFalse();
});
