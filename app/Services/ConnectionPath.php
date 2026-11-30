<?php

namespace App\Services;

use App\Models\AuditConnection;
use App\Models\RelaySession;
use Closure;
use Illuminate\Support\Carbon;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;

/**
 * How a connection got through: relayed, direct, or on the LAN (issue #130).
 *
 * The requested path and the actual session come from different sources:
 *
 * - hbbs tags the request it sends a device (`cd1/lan`, `cd1/punch`,
 *   `cd1/punch-webrtc`, `cd1/relay`) and RustDesk 1.5+ devices echo the tag
 *   in their connection audit. That says how the attempt started, not where
 *   it ended: one punch hole starts TCP, UDP, IPv6, WebRTC and sometimes
 *   relay attempts at once, all carrying the same tag. A punch tag is
 *   therefore a requested path, not proof of a direct session.
 * - hbbr reports every session it carries (RelaySession). That is the only
 *   proof a session was relayed, and it works for any client version.
 * - A controlled device can send signed evidence for its authorized IPv4
 *   UDP/KCP session. That row is excluded from the relay time-window matcher.
 *
 * Every attempt the device opens posts its own audit row, and the losing
 * attempts close within seconds without logging in. A relay session is
 * therefore linked to one authorised row only: the row that logged in, of
 * the same session type, opened around the relay's own start. Other rows are
 * attempts that lost the race and are not labelled relay.
 *
 * A link is provisional while hbbr has only opened the session and becomes
 * confirmed only with final evidence (traffic, a compatible timeline, or a
 * long completed relay). audit_connections.relay_confirmed_at records that
 * distinction so PHP, SQL aggregates, filters and exports cannot drift.
 *
 * The controlled side's close can be missing, delayed, or overtaken by a
 * late/duplicated hbbr report. The relay's own lifetime and byte count are
 * enough to keep well-supported relay evidence without inventing a close:
 * a session that ran for a minute with real traffic is not a dropped
 * parallel attempt. The byte threshold for short sessions is not lowered,
 * and a relay that outlives a short row is not that row.
 */
class ConnectionPath
{
    public const PATHS = ['lan', 'punch', 'punch-webrtc', 'relay'];

    private const TAG_PREFIX = 'cd1/';

    /** A relay session and the device's record of it start this close together. */
    public const MATCH_WINDOW_SECONDS = 30;

    /** A carried session's relay closes within this of the device's close. */
    public const END_SLACK_SECONDS = 15;

    /** More than a losing attempt ever carries before it is dropped. */
    public const CARRIED_BYTES = 1_048_576;

    /**
     * A relay that finished below CARRIED_BYTES still carried the session if
     * it lived this long and moved this much. A losing parallel attempt is
     * dropped after seconds with little more than a handshake (the observed
     * one was 2 s / 117 B); a session that stayed up for a minute with real
     * traffic is the one that carried. Short low-byte relays stay unknown,
     * rather than having the byte threshold lowered for them.
     */
    public const CARRIED_MIN_SECONDS = 60;

    public const CARRIED_MIN_BYTES = 4_096;

    /**
     * A close that arrives around the relay's end is evidence only when the
     * relay is not a short losing handshake and covers most of the row's
     * life. The observed losing relay ended 2 s in while the authorised
     * session closed at 8 s: matching the existing 15 s slack alone must not
     * promote it. A real relay spans the session; a delayed close is covered
     * by CARRIED_MIN_SECONDS instead.
     */
    public const TIMELINE_MIN_SECONDS = 10;

    public const TIMELINE_MIN_COVERAGE = 0.9;

    /** How long one device's evidence ingestion may take before a retry wins. */
    public const LOCK_SECONDS = 15;

    /**
     * Serialise audit and relay evidence for one device.
     *
     * The two HTTP requests are independent and can read each other's stale
     * state: an audit close that arrives while hbbr is finishing, or a relay
     * end while the authorised row is still being written. One short lock
     * per device makes the pair deterministic; both sides use the same key
     * and do not nest. The config default is the database cache_locks table;
     * the bundled Docker image uses CACHE_STORE=file, whose path is shared by
     * that container's php-fpm workers. A multi-host deployment must use a
     * store shared by every worker (database or Redis).
     *
     * @template T
     * @param  Closure(): T  $callback
     * @return T
     */
    public static function withDeviceLock(string $rustdeskId, Closure $callback): mixed
    {
        return Cache::lock('connection-path:'.$rustdeskId, self::LOCK_SECONDS)->block(10, $callback);
    }

    /**
     * Strength of one relay session's evidence for one audit row. A tie at
     * the top is ambiguous and leaves the row unknown.
     */
    private const EVIDENCE_OPEN = 1;

    private const EVIDENCE_DURATION = 2;

    private const EVIDENCE_TIMELINE = 3;

    private const EVIDENCE_TRAFFIC = 4;

    /** hbbr's ConnType => the console's session type (AuditConnection::TYPE_LABELS). */
    private const RELAY_TYPES = [0 => 0, 1 => 1, 2 => 2, 3 => 2, 4 => 3, 5 => 4];

    /** The path out of the device's conn_audit_ref, or null when it is not ours. */
    public static function fromTag(mixed $tag): ?string
    {
        if (! is_string($tag) || ! str_starts_with($tag, self::TAG_PREFIX)) {
            return null;
        }
        $path = substr($tag, strlen(self::TAG_PREFIX));

        return in_array($path, self::PATHS, true) ? $path : DirectConnectionEvidence::requestedPath($tag);
    }

    public static function sessionType(int $relayConnType): int
    {
        return self::RELAY_TYPES[$relayConnType] ?? 0;
    }

    /**
     * Re-decide which row, if any, this relay session carried.
     *
     * Rows currently linked to this relay are reconsidered even when their
     * own timestamps no longer put them in the window, so a relay whose
     * evidence weakens on its final report is unlinked.
     */
    public static function linkRelay(RelaySession $relay): void
    {
        $rows = self::candidateRows($relay)->keyBy('id');

        AuditConnection::query()
            ->where('relay_session_id', $relay->id)
            ->get()
            ->each(fn (AuditConnection $row) => $rows->put($row->id, $row));

        foreach ($rows as $row) {
            self::resolveRow($row);
        }
    }

    /** A connection logged in, closed, or was replayed: re-decide the relays around it. */
    public static function refresh(AuditConnection $row): void
    {
        self::resolveRow($row);

        foreach (self::candidateRelays($row) as $relay) {
            self::linkRelay($relay);
        }
    }

    /**
     * Give this row its best relay when the choice is unambiguous and mutual.
     *
     * Mutual matters: one relay session carried exactly one connection, so a
     * relay whose best row is another candidate must not also be attached
     * here. A tie, or a relay preferring another row, leaves this row
     * unknown rather than picking one by order.
     */
    private static function resolveRow(AuditConnection $row): void
    {
        [$relay, $rank] = self::bestRelayFor($row);
        $match = $relay !== null && self::bestRowFor($relay)?->id === $row->id;

        if ($match) {
            // Traffic, a timeline match and a long-lived completed relay are
            // confirmed. A still-open session is kept linked but provisional:
            // it can still lose, so projection must not call it relay yet.
            $confirmed = $rank >= self::EVIDENCE_DURATION;
            $confirmedAt = $confirmed ? ($row->relay_confirmed_at ?? now()) : null;
            $changed = $row->relay_session_id !== $relay->id
                || ($confirmedAt !== null && $row->relay_confirmed_at === null)
                || ($confirmedAt === null && $row->relay_confirmed_at !== null);

            if ($changed) {
                $row->forceFill([
                    'relay_session_id' => $relay->id,
                    'relay_confirmed_at' => $confirmedAt,
                ])->saveQuietly();
            }

            // A stale link on another row to the same relay would claim one
            // relay carried two connections.
            AuditConnection::query()
                ->where('relay_session_id', $relay->id)
                ->whereKeyNot($row->id)
                ->update(['relay_session_id' => null, 'relay_confirmed_at' => null]);

            return;
        }

        if ($row->relay_session_id !== null || $row->relay_confirmed_at !== null) {
            $row->forceFill(['relay_session_id' => null, 'relay_confirmed_at' => null])->saveQuietly();
        }
    }

    /**
     * The relay with the strongest evidence for this row, or null when there
     * is none or the strongest evidence is shared by two relays.
     *
     * @return array{0: RelaySession|null, 1: int}
     */
    private static function bestRelayFor(AuditConnection $row): array
    {
        $best = null;
        $bestRank = 0;
        $tie = false;

        foreach (self::candidateRelays($row) as $relay) {
            $rank = self::evidence($relay, $row);
            if ($rank === null) {
                continue;
            }
            if ($rank > $bestRank) {
                $best = $relay;
                $bestRank = $rank;
                $tie = false;
            } elseif ($rank === $bestRank) {
                $tie = true;
            }
        }

        return $tie ? [null, 0] : [$best, $bestRank];
    }

    /**
     * The one authorised row this relay most strongly carried, or null when
     * there is none or two rows are equally plausible.
     */
    private static function bestRowFor(RelaySession $relay): ?AuditConnection
    {
        $best = null;
        $bestRank = 0;
        $tie = false;

        foreach (self::candidateRows($relay) as $row) {
            $rank = self::evidence($relay, $row);
            if ($rank === null) {
                continue;
            }
            if ($rank > $bestRank) {
                $best = $row;
                $bestRank = $rank;
                $tie = false;
            } elseif ($rank === $bestRank) {
                $tie = true;
            }
        }

        return $tie ? null : $best;
    }

    /**
     * Rows this relay could have carried: same device and session type, an
     * authorised session (a losing attempt never logs in), and opened around
     * the relay's start.
     *
     * @return Collection<int, AuditConnection>
     */
    private static function candidateRows(RelaySession $relay): Collection
    {
        $start = self::relayStart($relay);

        return AuditConnection::query()
            ->where('rustdesk_id', $relay->rustdesk_id)
            ->where('conn_type', $relay->conn_type)
            ->whereNull('direct_evidence_id')
            ->whereNotNull('from_peer')
            ->where('from_peer', '!=', '')
            ->whereBetween('created_at', [
                $start->copy()->subSeconds(self::MATCH_WINDOW_SECONDS),
                $start->copy()->addSeconds(self::MATCH_WINDOW_SECONDS),
            ])
            ->get();
    }

    /**
     * Relay sessions that could belong to this row, plus its current link so
     * a weak or mistyped old match can still be cleared.
     *
     * @return Collection<int, RelaySession>
     */
    private static function candidateRelays(AuditConnection $row): Collection
    {
        $at = $row->created_at ?? now();

        $relays = RelaySession::query()
            ->where('rustdesk_id', $row->rustdesk_id)
            ->whereBetween('started_at', [
                $at->copy()->subSeconds(self::MATCH_WINDOW_SECONDS),
                $at->copy()->addSeconds(self::MATCH_WINDOW_SECONDS),
            ])
            ->get();

        if ($row->relay_session_id !== null) {
            $current = RelaySession::find($row->relay_session_id);
            if ($current !== null && ! $relays->contains('id', $current->id)) {
                $relays->push($current);
            }
        }

        return $relays;
    }

    /**
     * How strongly this relay session says it carried this row, or null when
     * it cannot have.
     *
     * A row that opened after the relay ended, or (for an ended relay) a row
     * that closed well before the relay started, is not a match. Traffic,
     * then a close that lines up, then a long-lived completed relay, then the
     * still-open relay (its close may simply not be in yet) are the evidence,
     * strongest first.
     */
    private static function evidence(RelaySession $relay, AuditConnection $row): ?int
    {
        if ($row->direct_evidence_id !== null || $row->from_peer === null || $row->from_peer === '') {
            return null;
        }
        if ((int) $row->conn_type !== (int) $relay->conn_type) {
            return null;
        }

        $start = self::relayStart($relay);
        $rowStart = $row->created_at ?? $start;
        $ended = $relay->ended_at;

        if (abs($rowStart->diffInSeconds($start)) > self::MATCH_WINDOW_SECONDS) {
            return null;
        }
        if ($row->closed_at !== null && $start->gt($row->closed_at->copy()->addSeconds(self::END_SLACK_SECONDS))) {
            return null;
        }
        if ($ended !== null && $rowStart->gt($ended)) {
            return null;
        }
        // A relay that outlived this row by well over the close slack is a
        // different connection. Keeping it would let a 65 s relay claim a
        // short row it only happened to start beside.
        if ($row->closed_at !== null && $ended !== null
            && $ended->gt($row->closed_at->copy()->addSeconds(self::END_SLACK_SECONDS))) {
            return null;
        }

        if ((int) $relay->bytes >= self::CARRIED_BYTES) {
            return self::EVIDENCE_TRAFFIC;
        }
        // Still relaying: the connection's own close may simply not be in yet.
        if ($ended === null) {
            return self::EVIDENCE_OPEN;
        }

        $seconds = $start->lte($ended) ? (int) $start->diffInSeconds($ended) : 0;

        if ($row->closed_at !== null && $ended->gte($row->closed_at->copy()->subSeconds(self::END_SLACK_SECONDS))) {
            $overlapStart = $rowStart->gt($start) ? $rowStart : $start;
            $overlapEnd = $ended->lt($row->closed_at) ? $ended : $row->closed_at;
            $overlap = $overlapEnd->gt($overlapStart) ? (int) $overlapStart->diffInSeconds($overlapEnd) : 0;
            $life = max(1, (int) $rowStart->diffInSeconds($row->closed_at));

            if ($seconds >= self::TIMELINE_MIN_SECONDS
                && (int) $relay->bytes >= self::CARRIED_MIN_BYTES
                && $overlap / $life >= self::TIMELINE_MIN_COVERAGE) {
                return self::EVIDENCE_TIMELINE;
            }
        }

        if ($seconds >= self::CARRIED_MIN_SECONDS && (int) $relay->bytes >= self::CARRIED_MIN_BYTES) {
            return self::EVIDENCE_DURATION;
        }

        return null;
    }

    private static function relayStart(RelaySession $relay): Carbon
    {
        return $relay->started_at ?? $relay->created_at ?? now();
    }

    /** Unix seconds from a report, clamped to now: a skewed clock must not date the future. */
    public static function reportedTime(mixed $seconds): ?Carbon
    {
        if (! is_numeric($seconds) || (int) $seconds <= 0) {
            return null;
        }
        $at = Carbon::createFromTimestamp((int) $seconds);

        return $at->gt(now()) ? now() : $at;
    }
}
