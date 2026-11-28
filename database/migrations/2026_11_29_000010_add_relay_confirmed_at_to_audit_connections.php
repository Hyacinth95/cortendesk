<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * How a connection got through, corrected (P0 audit integrity).
 *
 * relay_session_id is kept even while hbbr has only opened a session: it can
 * still lose the race to another attempt, so it is provisional. This column
 * records that the evidence is strong enough to project as relay. Filters,
 * dashboard aggregates and exports all read it, so PHP and SQL cannot drift.
 *
 * Deliberately no backfill. Pre-P0 links were made by the old same-close
 * logic, which could attach a losing 2 s / 117 B handshake. Treating any old
 * link as confirmed would re-present that invented fact. Old rows stay
 * readable through their requested path (relay requested, LAN, or unknown);
 * only new evidence sets relay_confirmed_at.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('audit_connections', function (Blueprint $table) {
            $table->timestamp('relay_confirmed_at')->nullable()->after('relay_session_id');
        });
    }

    public function down(): void
    {
        Schema::table('audit_connections', function (Blueprint $table) {
            $table->dropColumn('relay_confirmed_at');
        });
    }
};
