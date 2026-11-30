<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('audit_connections', function (Blueprint $table) {
            $table->string('direct_evidence_id', 64)->nullable()->unique();
        });
    }

    public function down(): void
    {
        Schema::table('audit_connections', function (Blueprint $table) {
            $table->dropUnique(['direct_evidence_id']);
            $table->dropColumn('direct_evidence_id');
        });
    }
};
