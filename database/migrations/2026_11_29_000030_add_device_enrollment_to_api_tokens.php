<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('api_tokens', function (Blueprint $table) {
            $table->string('enrollment_device_id', 58)->nullable();
            $table->char('enrollment_peer_identity', 64)->nullable();
            $table->char('enrollment_nonce_hash', 64)->nullable();
            $table->timestamp('enrollment_nonce_expires_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('api_tokens', function (Blueprint $table) {
            $table->dropColumn([
                'enrollment_device_id', 'enrollment_peer_identity',
                'enrollment_nonce_hash', 'enrollment_nonce_expires_at',
            ]);
        });
    }
};
