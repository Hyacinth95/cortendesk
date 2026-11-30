<?php

namespace App\Services;

use PDO;
use PDOException;
use Pdo\Sqlite;
use RuntimeException;

class EmbeddedPeerIdentity
{
    public const ID_PATTERN = '/\A[A-Za-z0-9_-]{1,58}\z/';

    /** @return array{public_key: string, identity: string}|null */
    public function find(string $deviceId): ?array
    {
        $dir = (string) config('cortendesk.rustdesk_dir');
        $file = $dir.'/db_v2.sqlite3';
        if (! config('cortendesk.embedded_server') || $dir === ''
            || ! is_file($file) || ! function_exists('sodium_crypto_sign_verify_detached')) {
            throw new RuntimeException('Embedded device identity is unavailable.');
        }

        try {
            $readonly = class_exists(Sqlite::class)
                ? [Sqlite::ATTR_OPEN_FLAGS => Sqlite::OPEN_READONLY]
                : [PDO::SQLITE_ATTR_OPEN_FLAGS => PDO::SQLITE_OPEN_READONLY];
            $db = new PDO('sqlite:'.$file, options: $readonly);
            $query = $db->prepare('select guid, pk from peer where id = ?');
            $query->execute([$deviceId]);
            $row = $query->fetch(PDO::FETCH_ASSOC);
        } catch (PDOException $e) {
            throw new RuntimeException('Embedded device identity is unavailable.', previous: $e);
        }

        if (! $row || strlen($row['guid']) !== 16 || strlen($row['pk']) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return null;
        }

        return ['public_key' => $row['pk'], 'identity' => hash('sha256', $row['guid'].$row['pk'])];
    }
}
