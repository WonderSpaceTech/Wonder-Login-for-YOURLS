<?php

// No direct call.
if ( !defined( 'YOURLS_ABSPATH' ) ) {
    die();
}

/**
 * Return default plugin settings.
 *
 * @return array<string, mixed>
 */
function wl4y_default_settings() {
    return array(
        'failure_threshold' => 5,
        'probe_minutes'     => 15,
        'lock_minutes'      => 60,
        'lock_ip'           => true,
        'lock_user'         => true,
        'retention_days'    => 180,
        'trusted_proxies'   => array(),
        'ip_blacklist'      => array(),
        'ip_whitelist'      => array(),
        'user_blacklist'    => array(),
        'user_whitelist'    => array(),
    );
}

/**
 * Read and normalize plugin settings.
 *
 * @return array<string, mixed>
 */
function wl4y_get_settings() {
    $stored = yourls_get_option( 'wl4y_settings' );
    if ( !is_array( $stored ) ) {
        $stored = array();
    }

    $settings = array_merge( wl4y_default_settings(), $stored );

    $settings['failure_threshold'] = wl4y_clamp_int( $settings['failure_threshold'], 1, 100, 5 );
    $settings['probe_minutes']     = wl4y_clamp_int( $settings['probe_minutes'], 1, 10080, 15 );
    $settings['lock_minutes']      = wl4y_clamp_int( $settings['lock_minutes'], 1, 525600, 60 );
    $settings['retention_days']    = wl4y_clamp_int( $settings['retention_days'], 1, 3650, 180 );
    $settings['lock_ip']           = !empty( $settings['lock_ip'] );
    $settings['lock_user']         = !empty( $settings['lock_user'] );

    foreach ( array( 'trusted_proxies', 'ip_blacklist', 'ip_whitelist', 'user_blacklist', 'user_whitelist' ) as $list_key ) {
        if ( !is_array( $settings[ $list_key ] ) ) {
            $settings[ $list_key ] = array();
        }
        $settings[ $list_key ] = array_values( array_unique( array_filter( array_map( 'strval', $settings[ $list_key ] ) ) ) );
    }

    return $settings;
}

/**
 * Persist normalized settings.
 *
 * @param array<string, mixed> $settings Settings to save.
 * @return bool
 */
function wl4y_save_settings( $settings ) {
    return (bool)yourls_update_option( 'wl4y_settings', array_merge( wl4y_default_settings(), $settings ) );
}

/**
 * Clamp an integer to a safe range.
 *
 * @param mixed $value Value to normalize.
 * @param int   $min Minimum value.
 * @param int   $max Maximum value.
 * @param int   $fallback Fallback value.
 * @return int
 */
function wl4y_clamp_int( $value, $min, $max, $fallback ) {
    if ( filter_var( $value, FILTER_VALIDATE_INT ) === false ) {
        return $fallback;
    }

    return max( $min, min( $max, (int)$value ) );
}

/**
 * Build a plugin table name from the configured YOURLS prefix.
 *
 * @param string $suffix Known table suffix.
 * @return string
 */
function wl4y_table_name( $suffix ) {
    $allowed = array( 'login_log', 'locks' );
    if ( !in_array( $suffix, $allowed, true ) ) {
        throw new InvalidArgumentException( 'Unknown WL4Y table.' );
    }

    $table = YOURLS_DB_PREFIX . 'wl4y_' . $suffix;
    if ( !preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
        throw new RuntimeException( 'Unsafe YOURLS database prefix.' );
    }

    return $table;
}

/**
 * Create or upgrade plugin tables and options.
 *
 * @return void
 */
function wl4y_install() {
    $log_table  = wl4y_table_name( 'login_log' );
    $lock_table = wl4y_table_name( 'locks' );
    $db         = yourls_get_db( 'wl4y-install' );

    $log_sql = "CREATE TABLE IF NOT EXISTS `$log_table` (
        `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        `created_at` DATETIME NOT NULL,
        `ip_address` VARCHAR(45) NOT NULL DEFAULT '',
        `username` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '',
        `success` TINYINT(1) NOT NULL DEFAULT 0,
        `reason` VARCHAR(64) NOT NULL DEFAULT '',
        `auth_method` VARCHAR(32) NOT NULL DEFAULT 'password',
        `user_agent` VARCHAR(512) NOT NULL DEFAULT '',
        PRIMARY KEY (`id`),
        KEY `wl4y_status_time` (`success`, `created_at`),
        KEY `wl4y_ip_time` (`ip_address`, `created_at`),
        KEY `wl4y_user_time` (`username`, `created_at`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci";

    $lock_sql = "CREATE TABLE IF NOT EXISTS `$lock_table` (
        `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        `lock_type` VARCHAR(16) NOT NULL,
        `lock_value` VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
        `source` VARCHAR(16) NOT NULL DEFAULT 'automatic',
        `reason` VARCHAR(255) NOT NULL DEFAULT '',
        `created_at` DATETIME NOT NULL,
        `expires_at` DATETIME NULL DEFAULT NULL,
        PRIMARY KEY (`id`),
        UNIQUE KEY `wl4y_type_value` (`lock_type`, `lock_value`),
        KEY `wl4y_expires` (`expires_at`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci";

    $db->fetchAffected( $log_sql );
    $db->fetchAffected( $lock_sql );

    if ( yourls_get_option( 'wl4y_settings' ) === false ) {
        yourls_add_option( 'wl4y_settings', wl4y_default_settings() );
    }
    yourls_update_option( 'wl4y_db_version', WL4Y_VERSION );
}

/**
 * Run schema upgrades when the plugin version changes.
 *
 * @return void
 */
function wl4y_maybe_upgrade() {
    if ( yourls_get_option( 'wl4y_db_version' ) !== WL4Y_VERSION ) {
        wl4y_install();
    }
}

/**
 * Return current UTC time in MySQL format.
 *
 * @param int|null $timestamp Optional Unix timestamp.
 * @return string
 */
function wl4y_utc_datetime( $timestamp = null ) {
    if ( $timestamp === null ) {
        $timestamp = time();
    }

    return gmdate( 'Y-m-d H:i:s', $timestamp );
}

/**
 * Trim a string without requiring mbstring.
 *
 * @param mixed $value Value to trim.
 * @param int   $limit Maximum characters/bytes.
 * @return string
 */
function wl4y_limit_string( $value, $limit ) {
    $value = trim( (string)$value );
    if ( function_exists( 'mb_substr' ) ) {
        return mb_substr( $value, 0, $limit, 'UTF-8' );
    }

    return substr( $value, 0, $limit );
}

/**
 * Escape arbitrary text for HTML.
 *
 * @param mixed $value Text to escape.
 * @return string
 */
function wl4y_h( $value ) {
    return htmlspecialchars( (string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
}

/**
 * Parse newline or comma separated values.
 *
 * @param mixed $value Raw textarea value.
 * @param int   $max_length Maximum item length.
 * @return array<int, string>
 */
function wl4y_parse_list( $value, $max_length = 191 ) {
    $items  = preg_split( '/[\r\n,]+/', (string)$value );
    $result = array();

    foreach ( $items as $item ) {
        $item = wl4y_limit_string( $item, $max_length );
        if ( $item !== '' ) {
            $result[] = $item;
        }
        if ( count( $result ) >= 500 ) {
            break;
        }
    }

    return array_values( array_unique( $result ) );
}

/**
 * Validate an IP address or CIDR rule.
 *
 * @param string $rule Rule to check.
 * @return bool
 */
function wl4y_is_valid_ip_rule( $rule ) {
    $parts = explode( '/', trim( $rule ), 2 );
    $ip    = $parts[0];

    if ( filter_var( $ip, FILTER_VALIDATE_IP ) === false ) {
        return false;
    }
    if ( count( $parts ) === 1 ) {
        return true;
    }
    if ( !ctype_digit( $parts[1] ) ) {
        return false;
    }

    $max_bits = strpos( $ip, ':' ) === false ? 32 : 128;
    return (int)$parts[1] >= 0 && (int)$parts[1] <= $max_bits;
}

/**
 * Match an IP address against an exact address or IPv4/IPv6 CIDR.
 *
 * @param string $ip Address to test.
 * @param string $rule Exact address or CIDR.
 * @return bool
 */
function wl4y_ip_matches_rule( $ip, $rule ) {
    if ( filter_var( $ip, FILTER_VALIDATE_IP ) === false || !wl4y_is_valid_ip_rule( $rule ) ) {
        return false;
    }

    $parts = explode( '/', $rule, 2 );
    if ( count( $parts ) === 1 ) {
        $address = inet_pton( $ip );
        $rule_ip = inet_pton( $parts[0] );
        return $address !== false && $rule_ip !== false && hash_equals( $rule_ip, $address );
    }

    $address = inet_pton( $ip );
    $network = inet_pton( $parts[0] );
    if ( $address === false || $network === false || strlen( $address ) !== strlen( $network ) ) {
        return false;
    }

    $bits       = (int)$parts[1];
    $full_bytes = intdiv( $bits, 8 );
    $extra_bits = $bits % 8;

    if ( $full_bytes > 0 && substr( $address, 0, $full_bytes ) !== substr( $network, 0, $full_bytes ) ) {
        return false;
    }
    if ( $extra_bits === 0 ) {
        return true;
    }

    $mask = ( 0xff << ( 8 - $extra_bits ) ) & 0xff;
    return ( ord( $address[ $full_bytes ] ) & $mask ) === ( ord( $network[ $full_bytes ] ) & $mask );
}

/**
 * Return the canonical text representation of an IP address.
 *
 * @param string $ip Address to normalize.
 * @return string|false
 */
function wl4y_normalize_ip( $ip ) {
    if ( filter_var( $ip, FILTER_VALIDATE_IP ) === false ) {
        return false;
    }

    $packed = inet_pton( $ip );
    return $packed === false ? false : inet_ntop( $packed );
}

/**
 * Check whether an IP matches any configured rule.
 *
 * @param string             $ip Address to test.
 * @param array<int, string> $rules Rules to check.
 * @return bool
 */
function wl4y_ip_in_rules( $ip, $rules ) {
    foreach ( $rules as $rule ) {
        if ( wl4y_ip_matches_rule( $ip, $rule ) ) {
            return true;
        }
    }

    return false;
}

/**
 * Resolve the client address without blindly trusting forwarded headers.
 *
 * @return string
 */
function wl4y_get_client_ip() {
    $remote = isset( $_SERVER['REMOTE_ADDR'] ) ? wl4y_normalize_ip( trim( (string)$_SERVER['REMOTE_ADDR'] ) ) : false;
    if ( $remote === false ) {
        return 'unknown';
    }

    $settings = wl4y_get_settings();
    if ( !wl4y_ip_in_rules( $remote, $settings['trusted_proxies'] ) ) {
        return $remote;
    }

    $forwarded = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? (string)$_SERVER['HTTP_X_FORWARDED_FOR'] : '';
    $chain     = array_reverse( array_map( 'trim', explode( ',', $forwarded ) ) );
    foreach ( $chain as $candidate ) {
        $candidate = wl4y_normalize_ip( $candidate );
        if ( $candidate === false ) {
            continue;
        }
        if ( !wl4y_ip_in_rules( $candidate, $settings['trusted_proxies'] ) ) {
            return $candidate;
        }
    }

    return $remote;
}

/**
 * Detect a username/password authentication attempt (web or API).
 *
 * @return bool
 */
function wl4y_is_login_attempt() {
    return isset( $_REQUEST['username'], $_REQUEST['password'] )
        && (string)$_REQUEST['username'] !== ''
        && (string)$_REQUEST['password'] !== '';
}

/**
 * Insert one audit record.
 *
 * @param array<string, mixed> $record Audit fields.
 * @return void
 */
function wl4y_add_log( $record ) {
    $table = wl4y_table_name( 'login_log' );
    $sql   = "INSERT INTO `$table`
        (`created_at`, `ip_address`, `username`, `success`, `reason`, `auth_method`, `user_agent`)
        VALUES (:created_at, :ip_address, :username, :success, :reason, :auth_method, :user_agent)";
    $binds = array(
        'created_at'  => wl4y_utc_datetime(),
        'ip_address'  => wl4y_limit_string( isset( $record['ip_address'] ) ? $record['ip_address'] : '', 45 ),
        'username'    => wl4y_limit_string( isset( $record['username'] ) ? $record['username'] : '', 191 ),
        'success'     => !empty( $record['success'] ) ? 1 : 0,
        'reason'      => wl4y_limit_string( isset( $record['reason'] ) ? $record['reason'] : '', 64 ),
        'auth_method' => wl4y_limit_string( isset( $record['auth_method'] ) ? $record['auth_method'] : 'password', 32 ),
        'user_agent'  => wl4y_limit_string( isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : '', 512 ),
    );

    yourls_get_db( 'wl4y-add-log' )->fetchAffected( $sql, $binds );
}

/**
 * Return an active lock, or null.
 *
 * @param string $type ip or user.
 * @param string $value Address or username.
 * @return object|null
 */
function wl4y_get_active_lock( $type, $value ) {
    if ( !in_array( $type, array( 'ip', 'user' ), true ) || $value === '' ) {
        return null;
    }

    $table = wl4y_table_name( 'locks' );
    $sql   = "SELECT * FROM `$table`
        WHERE `lock_type` = :lock_type AND `lock_value` = :lock_value
        AND (`expires_at` IS NULL OR `expires_at` > :now)
        LIMIT 1";

    $lock = yourls_get_db( 'wl4y-get-lock' )->fetchObject(
        $sql,
        array(
            'lock_type'  => $type,
            'lock_value' => $value,
            'now'        => wl4y_utc_datetime(),
        )
    );

    return $lock ?: null;
}

/**
 * Add or refresh a lock.
 *
 * @param string      $type ip or user.
 * @param string      $value Address or username.
 * @param string      $source automatic or manual.
 * @param string      $reason Human-readable reason.
 * @param string|null $expires_at UTC expiry; null means indefinite.
 * @return void
 */
function wl4y_upsert_lock( $type, $value, $source, $reason, $expires_at ) {
    if ( !in_array( $type, array( 'ip', 'user' ), true ) || $value === '' ) {
        return;
    }

    $table = wl4y_table_name( 'locks' );
    $sql   = "INSERT INTO `$table`
        (`lock_type`, `lock_value`, `source`, `reason`, `created_at`, `expires_at`)
        VALUES (:lock_type, :lock_value, :source, :reason, :created_at, :expires_at)
        ON DUPLICATE KEY UPDATE
            `source` = VALUES(`source`),
            `reason` = VALUES(`reason`),
            `created_at` = VALUES(`created_at`),
            `expires_at` = VALUES(`expires_at`)";
    $binds = array(
        'lock_type'  => $type,
        'lock_value' => wl4y_limit_string( $value, 191 ),
        'source'     => wl4y_limit_string( $source, 16 ),
        'reason'     => wl4y_limit_string( $reason, 255 ),
        'created_at' => wl4y_utc_datetime(),
        'expires_at' => $expires_at,
    );

    yourls_get_db( 'wl4y-upsert-lock' )->fetchAffected( $sql, $binds );
}

/**
 * Count recent failures for an IP or user.
 *
 * @param string $type ip or user.
 * @param string $value Address or username.
 * @param int    $probe_minutes Detection window.
 * @return int
 */
function wl4y_count_recent_failures( $type, $value, $probe_minutes ) {
    if ( !in_array( $type, array( 'ip', 'user' ), true ) || $value === '' ) {
        return 0;
    }

    $column = $type === 'ip' ? 'ip_address' : 'username';
    $table  = wl4y_table_name( 'login_log' );
    $sql    = "SELECT COUNT(*) FROM `$table`
        WHERE `$column` = :value AND `success` = 0 AND `created_at` >= :since
        AND `reason` IN ('invalid_credentials', 'missing_totp', 'invalid_totp', 'reused_totp')";
    $count  = yourls_get_db( 'wl4y-count-failures' )->fetchValue(
        $sql,
        array(
            'value' => $value,
            'since' => wl4y_utc_datetime( time() - ( 60 * $probe_minutes ) ),
        )
    );

    return (int)$count;
}

/**
 * List active locks for the admin page.
 *
 * @return array<int, object>
 */
function wl4y_list_active_locks() {
    $table = wl4y_table_name( 'locks' );
    $sql   = "SELECT * FROM `$table`
        WHERE `expires_at` IS NULL OR `expires_at` > :now
        ORDER BY `created_at` DESC";
    $rows  = yourls_get_db( 'wl4y-list-locks' )->fetchObjects(
        $sql,
        array( 'now' => wl4y_utc_datetime() )
    );

    return is_array( $rows ) ? $rows : array();
}

/**
 * Remove a lock by internal identifier.
 *
 * @param int $id Lock identifier.
 * @return int Number of deleted rows.
 */
function wl4y_delete_lock( $id ) {
    $table = wl4y_table_name( 'locks' );
    $sql   = "DELETE FROM `$table` WHERE `id` = :id";

    return (int)yourls_get_db( 'wl4y-delete-lock' )->fetchAffected( $sql, array( 'id' => (int)$id ) );
}

/**
 * Delete audit rows by status.
 *
 * @param string $scope all, failed, or success.
 * @return int Number of deleted rows.
 */
function wl4y_clear_logs( $scope ) {
    $table = wl4y_table_name( 'login_log' );
    if ( $scope === 'failed' ) {
        $sql   = "DELETE FROM `$table` WHERE `success` = :success";
        $binds = array( 'success' => 0 );
    } elseif ( $scope === 'success' ) {
        $sql   = "DELETE FROM `$table` WHERE `success` = :success";
        $binds = array( 'success' => 1 );
    } else {
        $sql   = "DELETE FROM `$table`";
        $binds = array();
    }

    return (int)yourls_get_db( 'wl4y-clear-logs' )->fetchAffected( $sql, $binds );
}

/**
 * Delete audit rows older than the retention policy.
 *
 * @param int $days Retention days.
 * @return int Number of deleted rows.
 */
function wl4y_purge_old_logs( $days ) {
    $days  = wl4y_clamp_int( $days, 1, 3650, 180 );
    $table = wl4y_table_name( 'login_log' );
    $sql   = "DELETE FROM `$table` WHERE `created_at` < :cutoff";

    return (int)yourls_get_db( 'wl4y-purge-logs' )->fetchAffected(
        $sql,
        array( 'cutoff' => wl4y_utc_datetime( time() - ( 86400 * $days ) ) )
    );
}

/**
 * Purge expired locks and old logs at most once a day.
 *
 * @return void
 */
function wl4y_maybe_cleanup() {
    $last_cleanup = (int)yourls_get_option( 'wl4y_last_cleanup' );
    if ( $last_cleanup > time() - 86400 ) {
        return;
    }

    $lock_table = wl4y_table_name( 'locks' );
    $sql        = "DELETE FROM `$lock_table` WHERE `expires_at` IS NOT NULL AND `expires_at` <= :now";
    yourls_get_db( 'wl4y-clean-locks' )->fetchAffected( $sql, array( 'now' => wl4y_utc_datetime() ) );

    $settings = wl4y_get_settings();
    wl4y_purge_old_logs( $settings['retention_days'] );
    yourls_update_option( 'wl4y_last_cleanup', time() );
}

/**
 * Fetch filtered audit rows and a total count.
 *
 * @param array<string, mixed> $filters Validated filters.
 * @param int                  $page Page number.
 * @param int                  $per_page Rows per page.
 * @return array{rows: array<int, object>, total: int}
 */
function wl4y_query_logs( $filters, $page, $per_page ) {
    $table      = wl4y_table_name( 'login_log' );
    $conditions = array( '1 = 1' );
    $binds      = array();

    if ( isset( $filters['status'] ) && $filters['status'] === 'failed' ) {
        $conditions[]     = '`success` = :success';
        $binds['success'] = 0;
    } elseif ( isset( $filters['status'] ) && $filters['status'] === 'success' ) {
        $conditions[]     = '`success` = :success';
        $binds['success'] = 1;
    }

    if ( !empty( $filters['username'] ) ) {
        $conditions[]      = '`username` = :username';
        $binds['username'] = wl4y_limit_string( $filters['username'], 191 );
    }
    if ( !empty( $filters['ip_address'] ) ) {
        $conditions[]        = '`ip_address` = :ip_address';
        $binds['ip_address'] = wl4y_limit_string( $filters['ip_address'], 45 );
    }
    if ( !empty( $filters['reason'] ) && array_key_exists( $filters['reason'], wl4y_reason_labels() ) ) {
        $conditions[]    = '`reason` = :reason';
        $binds['reason'] = $filters['reason'];
    }
    if ( !empty( $filters['date_from'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $filters['date_from'] ) ) {
        $conditions[]       = '`created_at` >= :date_from';
        $binds['date_from'] = $filters['date_from'] . ' 00:00:00';
    }
    if ( !empty( $filters['date_to'] ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $filters['date_to'] ) ) {
        $conditions[]     = '`created_at` <= :date_to';
        $binds['date_to'] = $filters['date_to'] . ' 23:59:59';
    }

    $where  = implode( ' AND ', $conditions );
    $total  = (int)yourls_get_db( 'wl4y-count-logs' )->fetchValue( "SELECT COUNT(*) FROM `$table` WHERE $where", $binds );
    $page   = max( 1, (int)$page );
    $limit  = max( 10, min( 200, (int)$per_page ) );
    $offset = ( $page - 1 ) * $limit;
    $sql    = "SELECT * FROM `$table` WHERE $where ORDER BY `id` DESC LIMIT $limit OFFSET $offset";
    $rows   = yourls_get_db( 'wl4y-list-logs' )->fetchObjects( $sql, $binds );

    return array(
        'rows'  => is_array( $rows ) ? $rows : array(),
        'total' => $total,
    );
}

/**
 * Return stable audit reason labels.
 *
 * @return array<string, string>
 */
function wl4y_reason_labels() {
    return array(
        'success'             => yourls__( 'Login successful', WL4Y_TEXTDOMAIN ),
        'invalid_credentials' => yourls__( 'Invalid username or password', WL4Y_TEXTDOMAIN ),
        'missing_totp'        => yourls__( 'Missing TOTP or recovery code', WL4Y_TEXTDOMAIN ),
        'invalid_totp'        => yourls__( 'Invalid TOTP or recovery code', WL4Y_TEXTDOMAIN ),
        'reused_totp'         => yourls__( 'TOTP code already used', WL4Y_TEXTDOMAIN ),
        'ip_blacklisted'      => yourls__( 'IP address is blocklisted', WL4Y_TEXTDOMAIN ),
        'user_blacklisted'    => yourls__( 'User is blocklisted', WL4Y_TEXTDOMAIN ),
        'ip_locked'           => yourls__( 'IP address is locked', WL4Y_TEXTDOMAIN ),
        'user_locked'         => yourls__( 'User is locked', WL4Y_TEXTDOMAIN ),
    );
}

/**
 * Return configured usernames without exposing their passwords.
 *
 * @return array<int, string>
 */
function wl4y_available_users() {
    global $yourls_user_passwords;

    $users = array();
    if ( is_array( $yourls_user_passwords ) ) {
        $users = array_keys( $yourls_user_passwords );
    }

    $environment_user = getenv( 'YOURLS_USER' );
    if ( is_string( $environment_user ) && $environment_user !== '' ) {
        $users[] = $environment_user;
    }
    if ( defined( 'YOURLS_USER' ) && YOURLS_USER !== '' ) {
        $users[] = YOURLS_USER;
    }

    $users = array_map( 'strval', $users );
    sort( $users, SORT_NATURAL | SORT_FLAG_CASE );
    return array_values( array_unique( $users ) );
}
