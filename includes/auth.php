<?php

// No direct call.
if ( !defined( 'YOURLS_ABSPATH' ) ) {
    die();
}

/**
 * Add the optional second-factor field to the core login form.
 *
 * @return void
 */
function wl4y_render_login_field() {
    ?>
    <p class="wl4y-login-totp">
        <label for="wl4y-totp"><?php yourls_e( 'Authentication or recovery code (required when TOTP is enabled)', WL4Y_TEXTDOMAIN ); ?></label><br />
        <input type="text" id="wl4y-totp" name="wl4y_totp" class="text" inputmode="numeric" autocomplete="one-time-code" maxlength="32" />
    </p>
    <?php
}

/**
 * Apply blacklists, active locks, and the optional second factor.
 *
 * The core deliberately keeps the final error generic, which prevents username
 * and second-factor enrollment disclosure to unauthenticated visitors.
 *
 * @param mixed $valid Core username/password result.
 * @return mixed
 */
function wl4y_filter_is_valid_user( $valid ) {
    global $wl4y_attempt_context;

    if ( !wl4y_is_login_attempt() ) {
        return $valid;
    }

    $settings = wl4y_get_settings();
    $username = wl4y_limit_string( $_REQUEST['username'], 191 );
    $ip       = wl4y_get_client_ip();

    $ip_whitelisted   = $ip !== 'unknown' && wl4y_ip_in_rules( $ip, $settings['ip_whitelist'] );
    $user_whitelisted = in_array( $username, $settings['user_whitelist'], true );

    $wl4y_attempt_context = array(
        'username'         => $username,
        'ip_address'       => $ip,
        'success'          => false,
        'reason'           => 'invalid_credentials',
        'auth_method'      => yourls_is_API() ? 'api-password' : 'password',
        'ip_whitelisted'   => $ip_whitelisted,
        'user_whitelisted' => $user_whitelisted,
    );

    if ( !$ip_whitelisted && wl4y_ip_in_rules( $ip, $settings['ip_blacklist'] ) ) {
        $wl4y_attempt_context['reason'] = 'ip_blacklisted';
        return false;
    }
    if ( !$user_whitelisted && in_array( $username, $settings['user_blacklist'], true ) ) {
        $wl4y_attempt_context['reason'] = 'user_blacklisted';
        return false;
    }
    if ( !$ip_whitelisted && wl4y_get_active_lock( 'ip', $ip ) ) {
        $wl4y_attempt_context['reason'] = 'ip_locked';
        return false;
    }
    if ( !$user_whitelisted && wl4y_get_active_lock( 'user', $username ) ) {
        $wl4y_attempt_context['reason'] = 'user_locked';
        return false;
    }
    if ( !$valid ) {
        return $valid;
    }

    if ( !yourls_is_API() && wl4y_totp_is_enabled( $username ) ) {
        $code   = isset( $_REQUEST['wl4y_totp'] ) ? (string)$_REQUEST['wl4y_totp'] : '';
        $result = wl4y_verify_user_second_factor( $username, $code );

        if ( !$result['valid'] ) {
            $wl4y_attempt_context['reason']      = $result['reason'];
            $wl4y_attempt_context['auth_method'] = 'password+totp';
            return false;
        }
        $wl4y_attempt_context['auth_method'] = $result['method'];
    }

    $wl4y_attempt_context['success'] = true;
    $wl4y_attempt_context['reason']  = 'success';
    return true;
}

/**
 * Record an interactive successful login.
 *
 * @return void
 */
function wl4y_on_login_success() {
    global $wl4y_attempt_context;

    if ( !wl4y_is_login_attempt() || !is_array( $wl4y_attempt_context ) || empty( $wl4y_attempt_context['success'] ) ) {
        return;
    }

    wl4y_add_log( $wl4y_attempt_context );
}

/**
 * Record a failed login and create automatic locks after the threshold.
 *
 * @return void
 */
function wl4y_on_login_failed() {
    global $wl4y_attempt_context;

    if ( !wl4y_is_login_attempt() ) {
        return;
    }
    if ( !is_array( $wl4y_attempt_context ) ) {
        $wl4y_attempt_context = array(
            'username'         => wl4y_limit_string( $_REQUEST['username'], 191 ),
            'ip_address'       => wl4y_get_client_ip(),
            'success'          => false,
            'reason'           => 'invalid_credentials',
            'auth_method'      => yourls_is_API() ? 'api-password' : 'password',
            'ip_whitelisted'   => false,
            'user_whitelisted' => false,
        );
    }

    wl4y_add_log( $wl4y_attempt_context );

    $countable_reasons = array( 'invalid_credentials', 'missing_totp', 'invalid_totp', 'reused_totp' );
    if ( !in_array( $wl4y_attempt_context['reason'], $countable_reasons, true ) ) {
        return;
    }

    $settings  = wl4y_get_settings();
    $expires   = wl4y_utc_datetime( time() + ( 60 * $settings['lock_minutes'] ) );
    $threshold = $settings['failure_threshold'];

    if (
        $settings['lock_ip']
        && empty( $wl4y_attempt_context['ip_whitelisted'] )
        && $wl4y_attempt_context['ip_address'] !== 'unknown'
        && wl4y_count_recent_failures( 'ip', $wl4y_attempt_context['ip_address'], $settings['probe_minutes'] ) >= $threshold
    ) {
        wl4y_upsert_lock(
            'ip',
            $wl4y_attempt_context['ip_address'],
            'automatic',
            sprintf( yourls__( '%d failed login attempts', WL4Y_TEXTDOMAIN ), $threshold ),
            $expires
        );
    }

    if (
        $settings['lock_user']
        && empty( $wl4y_attempt_context['user_whitelisted'] )
        && $wl4y_attempt_context['username'] !== ''
        && wl4y_count_recent_failures( 'user', $wl4y_attempt_context['username'], $settings['probe_minutes'] ) >= $threshold
    ) {
        wl4y_upsert_lock(
            'user',
            $wl4y_attempt_context['username'],
            'automatic',
            sprintf( yourls__( '%d failed login attempts', WL4Y_TEXTDOMAIN ), $threshold ),
            $expires
        );
    }
}

/**
 * Read enabled TOTP records.
 *
 * @return array<string, array<string, mixed>>
 */
function wl4y_totp_users() {
    $users = yourls_get_option( 'wl4y_totp_users' );
    return is_array( $users ) ? $users : array();
}

/**
 * Save enabled TOTP records.
 *
 * @param array<string, array<string, mixed>> $users Records to save.
 * @return bool
 */
function wl4y_save_totp_users( $users ) {
    return (bool)yourls_update_option( 'wl4y_totp_users', $users );
}

/**
 * Determine whether a username requires TOTP.
 *
 * @param string $username Username.
 * @return bool
 */
function wl4y_totp_is_enabled( $username ) {
    $users = wl4y_totp_users();
    return isset( $users[ $username ] ) && !empty( $users[ $username ]['enabled'] );
}

/**
 * Derive an encryption key from the installation secret.
 *
 * @return string
 */
function wl4y_totp_encryption_key() {
    return hash( 'sha256', 'wonder-login-for-yourls|totp|' . YOURLS_COOKIEKEY, true );
}

/**
 * URL-safe base64 encoding.
 *
 * @param string $value Binary value.
 * @return string
 */
function wl4y_base64url_encode( $value ) {
    return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' );
}

/**
 * URL-safe base64 decoding.
 *
 * @param string $value Encoded value.
 * @return string|false
 */
function wl4y_base64url_decode( $value ) {
    $padding = strlen( $value ) % 4;
    if ( $padding > 0 ) {
        $value .= str_repeat( '=', 4 - $padding );
    }

    return base64_decode( strtr( $value, '-_', '+/' ), true );
}

/**
 * Encrypt a TOTP secret at rest.
 *
 * @param string $secret Base32 secret.
 * @return string|false
 */
function wl4y_encrypt_totp_secret( $secret ) {
    $key = wl4y_totp_encryption_key();

    if ( function_exists( 'sodium_crypto_secretbox' ) ) {
        $nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
        $cipher = sodium_crypto_secretbox( $secret, $nonce, $key );
        return 's1.' . wl4y_base64url_encode( $nonce ) . '.' . wl4y_base64url_encode( $cipher );
    }

    if ( function_exists( 'openssl_encrypt' ) ) {
        $iv     = random_bytes( 12 );
        $tag    = '';
        $cipher = openssl_encrypt( $secret, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );
        if ( $cipher !== false ) {
            return 'o1.' . wl4y_base64url_encode( $iv ) . '.' . wl4y_base64url_encode( $tag ) . '.' . wl4y_base64url_encode( $cipher );
        }
    }

    return false;
}

/**
 * Decrypt a stored TOTP secret.
 *
 * @param string $stored Encrypted payload.
 * @return string|false
 */
function wl4y_decrypt_totp_secret( $stored ) {
    $parts = explode( '.', $stored );
    $key   = wl4y_totp_encryption_key();

    if ( count( $parts ) === 3 && $parts[0] === 's1' && function_exists( 'sodium_crypto_secretbox_open' ) ) {
        $nonce  = wl4y_base64url_decode( $parts[1] );
        $cipher = wl4y_base64url_decode( $parts[2] );
        if ( $nonce === false || $cipher === false ) {
            return false;
        }
        return sodium_crypto_secretbox_open( $cipher, $nonce, $key );
    }

    if ( count( $parts ) === 4 && $parts[0] === 'o1' && function_exists( 'openssl_decrypt' ) ) {
        $iv     = wl4y_base64url_decode( $parts[1] );
        $tag    = wl4y_base64url_decode( $parts[2] );
        $cipher = wl4y_base64url_decode( $parts[3] );
        if ( $iv === false || $tag === false || $cipher === false ) {
            return false;
        }
        return openssl_decrypt( $cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag );
    }

    return false;
}

/**
 * Base32-encode binary data without padding.
 *
 * @param string $binary Binary input.
 * @return string
 */
function wl4y_base32_encode( $binary ) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $buffer   = 0;
    $bits     = 0;
    $output   = '';

    foreach ( unpack( 'C*', $binary ) as $byte ) {
        $buffer = ( $buffer << 8 ) | $byte;
        $bits  += 8;
        while ( $bits >= 5 ) {
            $bits   -= 5;
            $output .= $alphabet[ ( $buffer >> $bits ) & 31 ];
        }
        $buffer &= ( 1 << $bits ) - 1;
    }
    if ( $bits > 0 ) {
        $output .= $alphabet[ ( $buffer << ( 5 - $bits ) ) & 31 ];
    }

    return $output;
}

/**
 * Decode a Base32 secret.
 *
 * @param string $encoded Base32 text.
 * @return string|false
 */
function wl4y_base32_decode( $encoded ) {
    $alphabet = array_flip( str_split( 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' ) );
    $encoded  = strtoupper( preg_replace( '/[\s=-]+/', '', $encoded ) );
    $buffer   = 0;
    $bits     = 0;
    $output   = '';

    foreach ( str_split( $encoded ) as $character ) {
        if ( !isset( $alphabet[ $character ] ) ) {
            return false;
        }
        $buffer = ( $buffer << 5 ) | $alphabet[ $character ];
        $bits  += 5;
        if ( $bits >= 8 ) {
            $bits   -= 8;
            $output .= chr( ( $buffer >> $bits ) & 0xff );
            $buffer &= ( 1 << $bits ) - 1;
        }
    }

    return $output;
}

/**
 * Create a fresh 160-bit TOTP secret.
 *
 * @return string
 */
function wl4y_generate_totp_secret() {
    return wl4y_base32_encode( random_bytes( 20 ) );
}

/**
 * Calculate a six-digit RFC 6238 code for a counter.
 *
 * @param string $secret Base32 secret.
 * @param int    $counter 30-second time counter.
 * @return string|false
 */
function wl4y_totp_code_for_counter( $secret, $counter ) {
    $key = wl4y_base32_decode( $secret );
    if ( $key === false || $key === '' || $counter < 0 ) {
        return false;
    }

    $high    = intdiv( $counter, 4294967296 );
    $low     = $counter % 4294967296;
    $message = pack( 'N2', $high, $low );
    $hash    = hash_hmac( 'sha1', $message, $key, true );
    $offset  = ord( $hash[19] ) & 0x0f;
    $binary  = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
        | ( ( ord( $hash[ $offset + 1 ] ) & 0xff ) << 16 )
        | ( ( ord( $hash[ $offset + 2 ] ) & 0xff ) << 8 )
        | ( ord( $hash[ $offset + 3 ] ) & 0xff );

    return str_pad( (string)( $binary % 1000000 ), 6, '0', STR_PAD_LEFT );
}

/**
 * Verify a TOTP code with one time step of clock skew.
 *
 * @param string   $secret Base32 secret.
 * @param string   $code Six-digit code.
 * @param int|null $timestamp Optional timestamp for tests.
 * @return int|false Matching counter, or false.
 */
function wl4y_verify_totp_code( $secret, $code, $timestamp = null ) {
    if ( !preg_match( '/^\d{6}$/D', $code ) ) {
        return false;
    }
    if ( $timestamp === null ) {
        $timestamp = time();
    }

    $current_counter = intdiv( (int)$timestamp, 30 );
    foreach ( array( -1, 0, 1 ) as $offset ) {
        $counter  = $current_counter + $offset;
        $expected = wl4y_totp_code_for_counter( $secret, $counter );
        if ( is_string( $expected ) && hash_equals( $expected, $code ) ) {
            return $counter;
        }
    }

    return false;
}

/**
 * Generate single-use recovery codes and their password hashes.
 *
 * @return array{plain: array<int, string>, hashes: array<int, string>}
 */
function wl4y_generate_recovery_codes() {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $plain    = array();
    $hashes   = array();

    for ( $index = 0; $index < 8; $index++ ) {
        $raw = '';
        for ( $position = 0; $position < 10; $position++ ) {
            $raw .= $alphabet[ random_int( 0, strlen( $alphabet ) - 1 ) ];
        }
        $code     = substr( $raw, 0, 5 ) . '-' . substr( $raw, 5 );
        $plain[]  = $code;
        $hashes[] = password_hash( $raw, PASSWORD_DEFAULT );
    }

    return array( 'plain' => $plain, 'hashes' => $hashes );
}

/**
 * Verify TOTP or consume one recovery code for a user.
 *
 * @param string $username Username.
 * @param string $submitted Submitted second factor.
 * @return array{valid: bool, reason: string, method: string}
 */
function wl4y_verify_user_second_factor( $username, $submitted ) {
    $users = wl4y_totp_users();
    if ( !isset( $users[ $username ] ) || empty( $users[ $username ]['enabled'] ) ) {
        return array( 'valid' => true, 'reason' => 'success', 'method' => 'password' );
    }

    $submitted = strtoupper( trim( $submitted ) );
    if ( $submitted === '' ) {
        return array( 'valid' => false, 'reason' => 'missing_totp', 'method' => 'password+totp' );
    }

    $secret = isset( $users[ $username ]['secret'] ) ? wl4y_decrypt_totp_secret( $users[ $username ]['secret'] ) : false;
    if ( $secret !== false && preg_match( '/^\d{6}$/D', $submitted ) ) {
        $counter = wl4y_verify_totp_code( $secret, $submitted );
        if ( $counter !== false ) {
            $last_counter = isset( $users[ $username ]['last_counter'] ) ? (int)$users[ $username ]['last_counter'] : -1;
            if ( $counter <= $last_counter ) {
                return array( 'valid' => false, 'reason' => 'reused_totp', 'method' => 'password+totp' );
            }

            $users[ $username ]['last_counter'] = $counter;
            wl4y_save_totp_users( $users );
            return array( 'valid' => true, 'reason' => 'success', 'method' => 'password+totp' );
        }
    }

    $normalized = preg_replace( '/[^A-Z0-9]/', '', $submitted );
    $hashes     = isset( $users[ $username ]['recovery_codes'] ) && is_array( $users[ $username ]['recovery_codes'] )
        ? $users[ $username ]['recovery_codes']
        : array();
    foreach ( $hashes as $index => $hash ) {
        if ( password_verify( $normalized, $hash ) ) {
            array_splice( $hashes, $index, 1 );
            $users[ $username ]['recovery_codes'] = array_values( $hashes );
            wl4y_save_totp_users( $users );
            return array( 'valid' => true, 'reason' => 'success', 'method' => 'password+recovery' );
        }
    }

    return array( 'valid' => false, 'reason' => 'invalid_totp', 'method' => 'password+totp' );
}

/**
 * Read pending enrollments, discarding expired records.
 *
 * @return array<string, array<string, mixed>>
 */
function wl4y_pending_totp() {
    $pending = yourls_get_option( 'wl4y_totp_pending' );
    if ( !is_array( $pending ) ) {
        return array();
    }

    $changed = false;
    foreach ( $pending as $username => $record ) {
        if ( !is_array( $record ) || empty( $record['expires'] ) || (int)$record['expires'] < time() ) {
            unset( $pending[ $username ] );
            $changed = true;
        }
    }
    if ( $changed ) {
        yourls_update_option( 'wl4y_totp_pending', $pending );
    }

    return $pending;
}

/**
 * Start a verified TOTP enrollment.
 *
 * @param string $username Username.
 * @return array<string, string>|false
 */
function wl4y_start_totp_enrollment( $username ) {
    if ( !in_array( $username, wl4y_available_users(), true ) ) {
        return false;
    }

    $secret    = wl4y_generate_totp_secret();
    $encrypted = wl4y_encrypt_totp_secret( $secret );
    if ( $encrypted === false ) {
        return false;
    }

    $pending              = wl4y_pending_totp();
    $pending[ $username ] = array(
        'secret'  => $encrypted,
        'expires' => time() + 600,
    );
    yourls_update_option( 'wl4y_totp_pending', $pending );

    $site_host = parse_url( YOURLS_SITE, PHP_URL_HOST );
    $issuer    = $site_host ? $site_host : 'YOURLS';
    $label     = rawurlencode( $issuer . ':' . $username );
    $uri       = 'otpauth://totp/' . $label
        . '?secret=' . rawurlencode( $secret )
        . '&issuer=' . rawurlencode( $issuer )
        . '&algorithm=SHA1&digits=6&period=30';

    return array(
        'username' => $username,
        'secret'   => $secret,
        'uri'      => $uri,
    );
}

/**
 * Confirm a pending TOTP enrollment before enforcing it.
 *
 * @param string $username Username.
 * @param string $code Current code.
 * @return array<int, string>|false Plain recovery codes, or false.
 */
function wl4y_confirm_totp_enrollment( $username, $code ) {
    $pending = wl4y_pending_totp();
    if ( !isset( $pending[ $username ]['secret'] ) ) {
        return false;
    }

    $secret  = wl4y_decrypt_totp_secret( $pending[ $username ]['secret'] );
    $counter = $secret !== false ? wl4y_verify_totp_code( $secret, trim( $code ) ) : false;
    if ( $counter === false ) {
        return false;
    }

    $recovery          = wl4y_generate_recovery_codes();
    $users             = wl4y_totp_users();
    $users[ $username ] = array(
        'enabled'        => true,
        'secret'         => $pending[ $username ]['secret'],
        'last_counter'   => $counter,
        'recovery_codes' => $recovery['hashes'],
        'enabled_at'     => wl4y_utc_datetime(),
    );
    wl4y_save_totp_users( $users );

    unset( $pending[ $username ] );
    yourls_update_option( 'wl4y_totp_pending', $pending );
    return $recovery['plain'];
}

/**
 * Disable TOTP for one configured user.
 *
 * @param string $username Username.
 * @return bool
 */
function wl4y_disable_totp( $username ) {
    $users = wl4y_totp_users();
    if ( !isset( $users[ $username ] ) ) {
        return false;
    }

    unset( $users[ $username ] );
    return wl4y_save_totp_users( $users );
}

/**
 * Replace recovery codes for an enabled user.
 *
 * @param string $username Username.
 * @return array<int, string>|false Plain recovery codes, or false.
 */
function wl4y_regenerate_recovery_codes( $username ) {
    $users = wl4y_totp_users();
    if ( !isset( $users[ $username ] ) || empty( $users[ $username ]['enabled'] ) ) {
        return false;
    }

    $recovery                            = wl4y_generate_recovery_codes();
    $users[ $username ]['recovery_codes'] = $recovery['hashes'];
    wl4y_save_totp_users( $users );
    return $recovery['plain'];
}
