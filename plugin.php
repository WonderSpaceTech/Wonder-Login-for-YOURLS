<?php
/*
Plugin Name: Wonder Login for YOURLS
Plugin URI: https://github.com/WonderSpaceTech/Wonder-Login-for-YOURLS
Description: Login auditing, IP/user lockouts, allowlists, blocklists, and optional TOTP two-factor authentication.
Version: 1.0
Author: Wonder
Author URI: https://github.com/WonderSpaceTech/Wonder-Login-for-YOURLS
*/

// No direct call.
if ( !defined( 'YOURLS_ABSPATH' ) ) {
    die();
}

define( 'WL4Y_VERSION', '1.0' );
define( 'WL4Y_TEXTDOMAIN', 'wonder-login-for-yourls' );
define( 'WL4Y_PLUGIN_DIR', dirname( __FILE__ ) );

require_once WL4Y_PLUGIN_DIR . '/includes/core.php';
require_once WL4Y_PLUGIN_DIR . '/includes/auth.php';
require_once WL4Y_PLUGIN_DIR . '/includes/admin.php';

yourls_add_action( 'plugins_loaded', 'wl4y_bootstrap' );
yourls_add_action( 'activated_wonder-login-for-yourls/plugin.php', 'wl4y_activate' );

/**
 * Register hooks only after every plugin has loaded.
 *
 * @return void
 */
function wl4y_bootstrap() {
    yourls_load_custom_textdomain( WL4Y_TEXTDOMAIN, WL4Y_PLUGIN_DIR . '/translations' );
    wl4y_maybe_upgrade();
    wl4y_maybe_cleanup();

    yourls_register_plugin_page(
        'wl4y-login-security',
        yourls__( 'Login Security', WL4Y_TEXTDOMAIN ),
        'wl4y_render_admin_page'
    );

    yourls_add_action( 'login_form_bottom', 'wl4y_render_login_field' );
    yourls_add_filter( 'is_valid_user', 'wl4y_filter_is_valid_user' );
    yourls_add_action( 'login', 'wl4y_on_login_success' );
    yourls_add_action( 'login_failed', 'wl4y_on_login_failed' );
}

/**
 * Install storage when the expected plugin path is activated.
 * Lazy schema upgrades in wl4y_bootstrap() also cover renamed plugin folders.
 *
 * @return void
 */
function wl4y_activate() {
    wl4y_install();
}
