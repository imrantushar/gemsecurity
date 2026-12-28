<?php
namespace GemSecurity\Rest;

use GemSecurity\Installer;
use GemSecurity\Modules\AdminGuard;
use GemSecurity\Security\SiteGuard;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Settings REST controller.
 */
class Settings {

	/** Messages for the person saving (what was changed on their behalf). */
	private static $notices = [];

	/**
	 * Field type map used for sanitisation. Anything not listed is ignored.
	 */
	private static function schema() {
		$schema = [
			// Firewall / hardening.
			'firewall_enabled'              => 'bool',
			'ip_blocklist'                  => 'ip_list',
			'ip_safelist'                   => 'ip_list',
			'plugin_lock_enabled'           => 'bool',
			'uploads_disabled'              => 'bool',
			// Real-IP resolution: which upstream proxies/CDNs, if any, are
			// trusted to supply the visitor's IP via forwarding headers.
			// Everyone else always resolves to the raw REMOTE_ADDR — see
			// Helper::get_ip_address().
			'trust_cloudflare_ip'           => 'bool',
			'trusted_proxies'               => 'ip_list',
			'xmlrpc_disabled'               => 'bool',
			'disable_file_editing'          => 'bool',
			'block_author_enumeration'      => 'bool',
			'disable_user_rest'             => 'bool',
			'hide_wp_version'               => 'bool',
			'protect_core_files_enabled'    => 'bool',
			'comments_disabled'             => 'bool',

			// Login security.
			'login_attempts_enabled'        => 'bool',
			'login_attempts_limit'          => 'int',
			'login_lockout_duration'        => 'int',
			'admin_login_alert_enabled'     => 'bool',
			'admin_session_timeout_enabled' => 'bool',
			'admin_session_timeout_hours'   => 'int',

			// Admin whitelist guard.
			'admin_whitelist_enabled'       => 'bool',
			'admin_whitelist'               => 'email_list',
			'rogue_admin_action'            => 'enum:demote,delete',
			'notify_on_rogue_admin'         => 'bool',
			'hidden_admin_detection'        => 'bool',
			'notify_on_hidden_admin'        => 'bool',

			// Scanner.
			'scanner_auto_scan'             => 'bool',
			'file_watcher_enabled'          => 'bool',
			'link_scanner_enabled'          => 'bool',
			'link_blocklist'                => 'domain_list',
			'link_allowlist'                => 'domain_list',

			// Logs / audit.
			'logs_retention_days'           => 'int',
			'audit_log_enabled'             => 'bool',
			'audit_content'                 => 'bool',
			'audit_plugins_themes'          => 'bool',
			'audit_users'                   => 'bool',
			'audit_settings'                => 'bool',
			'log_hash_chain_enabled'        => 'bool',
			'siem_enabled'                  => 'bool',
			'siem_endpoint'                 => 'text',
			'siem_syslog'                   => 'bool',
			'siem_min_severity'             => 'enum:info,notice,warning,critical',

			// Security headers.
			'security_headers_enabled'      => 'bool',
			'header_x_frame_options'        => 'enum:SAMEORIGIN,DENY,off',
			'header_x_content_type_options' => 'bool',
			'header_referrer_policy'        => 'text',
			'header_permissions_policy'     => 'text',
			'header_hsts_enabled'           => 'bool',
			'header_hsts_max_age'           => 'int',
			'header_hsts_subdomains'        => 'bool',
			'header_hsts_preload'           => 'bool',
			'header_csp_enabled'            => 'bool',
			'header_csp_value'              => 'textarea',
			'header_csp_report_only'        => 'bool',
			'header_csp_report'             => 'bool',
			'securitytxt_enabled'           => 'bool',
			'securitytxt_contact'           => 'text',
			'securitytxt_expires'           => 'text',
			'securitytxt_policy'            => 'text',

			// CAPTCHA.
			'captcha_enabled'               => 'bool',
			'captcha_provider'              => 'enum:recaptcha_v2,recaptcha_v3,hcaptcha,turnstile',
			'captcha_site_key'              => 'text',
			'captcha_secret_key'            => 'text',
			'captcha_on_login'              => 'bool',
			'captcha_on_register'           => 'bool',
			'captcha_on_lostpassword'       => 'bool',
			'captcha_on_comments'           => 'bool',
			'captcha_v3_threshold'          => 'float',
			'antispam_enabled'              => 'bool',
			'antispam_min_seconds'          => 'int',
			'antispam_heuristics'           => 'bool',
			'antispam_max_links'            => 'int',
			'antispam_keywords'             => 'array',

			// Two-factor.
			'two_factor_enabled'            => 'bool',
			'two_factor_enforced_roles'     => 'slug_list',

			// Passkeys.
			'passkeys_enabled'              => 'bool',
			'passkeys_roles'                => 'slug_list',
			'passkeys_usernameless'         => 'bool',

			// Social / OAuth login.
			'social_login_enabled'          => 'bool',
			'social_allow_registration'     => 'bool',
			'social_link_by_email'          => 'bool',
			'social_link_excluded_roles'    => 'slug_list',
			'social_default_role'           => 'text',
			'social_google_enabled'         => 'bool',
			'social_google_client_id'       => 'text',
			'social_google_client_secret'   => 'text',
			'social_facebook_enabled'       => 'bool',
			'social_facebook_client_id'     => 'text',
			'social_facebook_client_secret' => 'text',
			'social_github_enabled'         => 'bool',
			'social_github_client_id'       => 'text',
			'social_github_client_secret'   => 'text',
			'social_twitter_enabled'        => 'bool',
			'social_twitter_client_id'      => 'text',
			'social_twitter_client_secret'  => 'text',

			// Magic login.
			'magic_login_enabled'           => 'bool',
			'magic_login_expiry'            => 'int',
			'magic_login_allow_admins'      => 'bool',
			'magic_login_roles'             => 'slug_list',
			'magic_login_require_2fa'       => 'bool',

			// Temporary access notifications.
			'temp_access_notify_created'    => 'bool',
			'temp_access_notify_revoked'    => 'bool',

			// API & access hardening.
			'rest_rate_limit_enabled'       => 'bool',
			'rest_rate_limit_max'           => 'int',
			'rest_rate_limit_window'        => 'int',
			'app_pw_disabled'               => 'bool',
			'app_pw_alert_on_create'        => 'bool',
			'app_pw_max_age_days'           => 'int',
			'login_errors_generic'          => 'bool',

			// Virtual patching.
			'virtual_patch_enabled'         => 'bool',

			// Payment-page integrity.
			'payment_integrity_enabled'     => 'bool',
			'payment_page_ids'              => 'array',

			// Monitoring.
			'monitoring_enabled'            => 'bool',

			// Vulnerability scanner.
			'vuln_scan_enabled'             => 'bool',

			// WAF / threat defense.
			'waf_enabled'                   => 'bool',
			'waf_block_sqli'                => 'bool',
			'waf_block_xss'                 => 'bool',
			'waf_block_lfi'                 => 'bool',
			'waf_block_rce'                 => 'bool',
			'waf_inspect_body'              => 'bool',
			'rate_limit_enabled'            => 'bool',
			'rate_limit_max'                => 'int',
			'rate_limit_window'             => 'int',
			'throttle_404_enabled'          => 'bool',
			'throttle_404_max'              => 'int',
			'throttle_404_window'           => 'int',
			'block_bad_bots'                => 'bool',
			'block_empty_ua'                => 'bool',
			'block_ai_crawlers'             => 'bool',
			'verify_search_bots'            => 'bool',
			'bot_blocklist'                 => 'array',
			'mu_loader_enabled'             => 'bool',
			'autoban_enabled'               => 'bool',
			'autoban_threshold'             => 'int',
			'autoban_window'                => 'int',
			'autoban_duration'              => 'int',
			'anomaly_detection_enabled'     => 'bool',
			'anomaly_threshold'             => 'int',
			'credential_stuffing_enabled'   => 'bool',
			'credential_stuffing_threshold' => 'int',
			'live_traffic_enabled'          => 'bool',

			// Password policy.
			'password_policy_enabled'       => 'bool',
			'password_min_length'           => 'int',
			'password_require_complexity'   => 'bool',
			'password_check_breached'       => 'bool',
			// Forced password rotation.
			'password_rotation_enabled'     => 'bool',
			'password_rotation_days'        => 'int',
			'password_rotation_roles'       => 'array',
			'password_expiry_days'          => 'int',

			// Sessions.
			'idle_timeout_enabled'          => 'bool',
			'idle_timeout_minutes'          => 'int',

			// Custom login URL.
			'custom_login_enabled'          => 'bool',
			'custom_login_slug'             => 'login_slug',
			'custom_login_public_page'      => 'int',
			'login_honeypot_enabled'        => 'bool',
			'trusted_devices_enabled'       => 'bool',
			'trusted_devices_alert'         => 'bool',
			'magic_link_enabled'            => 'bool',

			// Alerts + digest.
			'alerts_enabled'                => 'bool',
			'alert_min_severity'            => 'enum:critical,warning,notice',
			'alert_to_email'                => 'email',
			'alert_slack_webhook'           => 'url',
			'alert_telegram_token'          => 'text',
			'alert_telegram_chat'           => 'text',
			'alert_webhook_url'             => 'url',
			'digest_enabled'                => 'bool',
			// Daily morning report.
			'daily_report_enabled'          => 'bool',
			'daily_report_hour'             => 'int',

			// Lockdown + backup.
			'lockdown_enabled'              => 'bool',
			'delete_data_on_uninstall'      => 'bool',
			'lockdown_message'              => 'textarea',
			'backup_before_updates'         => 'bool',

			// Geolocation.
			'geo_enabled'                   => 'bool',
			'geo_whitelist_login_enabled'   => 'bool',
			'geo_block_site_enabled'        => 'bool',
			'geo_block_unknown'             => 'bool',
			'geo_whitelist_block_admins'    => 'bool',
			'geo_allowed_countries'         => 'country_list',
			'geo_mode'                      => 'enum:allow,block',
			'geo_blocked_countries'         => 'country_list',
			'geo_admin_restrict_enabled'    => 'bool',
			'geo_admin_countries'           => 'country_list',
			'geo_user_lock_enabled'         => 'bool',
			'geo_user_lock_action'          => 'enum:verify,block',
		];

		/**
		 * Allow addons (Pro) to register their own settings keys + sanitiser
		 * types. Values use the same type tokens as the core schema
		 * (bool, int, float, text, textarea, email, *_list, enum:a,b).
		 *
		 * @param array $schema
		 */
		return apply_filters( 'gemsecurity/settings_schema', $schema );
	}

	/**
	 * GET /settings
	 */
	public static function get() {
		$settings = get_option( GEMSECURITY_SETTINGS_NAME, [] );
		if ( ! is_array( $settings ) ) {
			$settings = [];
		}
		$settings = array_merge( Installer::default_settings(), $settings );

		return rest_ensure_response( [
			'success'  => true,
			'settings' => $settings,
		] );
	}

	/**
	 * POST /settings
	 *
	 * @param \WP_REST_Request $request
	 */
	public static function save( $request ) {
		$incoming = $request->get_param( 'settings' );
		if ( ! is_array( $incoming ) ) {
			$incoming = $request->get_json_params();
			$incoming = isset( $incoming['settings'] ) ? $incoming['settings'] : [];
		}

		$settings = self::apply( (array) $incoming, (string) $request->get_param( 'source' ) );

		return rest_ensure_response( [
			'success'  => true,
			'settings' => $settings,
			'notices'  => self::$notices,
		] );
	}

	/**
	 * Sanitize, guard, store and audit-log a settings change.
	 *
	 * The one path every write takes — the settings screen, one-click fixes,
	 * Pro's import — so the safety guards below cannot be skipped by writing
	 * the option directly.
	 *
	 * @param array  $incoming Raw values, keyed by setting.
	 * @param string $source   save | instant | quick_fix | undo | import
	 * @return array The stored settings.
	 */
	public static function apply( array $incoming, $source = 'save' ) {
		self::$notices = [];
		$current = get_option( GEMSECURITY_SETTINGS_NAME, [] );
		if ( ! is_array( $current ) ) {
			$current = [];
		}
		$current = array_merge( Installer::default_settings(), $current );

		$was_whitelist_enabled = ! empty( $current['admin_whitelist_enabled'] );
		$was_mu_enabled        = ! empty( $current['mu_loader_enabled'] );
		$was_core_rules        = ! empty( $current['protect_core_files_enabled'] );

		$merged = array_merge( $current, self::sanitize_all( $incoming ) );

		// An administrator must not be able to block their own address: the
		// next request they make (or the login page) would be refused.
		if ( ! ( defined( 'WP_CLI' ) && WP_CLI ) && ! wp_doing_cron() && ! empty( $merged['ip_blocklist'] ) ) {
			$mine = \GemSecurity\Helper::get_ip_address();
			if ( ! SiteGuard::ip_safelisted( $mine ) && ! in_array( $mine, (array) $merged['ip_safelist'], true ) ) {
				list( $merged['ip_blocklist'], $removed ) = SiteGuard::without_ip( (array) $merged['ip_blocklist'], $mine );
				if ( $removed ) {
					self::$notices[] = sprintf(
						/* translators: %s: the administrator's IP address. */
						__( '%s is your own IP address, so it was not added to the blocklist. Blocking it would lock you out.', 'gemsecurity' ),
						$mine
					);
				}
			}
		}

		// Same for the administrator country list: if it does not include the
		// country the administrator is in right now, their next sign-in would
		// be refused. Add it. (Unknown / private addresses give '' and are skipped.)
		if (
			! ( defined( 'WP_CLI' ) && WP_CLI ) && ! wp_doing_cron()
			&& ! empty( $merged['geo_admin_restrict_enabled'] ) && ! empty( $merged['geo_admin_countries'] )
		) {
			$my_country = \GemSecurity\Security\Geo::current_country();
			$countries  = array_map( 'strtoupper', (array) $merged['geo_admin_countries'] );
			if ( '' !== $my_country && ! in_array( $my_country, $countries, true ) ) {
				$countries[]                    = $my_country;
				$merged['geo_admin_countries'] = array_values( $countries );
				self::$notices[]                = sprintf(
					/* translators: %s: the administrator's country code. */
					__( 'Your own country (%s) was added to the administrator country list. Without it you could not sign in again.', 'gemsecurity' ),
					$my_country
				);
			}
		}

		$merged = SiteGuard::guard_lock_settings( $current, $merged );

		list( $merged, $held ) = SiteGuard::guard_protected( $current, $merged );
		if ( $held ) {
			self::$notices[] = __( 'GemSecurity is locked, so some security settings were not changed. Unlock it on the Firewall page (password and emailed code) first.', 'gemsecurity' );
		}

		// When the whitelist guard is switched on and the list is empty, seed it
		// with every current administrator so no legitimate admin is removed.
		$now_enabled = ! empty( $merged['admin_whitelist_enabled'] );
		if ( $now_enabled && ! $was_whitelist_enabled && empty( $merged['admin_whitelist'] ) ) {
			$merged['admin_whitelist'] = AdminGuard::current_admin_emails();
		}

		// An imported whitelist was written for another site and names none of
		// this site's administrators — enforcing it as-is would treat every one
		// of them as rogue. Keep this site's current admins on the list.
		if ( $now_enabled && 'import' === $source ) {
			$merged['admin_whitelist'] = array_values( array_unique( array_merge(
				(array) $merged['admin_whitelist'],
				AdminGuard::current_admin_emails()
			) ) );
		}

		// A custom login URL with no usable slug is not a custom login URL. The
		// module bails out when the slug is empty, so leaving the switch on
		// would show the login page as hidden while wp-login.php stayed wide
		// open — the one state this feature must never report.
		if ( ! empty( $merged['custom_login_enabled'] ) && '' === trim( (string) $merged['custom_login_slug'] ) ) {
			$merged['custom_login_enabled'] = false;
		}

		// Install/remove the extended-protection mu-plugin when toggled.
		$now_mu = ! empty( $merged['mu_loader_enabled'] );
		if ( $now_mu !== $was_mu_enabled ) {
			/**
			 * Install or remove the extended-protection mu-plugin (GemSecurity Pro).
			 *
			 * @param bool $ok      Whether the file now matches the request.
			 * @param bool $enabled Requested state.
			 */
			$ok = (bool) apply_filters( 'gemsecurity/extended_protection_sync', false, $now_mu );
			if ( ! $ok ) {
				// Couldn't write the file — reflect reality so the UI doesn't lie.
				$merged['mu_loader_enabled'] = is_file( trailingslashit( \GemSecurity\Security\PluginGuard::mu_dir() ) . \GemSecurity\Security\PluginGuard::EXTENDED_FILE );
			}
		}

		// Write/remove the wp-config, error-log and wp-admin/includes rules.
		$now_core_rules = ! empty( $merged['protect_core_files_enabled'] );
		if ( $now_core_rules !== $was_core_rules && ! \GemSecurity\Security\CoreFileRules::sync( $now_core_rules ) ) {
			// .htaccess not writable — keep the switch truthful.
			$merged['protect_core_files_enabled'] = \GemSecurity\Security\CoreFileRules::installed();
		}

		update_option( GEMSECURITY_SETTINGS_NAME, $merged );

		self::log_changes( $current, $merged, $source );

		return $merged;
	}

	/**
	 * Audit-log what a save changed and how (save bar, instant switch,
	 * one-click score fix, undo). Values are only shown for on/off switches —
	 * other settings can hold webhook URLs or keys, so only their names go in.
	 *
	 * @param array  $before
	 * @param array  $after
	 * @param string $source
	 */
	private static function log_changes( $before, $after, $source ) {
		$parts = [];
		$keys  = [];
		foreach ( $after as $key => $value ) {
			$old = array_key_exists( $key, $before ) ? $before[ $key ] : null;
			if ( $old === $value ) {
				continue;
			}
			$keys[] = $key;
			if ( is_bool( $value ) ) {
				$parts[] = $key . ( $value ? ' → on' : ' → off' );
			} else {
				$parts[] = $key;
			}
		}
		if ( ! $parts ) {
			return;
		}

		$labels = [
			'quick_fix' => __( 'one-click fix', 'gemsecurity' ),
			'undo'      => __( 'undo of a one-click fix', 'gemsecurity' ),
			'instant'   => __( 'instant switch', 'gemsecurity' ),
			'save'      => __( 'settings save', 'gemsecurity' ),
			'import'    => __( 'settings import', 'gemsecurity' ),
		];
		$via = isset( $labels[ $source ] ) ? $labels[ $source ] : $labels['save'];

		\GemSecurity\Logger::log(
			'settings_changed',
			sprintf(
				/* translators: 1: how it was changed, 2: changed setting keys */
				__( 'Settings changed via %1$s: %2$s', 'gemsecurity' ),
				$via,
				implode( ', ', $parts )
			),
			\GemSecurity\Logger::SEVERITY_INFO,
			[ 'context' => [ 'source' => $source ?: 'save', 'keys' => $keys ] ]
		);
	}

	/* --------------------------------------------------------------------- */
	/* Sanitisers                                                             */
	/* --------------------------------------------------------------------- */

	/**
	 * Run all incoming values through the schema sanitizers, returning only known keys.
	 *
	 * Public: also used by GemSecurity Pro's settings import (Rest::import_settings()
	 * in gemsecurity-pro), so an imported settings file goes through the same
	 * type coercion as a normal POST /settings save rather than storing raw
	 * values straight from the uploaded file.
	 *
	 * @param array $incoming
	 * @return array
	 */
	public static function sanitize_all( array $incoming ): array {
		$clean = [];
		foreach ( self::schema() as $key => $type ) {
			if ( ! array_key_exists( $key, $incoming ) ) {
				continue;
			}
			$clean[ $key ] = self::sanitize( $type, $incoming[ $key ] );
		}
		return $clean;
	}

	private static function sanitize( $type, $value ) {
		if ( 0 === strpos( $type, 'enum:' ) ) {
			$allowed = explode( ',', substr( $type, 5 ) );
			$value   = sanitize_text_field( (string) $value );
			return in_array( $value, $allowed, true ) ? $value : $allowed[0];
		}

		switch ( $type ) {
			case 'bool':
				return (bool) rest_sanitize_boolean( $value );

			case 'int':
				return max( 0, absint( $value ) );

			case 'float':
				return max( 0, (float) $value );

			case 'array':
				$list = is_array( $value ) ? $value : [];
				$out  = [];
				foreach ( $list as $item ) {
					$item = sanitize_text_field( (string) $item );
					if ( '' !== $item ) {
						$out[] = $item;
					}
				}
				return array_values( $out );

			case 'textarea':
				return sanitize_textarea_field( (string) $value );

			case 'login_slug':
				// Store exactly what CustomLogin will serve. It runs the value
				// through sanitize_title() at boot, so anything with a space,
				// a capital or an accent used to be stored raw, previewed raw,
				// and then served from a different address — bookmark the one
				// the screen showed you and you get a 404 from a site whose
				// wp-login.php is now hidden too.
				$slug = sanitize_title( (string) $value );
				// Addresses WordPress already owns. Taking one of these either
				// shadows the admin or produces a login page nobody can reach.
				$reserved = [
					'wp-admin', 'wp-login', 'wp-content', 'wp-includes',
					'wp-json', 'admin', 'login', 'feed', 'trackback',
				];
				return in_array( $slug, $reserved, true ) ? '' : $slug;

			case 'slug_list':
				$list = self::to_array( $value );
				$out  = [];
				foreach ( $list as $item ) {
					$slug = sanitize_key( trim( (string) $item ) );
					if ( '' !== $slug ) {
						$out[] = $slug;
					}
				}
				return array_values( array_unique( $out ) );

			case 'domain_list':
				$list = self::to_array( $value );
				$out  = [];
				foreach ( $list as $item ) {
					$host = \GemSecurity\Modules\LinkScanner::normalise_host( (string) $item );
					// Keep only plausible hostnames (a dot and valid characters).
					if ( '' !== $host && false !== strpos( $host, '.' ) && preg_match( '/^[a-z0-9.\-]+$/', $host ) ) {
						$out[] = $host;
					}
				}
				return array_values( array_unique( $out ) );

			case 'country_list':
				$list = self::to_array( $value );
				$out  = [];
				foreach ( $list as $item ) {
					$code = strtoupper( substr( trim( (string) $item ), 0, 2 ) );
					if ( preg_match( '/^[A-Z]{2}$/', $code ) && ! in_array( $code, $out, true ) ) {
						$out[] = $code;
					}
				}
				return $out;

			case 'url':
				// An outbound webhook: http(s) only, and nothing that resolves to a
				// loopback, private or link-local address (SSRF). Blank clears it.
				$value = esc_url_raw( trim( (string) $value ), [ 'http', 'https' ] );
				return '' !== $value && wp_http_validate_url( $value ) ? $value : '';

			case 'email':
				$value = sanitize_email( (string) $value );
				return is_email( $value ) ? $value : '';

			case 'email_list':
				$list = self::to_array( $value );
				$out  = [];
				foreach ( $list as $item ) {
					$email = sanitize_email( trim( (string) $item ) );
					if ( is_email( $email ) ) {
						$out[] = strtolower( $email );
					}
				}
				return array_values( array_unique( $out ) );

			case 'ip_list':
				$list = self::to_array( $value );
				$out  = [];
				foreach ( $list as $item ) {
					$ip = trim( (string) $item );
					if ( '' === $ip ) {
						continue;
					}
					// Allow plain IPs and CIDR ranges.
					if ( false !== strpos( $ip, '/' ) ) {
						list( $addr, $prefix ) = explode( '/', $ip, 2 );
						$max_prefix = false !== strpos( $addr, ':' ) ? 128 : 32;
						if ( filter_var( $addr, FILTER_VALIDATE_IP ) && ctype_digit( $prefix ) && (int) $prefix <= $max_prefix ) {
							$out[] = $ip;
						}
					} elseif ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
						$out[] = $ip;
					}
				}
				return array_values( array_unique( $out ) );

			default:
				return sanitize_text_field( (string) $value );
		}
	}

	/**
	 * Accept either an array or a newline/comma separated string.
	 *
	 * @param mixed $value
	 * @return array
	 */
	private static function to_array( $value ) {
		if ( is_array( $value ) ) {
			return $value;
		}
		return preg_split( '/[\r\n,]+/', (string) $value );
	}
}
