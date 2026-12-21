<?php
namespace GemSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Helper {

	/**
	 * In-request cache of the settings option. The plugin reads settings ~100×
	 * per request across its modules; caching avoids re-resolving the option
	 * each time. Invalidated on save via update_option_/add_option_ hooks.
	 *
	 * @var array|null
	 */
	private static $settings_cache = null;

	public static function get_time() {
		return time() + ( get_option( 'gmt_offset' ) * HOUR_IN_SECONDS );
	}

	/**
	 * Decode a hex-encoded scanner signature / WAF pattern.
	 *
	 * The malware-scanner, file-scanner and WAF rule tables necessarily contain
	 * the same plain-text markers that real malware does (web-shell names,
	 * obfuscation chains, attack regexes). Shipped verbatim, those literals make
	 * the plugin archive itself trip third-party antivirus/heuristic scanners
	 * (e.g. Google Drive, Slack), so we store them hex-encoded and reassemble
	 * the patterns here at runtime. This changes nothing about how the scanners
	 * behave — it only keeps the distributable from self-flagging.
	 *
	 * @param string $hex Hex-encoded literal.
	 * @return string Decoded pattern.
	 */
	public static function sig( $hex ) {
		return (string) hex2bin( $hex );
	}

	/**
	 * Sign a short-lived payload for a round trip through the browser.
	 *
	 * Login flows park their state in a transient and read it back on the next
	 * request. That breaks quietly wherever the two requests are not served by
	 * the same cache — a per-process object cache, a second app server, a flush
	 * mid-flow — and the visitor just lands back on the login form with nothing
	 * logged. A signed cookie carries the same payload through the browser so
	 * the flow can complete without shared server-side storage.
	 *
	 * The value is signed, not encrypted: never put anything in it that the
	 * user may not see.
	 *
	 * @param array $data
	 * @return string
	 */
	public static function sign_payload( array $data ) {
		$data['_t'] = time();
		$json       = wp_json_encode( $data );

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
		return base64_encode( $json ) . '.' . hash_hmac( 'sha256', $json, wp_salt( 'auth' ) );
	}

	/**
	 * Verify and decode a payload produced by sign_payload().
	 *
	 * @param string $value
	 * @param int    $max_age Seconds the payload stays valid.
	 * @return array|false
	 */
	public static function verify_signed_payload( $value, $max_age = 600 ) {
		$parts = explode( '.', (string) $value );
		if ( 2 !== count( $parts ) ) {
			return false;
		}

		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		$json = base64_decode( $parts[0], true );
		if ( false === $json || ! hash_equals( hash_hmac( 'sha256', $json, wp_salt( 'auth' ) ), $parts[1] ) ) {
			return false;
		}

		$data = json_decode( $json, true );
		if ( ! is_array( $data ) || empty( $data['_t'] ) || ( time() - (int) $data['_t'] ) > $max_age ) {
			return false;
		}

		unset( $data['_t'] );
		return $data;
	}

	/**
	 * The full settings array, resolved once per request.
	 *
	 * @return array
	 */
	public static function get_settings() {
		if ( null === self::$settings_cache ) {
			$settings = get_option( GEMSECURITY_SETTINGS_NAME, [] );
			self::$settings_cache = is_array( $settings ) ? $settings : [];
		}
		return self::$settings_cache;
	}

	/**
	 * Drop the in-request settings cache (hooked on the option update/add).
	 */
	public static function flush_settings_cache() {
		self::$settings_cache = null;
	}

	/**
	 * Whether the GemSecurity Pro addon is active (and, later, licensed).
	 *
	 * The Pro plugin defines GEMSECURITY_PRO_VERSION when it loads; a license
	 * layer can additionally short-circuit the filter to false when expired.
	 *
	 * @return bool
	 */
	public static function is_pro_active() {
		return (bool) apply_filters( 'gemsecurity/is_pro_active', defined( 'GEMSECURITY_PRO_VERSION' ) );
	}

	/**
	 * Whether the GemBackup plugin is active. Backups are not part of
	 * GemSecurity; the features that use them (pre-update backup, roll back,
	 * the score's recent-backup check) only appear when this is true.
	 *
	 * @return bool
	 */
	public static function gembackup_active() {
		return (bool) apply_filters( 'gemsecurity/gembackup_active', class_exists( 'GemBackup', false ) && defined( 'GEMBACKUP_VERSION' ) );
	}

	/**
	 * Backs the public `gemsecurity/module_active` filter — the integration
	 * surface other plugins (e.g. Academy LMS) use to ask "is GemSecurity
	 * module X active?" without depending on GemSecurity's internal classes
	 * or data storage. Registered unconditionally in gemsecurity.php so it's
	 * queryable any time GemSecurity itself is active, regardless of which
	 * individual modules are on.
	 *
	 * `captcha` is special-cased: it is a Registry module like any other, but
	 * an active module there only means "the page exists and the class is
	 * loaded". The semantic an external caller actually wants is "is CAPTCHA
	 * protection challenging visitors right now", which additionally needs the
	 * feature switched on and a working key pair.
	 *
	 * @param bool   $default
	 * @param string $id
	 * @return bool
	 */
	public static function is_module_active( $default, $id ) {
		if ( 'captcha' === $id ) {
			return \GemSecurity\Modules\Registry::is_active( 'captcha' )
				&& self::get_setting( 'captcha_enabled', false )
				&& \GemSecurity\Modules\Captcha::is_configured();
		}
		$all = \GemSecurity\Modules\Registry::all();
		if ( ! isset( $all[ $id ] ) ) {
			// Unrecognized id — hand back the caller's own default rather than
			// asserting "inactive", so a caller passing `true` (to fail open)
			// isn't silently overridden.
			return $default;
		}
		return \GemSecurity\Modules\Registry::is_active( (string) $id );
	}

	/**
	 * Canonical registry of Pro-only features, keyed by the page/section key
	 * the UI uses. Single source of truth shared by PHP (menu badges + server
	 * gating) and the React app (nav badges + locked overlays).
	 *
	 * @return array<string,array{title:string,desc:string}>
	 */
	public static function get_pro_features() {
		// Derived from the registry so a module flagged `is_pro` is locked in
		// the UI automatically. Hand-maintaining this list let Pro modules
		// (virtual patching, payment integrity, incident response, monitoring)
		// render unlocked for free installs because nobody remembered to add
		// them here.
		$features = [];
		$labels   = \GemSecurity\Modules\Registry::labels();

		foreach ( \GemSecurity\Modules\Registry::all() as $id => $module ) {
			if ( empty( $module['is_pro'] ) ) {
				continue;
			}
			$features[ $module['page_slug'] ] = [
				'title' => isset( $labels[ $id ]['title'] ) ? $labels[ $id ]['title'] : $id,
				'desc'  => isset( $labels[ $id ]['desc'] ) ? $labels[ $id ]['desc'] : '',
			];
		}

		// Sections that are Pro but are not modules of their own: the malware
		// suite is a tab inside the (free) Scanner module.
		$features[ GEMSECURITY_PLUGIN_SLUG . '-malware' ] = [
			'title' => __( 'Malware Scan', 'gemsecurity' ),
			'desc'  => __( 'Signature malware scan, database injection scan, quarantine/restore and plugin integrity verification.', 'gemsecurity' ),
		];

		return apply_filters( 'gemsecurity/pro_features', $features );
	}

	/**
	 * Is a given page/section key a Pro feature?
	 *
	 * @param string $key
	 * @return bool
	 */
	public static function is_pro_feature( $key ) {
		return array_key_exists( $key, self::get_pro_features() );
	}

	/**
	 * Whether a Pro feature should be locked for the current install
	 * (i.e. it's a Pro feature AND Pro is not active).
	 *
	 * @param string $key
	 * @return bool
	 */
	public static function is_locked( $key ) {
		return self::is_pro_feature( $key ) && ! self::is_pro_active();
	}

	/**
	 * Upgrade/pricing URL for the Pro upsell.
	 *
	 * @return string
	 */
	public static function upgrade_url() {
		return apply_filters( 'gemsecurity/upgrade_url', 'https://gemsecurity.site/' );
	}

	/**
	 * Admin menu definition — derived from the module registry so only visible
	 * modules produce a menu item. Core and Pro modules are always visible (Pro
	 * as a locked upsell); other modules appear only when active. Shape is kept
	 * stable (page_slug => [parent_slug,title,capability,is_pro]) for menu.php
	 * and the localized React payload.
	 */
	public static function get_admin_menu_list() {
		$menu = [];

		// Labels are fetched here rather than from the registry itself: the
		// registry is read during plugins_loaded, and translating there loads a
		// text domain before init. This runs on admin_menu, which is safe.
		$labels = \GemSecurity\Modules\Registry::labels();

		foreach ( \GemSecurity\Modules\Registry::all() as $id => $module ) {
			if ( ! \GemSecurity\Modules\Registry::is_visible( $id ) ) {
				continue;
			}
			$menu[ $module['page_slug'] ] = [
				'parent_slug' => GEMSECURITY_PLUGIN_SLUG,
				'title'       => isset( $labels[ $id ]['title'] ) ? $labels[ $id ]['title'] : $id,
				'capability'  => 'manage_options',
				'is_pro'      => $module['is_pro'],
			];
		}

		return apply_filters( 'gemsecurity/admin_menu_list', $menu );
	}

	/**
	 * Returns true for both the top-level page and all subpages.
	 *
	 * @param string $hook
	 * @return bool
	 */
	public static function plugin_page_hook_suffix( $hook ) {
		if ( 'toplevel_page_' . GEMSECURITY_PLUGIN_SLUG === $hook ) {
			return true;
		}

		if ( strpos( $hook, '_page_' . GEMSECURITY_PLUGIN_SLUG ) !== false ) {
			return true;
		}

		return false;
	}

	/**
	 * Get a plugin setting value with optional fallback.
	 *
	 * @param string $key
	 * @param mixed  $default
	 * @return mixed
	 */
	public static function get_setting( $key, $default = null ) {
		$settings = self::get_settings();
		return isset( $settings[ $key ] ) ? $settings[ $key ] : $default;
	}

	/**
	 * Get the visitor's IP address.
	 *
	 * Forwarding headers (CF-Connecting-IP, X-Forwarded-For, X-Real-IP) are
	 * trivially spoofable by any client — trusting them unconditionally lets
	 * an attacker rotate their apparent IP on every request, bypassing login
	 * lockouts, IP bans and rate limits. They're only honoured when the
	 * connection is actually arriving from a proxy/CDN the site owner has
	 * explicitly trusted (Cloudflare, or a custom "trusted_proxies" list);
	 * every other request resolves to the raw REMOTE_ADDR, which cannot be
	 * forged without controlling that network hop.
	 *
	 * @return string
	 */
	public static function get_ip_address() {
		$remote_addr = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
		$remote_addr = filter_var( $remote_addr, FILTER_VALIDATE_IP ) ? $remote_addr : '0.0.0.0';

		if ( ! self::is_trusted_proxy( $remote_addr ) ) {
			return $remote_addr;
		}

		foreach ( [ 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ] as $key ) {
			if ( empty( $_SERVER[ $key ] ) ) {
				continue;
			}
			$chain = explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) );

			// A forwarding header can carry a multi-hop chain
			// ("client, proxy1, proxy2, ..."). Walk it right-to-left,
			// skipping any entry that is itself a trusted proxy, and take
			// the first one that isn't — never trust the leftmost entry
			// blindly, since a client can prepend a fake IP before the
			// chain reaches your real proxy.
			for ( $i = count( $chain ) - 1; $i >= 0; $i-- ) {
				$candidate = trim( $chain[ $i ] );
				if ( ! filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
					continue;
				}
				if ( self::is_trusted_proxy( $candidate ) ) {
					continue;
				}
				return $candidate;
			}
		}

		// Trusted proxy, but no usable header value — fall back to the
		// connection IP (the proxy's own address) rather than guessing.
		return $remote_addr;
	}

	/**
	 * Did this request arrive through a proxy/CDN the site trusts? Headers a
	 * CDN adds (visitor IP, visitor country) are only believable then; from
	 * anyone else they are just text the visitor typed.
	 *
	 * @return bool
	 */
	public static function request_via_trusted_proxy() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
		return filter_var( $remote, FILTER_VALIDATE_IP ) && self::is_trusted_proxy( $remote );
	}

	/**
	 * Whether $ip is a proxy/CDN edge this site has explicitly chosen to
	 * trust for forwarded-IP headers.
	 *
	 * @param string $ip
	 * @return bool
	 */
	private static function is_trusted_proxy( $ip ) {
		if ( '' === $ip || '0.0.0.0' === $ip ) {
			return false;
		}

		if ( self::get_setting( 'trust_cloudflare_ip', false ) ) {
			foreach ( self::cloudflare_ip_ranges() as $cidr ) {
				if ( self::ip_in_cidr( $ip, $cidr ) ) {
					return true;
				}
			}
		}

		foreach ( (array) self::get_setting( 'trusted_proxies', [] ) as $cidr ) {
			$cidr = trim( (string) $cidr );
			if ( '' !== $cidr && self::ip_in_cidr( $ip, $cidr ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Cloudflare's published edge IP ranges (https://www.cloudflare.com/ips/).
	 * Filterable so a site can correct/update the list without waiting on a
	 * plugin release if Cloudflare ever changes it.
	 *
	 * @return string[]
	 */
	private static function cloudflare_ip_ranges() {
		static $ranges = null;
		if ( null === $ranges ) {
			$ranges = apply_filters( 'gemsecurity/cloudflare_ip_ranges', [
				// IPv4.
				'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
				'141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
				'197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
				'104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
				// IPv6.
				'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
				'2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
			] );
		}
		return $ranges;
	}

	/**
	 * Whether $ip (IPv4 or IPv6) falls inside $cidr. A bare IP (no "/bits")
	 * is treated as an exact match.
	 *
	 * @param string $ip
	 * @param string $cidr
	 * @return bool
	 */
	private static function ip_in_cidr( $ip, $cidr ) {
		$parts  = explode( '/', $cidr, 2 );
		$subnet = $parts[0];

		$ip_bin     = @inet_pton( $ip );
		$subnet_bin = @inet_pton( $subnet );
		// False on invalid input; family mismatch (IPv4 vs IPv6) shows up as
		// different packed lengths — both are simply "no match".
		if ( false === $ip_bin || false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}

		$max_bits = strlen( $ip_bin ) * 8;
		// A non-numeric prefix ("1.2.3.4/abc") must not cast to 0, which would
		// match every address.
		if ( isset( $parts[1] ) && ! ctype_digit( $parts[1] ) ) {
			return false;
		}
		$bits = isset( $parts[1] ) ? (int) $parts[1] : $max_bits;
		if ( $bits < 0 || $bits > $max_bits ) {
			return false;
		}
		if ( 0 === $bits ) {
			return true; // 0.0.0.0/0 or ::/0 — matches everything.
		}

		$full_bytes = intdiv( $bits, 8 );
		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $subnet_bin, 0, $full_bytes ) ) {
			return false;
		}

		$remaining_bits = $bits % 8;
		if ( 0 === $remaining_bits ) {
			return true;
		}

		$mask = chr( ( 0xFF << ( 8 - $remaining_bits ) ) & 0xFF );
		return ( $ip_bin[ $full_bytes ] & $mask ) === ( $subnet_bin[ $full_bytes ] & $mask );
	}

	/**
	 * Sign-in paths that bypass the password form (magic link, social login)
	 * never reach the `authenticate` filter, so the guards hooked there would
	 * never see them. They call this instead.
	 *
	 * @param \WP_User $user
	 * @return \WP_User|\WP_Error
	 */
	public static function login_gate( $user ) {
		/**
		 * Veto a sign-in that did not go through the password form.
		 *
		 * @param \WP_User|\WP_Error $user
		 */
		return apply_filters( 'gemsecurity/login_gate', $user );
	}

	/**
	 * Sign-in rules that core's password form enforces on `authenticate` (forced
	 * password reset, country restrictions), for the ways in that never reach
	 * it: passkeys, emailed links and social login. Ask only once the visitor
	 * has proved who they are, as the reason may be shown to them.
	 *
	 * Separate from login_gate(), which also vets server-to-server tokens where
	 * the requester's country means nothing.
	 *
	 * @param \WP_User $user
	 * @return \WP_User|\WP_Error
	 */
	public static function passwordless_gate( $user ) {
		return apply_filters( 'gemsecurity/passwordless_login', $user );
	}

	/**
	 * Start a confirm step: a random value set as a SameSite=Strict cookie and
	 * returned for a hidden field. A form posted from another site arrives
	 * without the cookie, so it cannot sign the visitor in to someone else's
	 * account (login CSRF).
	 *
	 * @param string $name Short, unique name for this confirm step.
	 * @return string Value for the hidden field.
	 */
	public static function confirm_issue( $name ) {
		$value = bin2hex( random_bytes( 16 ) );
		if ( headers_sent() ) {
			return $value; // The check will fail and the step is shown again.
		}
		setcookie( 'gemsec_' . $name, $value, [
			'expires'  => time() + HOUR_IN_SECONDS,
			'path'     => SITECOOKIEPATH,
			'domain'   => COOKIE_DOMAIN,
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Strict',
		] );
		return $value;
	}

	/**
	 * Check (and clear) a confirm step started by {@see confirm_issue()}.
	 *
	 * @param string $name
	 * @param string $posted Value from the hidden field.
	 * @return bool
	 */
	public static function confirm_check( $name, $posted ) {
		$cookie = isset( $_COOKIE[ 'gemsec_' . $name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ 'gemsec_' . $name ] ) ) : '';
		if ( ! headers_sent() ) {
			setcookie( 'gemsec_' . $name, '', [ 'expires' => time() - HOUR_IN_SECONDS, 'path' => SITECOOKIEPATH, 'domain' => COOKIE_DOMAIN ] );
		}
		return '' !== $cookie && hash_equals( $cookie, (string) $posted );
	}
}
