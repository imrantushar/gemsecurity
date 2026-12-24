<?php
namespace GemSecurity\Integrations;

use GemSecurity\Helper;
use GemSecurity\Logger;
use GemSecurity\OptionStore;
use GemSecurity\Modules\Captcha;
use GemSecurity\Modules\Registry;
use GemSecurity\Modules\SocialLogin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * CAPTCHA and social login on Academy LMS's own forms.
 *
 * Academy used to ship both features itself (in Academy Pro). They now live
 * here only: this class draws the CAPTCHA on Academy's login, registration and
 * password-reset forms and checks it on Academy's REST routes, puts the social
 * buttons on the registration forms, finishes a student / instructor sign-up,
 * and copies the keys a site had saved in Academy once.
 *
 * Which forms get a CAPTCHA follows the same switches as wp-login.php
 * (captcha_on_login / captcha_on_register / captcha_on_lostpassword).
 */
class Academy {

	/** Meta flag: the one-time copy of Academy's saved keys has run. */
	const MIGRATED_META = 'academy_login_migrated';

	/** Meta: social providers copied from Academy that still need finishing. */
	const PENDING_META = 'academy_social_pending';

	/** Academy REST route => the setting that switches CAPTCHA on for it. */
	const CAPTCHA_ROUTES = [
		'/academy/v1/login'          => 'captcha_on_login',
		'/academy/v1/register'       => 'captcha_on_register',
		'/academy/v1/password-reset' => 'captcha_on_lostpassword',
	];

	/** Academy form hook => the setting that switches CAPTCHA on for it. */
	const CAPTCHA_FORMS = [
		'academy/templates/login_form_before_submit'          => 'captcha_on_login',
		'academy/templates/student_reg_form_before_submit'    => 'captcha_on_register',
		'academy/templates/instructor_reg_form_before_submit' => 'captcha_on_register',
		'academy/templates/password_reset_form_before_submit' => 'captcha_on_lostpassword',
	];

	public static function init() {
		if ( ! defined( 'ACADEMY_VERSION' ) ) {
			return;
		}
		$self = new self();

		// After Installer::maybe_upgrade() (init, 6) has merged the defaults.
		add_action( 'init', [ $self, 'maybe_migrate' ], 20 );
		add_action( 'admin_notices', [ $self, 'pending_notice' ] );
		add_action( 'wp_enqueue_scripts', [ $self, 'enqueue_for_popup' ], 100 );

		foreach ( array_keys( self::CAPTCHA_FORMS ) as $hook ) {
			add_action( $hook, [ $self, 'render_captcha' ] );
		}
		add_filter( 'rest_request_before_callbacks', [ $self, 'verify_captcha' ], 10, 3 );

		add_action( 'academy/templates/student_reg_form_end', [ $self, 'render_student_buttons' ] );
		add_action( 'academy/templates/instructor_reg_form_end', [ $self, 'render_instructor_buttons' ] );
		add_action( 'gemsecurity/social_login/role_registered', [ $self, 'complete_registration' ], 10, 2 );
	}

	/* ------------------------------------------------------------------ */
	/* Versions of Academy that still do this themselves                    */
	/* ------------------------------------------------------------------ */

	/** Academy Pro from before the move, with its own social login add-on. */
	private static function is_old_pro() {
		return class_exists( '\AcademyPro\Helper' )
			&& method_exists( '\AcademyPro\Helper', 'is_gemsecurity_social_login_active' );
	}

	/**
	 * Old Academy Pro *and* old Academy: Pro still draws and checks the CAPTCHA.
	 * A token can only be checked once, so checking it here too would refuse
	 * every login. A newer Academy switches Pro's own check off by itself.
	 */
	private static function pro_checks_captcha() {
		return self::is_old_pro()
			&& ! method_exists( '\Academy\Integration\GemSecurity', 'detach_outdated_pro_checks' );
	}

	/* ------------------------------------------------------------------ */
	/* CAPTCHA                                                             */
	/* ------------------------------------------------------------------ */

	/** @param string $setting One of the captcha_on_* keys. */
	private static function captcha_on( $setting ) {
		return Helper::is_module_active( false, 'captcha' )
			&& Helper::get_setting( $setting, 'captcha_on_lostpassword' !== $setting )
			&& ! self::pro_checks_captcha();
	}

	/** Draw the widget placeholder; academy-captcha.js turns it into a widget. */
	public function render_captcha() {
		$hook = current_action();
		if ( ! isset( self::CAPTCHA_FORMS[ $hook ] ) || ! self::captcha_on( self::CAPTCHA_FORMS[ $hook ] ) ) {
			return;
		}
		$this->enqueue_captcha();

		$provider = ( new Captcha() )->provider();
		if ( $provider['v3'] ) {
			printf( '<input type="hidden" name="%s" class="gs-academy-captcha-token" value="" />', esc_attr( $provider['field'] ) );
			return;
		}
		echo '<div class="academy-form-group"><div class="gs-academy-captcha"></div></div>';
	}

	/**
	 * Check the token before Academy handles a login, registration or password
	 * reset, so a request without a valid one never reaches the user lookup.
	 *
	 * @param mixed            $response
	 * @param array            $handler
	 * @param \WP_REST_Request $request
	 * @return mixed
	 */
	public function verify_captcha( $response, $handler, $request ) {
		// WordPress matches routes case-insensitively, so compare the same way.
		$route = strtolower( untrailingslashit( $request->get_route() ) );
		if ( is_wp_error( $response ) || 'POST' !== $request->get_method() || ! isset( self::CAPTCHA_ROUTES[ $route ] ) ) {
			return $response;
		}
		if ( ! self::captcha_on( self::CAPTCHA_ROUTES[ $route ] ) ) {
			return $response;
		}

		$captcha  = new Captcha();
		$provider = $captcha->provider();
		$token    = $request->get_param( $provider['field'] );
		if ( $captcha->verify_token( is_string( $token ) ? sanitize_text_field( $token ) : '' ) ) {
			return $response;
		}

		Logger::log(
			'academy_captcha_failed',
			sprintf( 'CAPTCHA verification failed on Academy: %s.', basename( $route ) ),
			Logger::SEVERITY_NOTICE,
			[ 'user_id' => 0 ]
		);
		return new \WP_Error(
			'gemsecurity_captcha',
			__( 'Please complete the CAPTCHA challenge.', 'gemsecurity' ),
			[ 'status' => 403 ]
		);
	}

	private function enqueue_captcha() {
		if ( wp_script_is( 'gemsecurity-academy-captcha', 'enqueued' ) ) {
			return;
		}
		$provider = ( new Captcha() )->provider();
		$site_key = Helper::get_setting( 'captcha_site_key', '' );

		wp_enqueue_script( 'gemsecurity-academy-captcha', GEMSECURITY_ASSETS_URI . 'js/academy-captcha.js', [], GEMSECURITY_VERSION, true );
		wp_add_inline_script(
			'gemsecurity-academy-captcha',
			'window.gemsecAcademyCaptcha=' . wp_json_encode( [
				'siteKey' => $site_key,
				'v3'      => (bool) $provider['v3'],
				'api'     => [
					'g-recaptcha-response'  => 'grecaptcha',
					'h-captcha-response'    => 'hcaptcha',
					'cf-turnstile-response' => 'turnstile',
				][ $provider['field'] ],
				'src'     => $provider['v3'] ? $provider['script'] . rawurlencode( $site_key ) : $provider['script'] . '?render=explicit',
			] ) . ';',
			'before'
		);
	}

	/**
	 * Academy's login popup arrives over REST after the page has loaded, too
	 * late to enqueue anything, so load what it needs with the page. The
	 * provider's own script is only fetched once a form is really shown.
	 */
	public function enqueue_for_popup() {
		if ( is_user_logged_in() ) {
			return;
		}
		$handles = [ 'academy-common-scripts', 'academy-course-lessons-scripts', 'academy-course-php-render-lessons-scripts' ];
		if ( ! array_filter( $handles, 'wp_script_is' ) ) {
			return;
		}
		if ( self::captcha_on( 'captcha_on_login' ) ) {
			$this->enqueue_captcha();
		}
		if ( self::social_on() ) {
			wp_enqueue_style( 'gemsecurity-social', GEMSECURITY_ASSETS_URI . 'css/social-login.css', [], GEMSECURITY_VERSION );
		}
	}

	/* ------------------------------------------------------------------ */
	/* Social login                                                        */
	/* ------------------------------------------------------------------ */

	private static function social_on() {
		return Registry::is_active( 'social-login' ) && Helper::get_setting( 'social_login_enabled', false );
	}

	public function render_student_buttons() {
		$this->render_buttons( 'academy_student' );
	}

	/** Academy keeps a new instructor on 'subscriber' until they are approved. */
	public function render_instructor_buttons() {
		$this->render_buttons( 'subscriber' );
	}

	private function render_buttons( $role ) {
		if ( self::social_on() && ! self::is_old_pro() ) {
			( new SocialLogin() )->render_frontend( $role );
		}
	}

	/**
	 * Do for a social sign-up what Academy's own registration does after
	 * creating the user: its user meta, notifications and hooks.
	 *
	 * @param int    $user_id
	 * @param string $role    'academy_student' or 'subscriber' (instructor).
	 */
	public function complete_registration( $user_id, $role ) {
		if ( self::is_old_pro() || ! in_array( $role, [ 'academy_student', 'subscriber' ], true ) ) {
			return;
		}
		$type = 'subscriber' === $role ? 'instructor' : 'student';

		// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals -- Academy's own hooks.
		do_action( "academy/admin/after_register_{$type}", $user_id );

		update_user_meta( $user_id, 'is_academy_' . $type, \Academy\Helper::get_time() );
		if ( 'instructor' === $type ) {
			$user = get_user_by( 'id', $user_id );
			if ( $user ) {
				// They can study while the application is pending.
				$user->add_role( 'academy_student' );
			}
			update_user_meta( $user_id, 'academy_instructor_status', apply_filters( 'academy/admin/registration_instructor_status', 'pending' ) );
		}

		wp_new_user_notification( $user_id, null, 'both' );
		do_action( "academy/api/auth/after_{$type}_registration", $user_id );
		// phpcs:enable
	}

	/* ------------------------------------------------------------------ */
	/* One-time copy of the keys saved in Academy                           */
	/* ------------------------------------------------------------------ */

	/**
	 * Copy the reCAPTCHA, Google and Facebook settings a site had in Academy.
	 * Runs once, after Academy Pro has been updated to a version without these
	 * features. Anything already filled in here is left alone.
	 */
	public function maybe_migrate() {
		if ( OptionStore::get_meta( self::MIGRATED_META ) || ! defined( 'ACADEMY_PRO_VERSION' ) || self::is_old_pro() ) {
			return;
		}
		// add_meta() is false when another request got here first.
		if ( ! OptionStore::add_meta( self::MIGRATED_META, time() ) ) {
			return;
		}

		$old    = json_decode( (string) get_option( 'academy_settings', '{}' ), true );
		$addons = json_decode( (string) get_option( 'academy_addons', '{}' ), true );
		if ( ! is_array( $old ) ) {
			return;
		}

		$settings = get_option( GEMSECURITY_SETTINGS_NAME, [] );
		$settings = is_array( $settings ) ? $settings : [];
		$before   = $settings;

		$captcha_on = $this->copy_captcha( $settings, $old );
		$pending    = $this->copy_social( $settings, $old, ! empty( $addons['social-login'] ) );

		if ( $settings !== $before ) {
			update_option( GEMSECURITY_SETTINGS_NAME, $settings );
			Helper::flush_settings_cache();
			Logger::log( 'option_changed', 'CAPTCHA and social login settings were copied from Academy LMS.', Logger::SEVERITY_NOTICE, [ 'user_id' => 0 ] );
		}
		if ( $captcha_on ) {
			Registry::set_active( 'captcha', true );
		}
		if ( $pending ) {
			Registry::set_active( 'social-login', true );
			OptionStore::set_meta( self::PENDING_META, $pending );
			if ( in_array( 'facebook', $pending, true ) ) {
				$this->link_facebook_accounts();
			}
		}
	}

	/** @return bool Whether CAPTCHA was switched on. */
	private function copy_captcha( array &$settings, array $old ) {
		if ( ! empty( $settings['captcha_site_key'] ) || ! empty( $settings['captcha_secret_key'] ) ) {
			return false;
		}
		$version = isset( $old['recaptcha_type'] ) && 'v3' === $old['recaptcha_type'] ? 'v3' : 'v2';
		$site    = self::text( $old, "recaptcha_{$version}_site_key" );
		$secret  = self::text( $old, "recaptcha_{$version}_secret_key" );
		if ( '' === $site || '' === $secret ) {
			return false;
		}

		$settings['captcha_provider']   = 'recaptcha_' . $version;
		$settings['captcha_site_key']   = $site;
		$settings['captcha_secret_key'] = $secret;
		if ( empty( $old['is_enabled_recaptcha'] ) ) {
			return false;
		}

		// The forms Academy's reCAPTCHA covered.
		$settings['captcha_enabled']         = true;
		$settings['captcha_on_login']        = true;
		$settings['captcha_on_register']     = true;
		$settings['captcha_on_lostpassword'] = true;
		return true;
	}

	/**
	 * @return string[] Providers that were in use and still need finishing:
	 *                  the redirect URI is new, and Academy never had Google's
	 *                  client secret.
	 */
	private function copy_social( array &$settings, array $old, $addon_on ) {
		$map = [
			'google'   => [ 'is_enabled_google_login', 'google_client_id', '' ],
			'facebook' => [ 'is_enabled_facebook_login', 'facebook_app_id', 'facebook_app_secret' ],
		];

		$pending = [];
		foreach ( $map as $provider => $keys ) {
			$id = self::text( $old, $keys[1] );
			if ( '' === $id || ! empty( $settings[ "social_{$provider}_client_id" ] ) || ! empty( $settings[ "social_{$provider}_client_secret" ] ) ) {
				continue;
			}
			$settings[ "social_{$provider}_client_id" ] = $id;
			if ( '' !== $keys[2] ) {
				$settings[ "social_{$provider}_client_secret" ] = self::text( $old, $keys[2] );
			}
			if ( $addon_on && ! empty( $old[ $keys[0] ] ) ) {
				$settings[ "social_{$provider}_enabled" ] = true;
				$pending[] = $provider;
			}
		}

		if ( $pending && empty( $settings['social_login_enabled'] ) ) {
			$settings['social_login_enabled'] = true;
			// Academy only created accounts when WordPress allowed sign-ups.
			$settings['social_allow_registration'] = (bool) get_option( 'users_can_register' );
		}
		return $pending;
	}

	private static function text( array $values, $key ) {
		return isset( $values[ $key ] ) && is_scalar( $values[ $key ] ) ? trim( sanitize_text_field( (string) $values[ $key ] ) ) : '';
	}

	/**
	 * Facebook users without an email were registered by Academy as
	 * {facebook id}@facebook.com. Link them by that id, or their next sign-in
	 * would open a second, empty account.
	 */
	private function link_facebook_accounts() {
		$users = get_users( [
			'search'         => '*@facebook.com',
			'search_columns' => [ 'user_email' ],
			'fields'         => [ 'ID', 'user_email' ],
		] );
		foreach ( $users as $user ) {
			if ( preg_match( '/^(\d+)@facebook\.com$/', $user->user_email, $m ) && ! user_can( (int) $user->ID, 'manage_options' ) ) {
				add_user_meta( (int) $user->ID, '_gemsec_oauth_facebook_id', $m[1], true );
			}
		}
	}

	/** Shown until every copied provider works here or has been switched off. */
	public function pending_notice() {
		$pending = OptionStore::get_meta( self::PENDING_META );
		if ( ! $pending || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$left = array_filter( (array) $pending, static function ( $provider ) {
			return Helper::get_setting( "social_{$provider}_enabled", false ) && ! SocialLogin::is_verified( $provider );
		} );
		if ( ! $left || ! self::social_on() ) {
			return;
		}

		$meta   = SocialLogin::providers_meta();
		$labels = array_map( static function ( $provider ) use ( $meta ) {
			return $meta[ $provider ]['label'];
		}, $left );

		printf(
			'<div class="notice notice-warning"><p><strong>%1$s</strong> %2$s</p><p><code>%3$s</code></p><p><a href="%4$s">%5$s</a></p></div>',
			esc_html( sprintf(
				/* translators: %s: provider names, e.g. "Google, Facebook". */
				__( 'Finish moving social login from Academy: %s.', 'gemsecurity' ),
				implode( ', ', $labels )
			) ),
			esc_html(
				in_array( 'google', $left, true )
					? __( 'The sign-in buttons stay hidden until you add this redirect URI at the provider, enter the Google client secret and verify the credentials.', 'gemsecurity' )
					: __( 'The sign-in buttons stay hidden until you add this redirect URI at the provider and verify the credentials.', 'gemsecurity' )
			),
			esc_html( SocialLogin::redirect_uri() ),
			esc_url( admin_url( 'admin.php?page=' . GEMSECURITY_PLUGIN_SLUG . '-social-login' ) ),
			esc_html__( 'Open Social Login settings', 'gemsecurity' )
		);
	}
}
