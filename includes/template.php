<?php
namespace GemSecurity;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Loads PHP view files from the plugin's /templates folder.
 *
 * Markup (including the inline styles HTML email needs) lives in templates
 * rather than in string-concatenation inside classes. A theme or child theme
 * can override any template by copying it to
 * `{theme}/gemsecurity/{name}.php`.
 */
class Template {

	/**
	 * Render a template and return its output.
	 *
	 * @param string $name Path relative to /templates, without ".php" (e.g. "email/layout").
	 * @param array  $vars Variables made available to the template.
	 * @return string
	 */
	public static function render( $name, array $vars = [] ) {
		$file = self::locate( $name );
		if ( ! $file ) {
			return '';
		}
		// phpcs:ignore WordPress.PHP.DontExtract.extract_extract -- scoped view variables.
		extract( $vars, EXTR_SKIP );
		ob_start();
		include $file;
		return (string) ob_get_clean();
	}

	/**
	 * Render a template and print it.
	 *
	 * @param string $name Template name.
	 * @param array  $vars Template variables.
	 */
	public static function output( $name, array $vars = [] ) {
		// Templates escape their own output.
		echo self::render( $name, $vars ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	}

	/**
	 * Resolve a template file, preferring a theme override.
	 *
	 * @param string $name Template name.
	 * @return string Absolute path, or '' if missing.
	 */
	private static function locate( $name ) {
		$name = ltrim( preg_replace( '#\.\.+[/\\\\]#', '', (string) $name ), '/\\' );

		$theme = locate_template( 'gemsecurity/' . $name . '.php' );
		if ( $theme ) {
			return $theme;
		}
		$file = GEMSECURITY_ROOT_DIR_PATH . 'templates/' . $name . '.php';
		return is_readable( $file ) ? $file : '';
	}
}
