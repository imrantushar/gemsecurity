<?php
/**
 * HTML email shell. Inline styles are intentional: mail clients strip <style>.
 *
 * @var string $title     Plain title.
 * @var string $emoji     Leading emoji or ''.
 * @var string $name      Site name (escaped).
 * @var string $host      Site host (escaped).
 * @var string $intro     Intro HTML or ''.
 * @var string $footer    Footer HTML.
 * @var string $preheader Inbox preview text.
 * @var string $body      Rendered blocks (already escaped).
 * @var string $accent    Accent colour.
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo esc_html( $title ); ?></title></head>
<body style="margin:0;padding:0;background:#eef1f6;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;"><?php echo esc_html( $preheader ); ?></div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef1f6;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #dfe4ec;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
<tr><td style="background:<?php echo esc_attr( $accent ); ?>;padding:18px 24px;">
<div style="color:#ffffff;font-size:15px;font-weight:700;line-height:1.3;"><?php echo $name; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></div>
<div style="color:rgba(255,255,255,.82);font-size:12px;line-height:1.4;"><?php echo $host; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></div>
</td></tr>
<tr><td style="padding:26px 24px 0;">
<h1 style="margin:0;font-size:20px;line-height:1.35;color:#1e2533;font-weight:700;"><?php echo ( $emoji ? esc_html( $emoji ) . ' ' : '' ) . esc_html( $title ); ?></h1>
<?php if ( $intro ) : ?>
<p style="margin:10px 0 0;font-size:14px;line-height:1.6;color:#5b6474;"><?php echo wp_kses_post( $intro ); ?></p>
<?php endif; ?>
</td></tr>
<tr><td style="padding:8px 24px 26px;"><?php echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td></tr>
<tr><td style="padding:16px 24px;background:#f7f9fc;border-top:1px solid #e6eaf2;">
<p style="margin:0;font-size:12px;line-height:1.6;color:#78808f;"><?php echo wp_kses_post( $footer ); ?></p>
<p style="margin:6px 0 0;font-size:12px;"><a href="<?php echo esc_url( home_url( '/' ) ); ?>" style="color:<?php echo esc_attr( $accent ); ?>;text-decoration:none;"><?php echo $host; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></a></p>
</td></tr>
</table></td></tr></table></body></html>
