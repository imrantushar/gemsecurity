<?php
/** @var string $heading_html @var array $items @var string $empty */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
echo $heading_html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
if ( ! $items ) :
	?>
<p style="margin:8px 0 0;font-size:13px;color:#78808f;"><?php echo esc_html( $empty ); ?></p>
<?php else : ?>
<ul style="margin:8px 0 0;padding-left:20px;font-size:14px;line-height:1.7;color:#1e2533;">
	<?php foreach ( $items as $item ) : ?>
<li><?php echo wp_kses_post( (string) $item ); ?></li>
<?php endforeach; ?>
</ul>
<?php endif; ?>
