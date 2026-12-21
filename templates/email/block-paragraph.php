<?php
/** @var string $text */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<p style="margin:16px 0 0;font-size:14px;line-height:1.65;color:#1e2533;"><?php echo wp_kses_post( $text ); ?></p>
