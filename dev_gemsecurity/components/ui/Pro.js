import React from 'react';
import { __ } from '@wordpress/i18n';
import { GS } from '@Utils/api';
import useNavigate from '@Utils/useGuardedNavigate';
import { pageUrl } from '@Utils/nav';
import Icon from '@Components/ui/Icon';

/* ------------------------------------------------------------------ */
/* Pro state helpers — single source of truth comes from PHP via the   */
/* GemSecurityGlobal payload (Helper::get_pro_features / is_pro_active).*/
/* ------------------------------------------------------------------ */

/** Is the Pro addon active (and licensed)? */
export function isPro() {
	return !! GS.is_pro;
}

/** Map of pro feature key => { title, desc }. */
export function proFeatures() {
	return GS.pro_features || {};
}

/** Is this page/section key a Pro-only feature? */
export function isProFeature( key ) {
	return Object.prototype.hasOwnProperty.call( proFeatures(), key );
}

/** Should this key be locked right now (Pro feature + Pro inactive)? */
export function isLocked( key ) {
	return isProFeature( key ) && ! isPro();
}

/** Upgrade/pricing URL. */
export function upgradeUrl() {
	return GS.upgrade_url || 'https://gemsecurity.site/';
}

/* ------------------------------------------------------------------ */
/* ProBadge — small inline "PRO" pill.                                 */
/* ------------------------------------------------------------------ */

export function ProBadge( { className = '' } ) {
	return (
		<span className={ `gs-pro-badge ${ className }` }>
			{ __( 'PRO', 'gemsecurity' ) }
		</span>
	);
}

/* ------------------------------------------------------------------ */
/* UpgradeButton                                                       */
/* ------------------------------------------------------------------ */

export function UpgradeButton( { children } ) {
	return (
		<a
			className="gs-btn gs-btn--primary"
			href={ upgradeUrl() }
			target="_blank"
			rel="noreferrer"
		>
			{ children || __( 'Upgrade to Pro', 'gemsecurity' ) }
		</a>
	);
}

/* ------------------------------------------------------------------ */
/* ProUpgrade — the page a Pro route shows while Pro is not active.    */
/* Explains the feature and links to the upgrade. It never renders the */
/* locked feature itself, not even as a blurred preview.               */
/* ------------------------------------------------------------------ */

export function ProUpgrade( { title, description } ) {
	const navigate = useNavigate();
	const others = Object.entries( proFeatures() ).filter( ( [ , f ] ) => f.title !== title );

	return (
		<div className="gs-page gs-proupgrade">
			<section className="gs-proupgrade__hero">
				<span className="gs-proupgrade__mark"><Icon name="crown" size={ 26 } /></span>
				<h2 className="gs-proupgrade__title">
					{ title || __( 'This is a Pro feature', 'gemsecurity' ) }
					<ProBadge />
				</h2>
				{ description && <p className="gs-proupgrade__desc">{ description }</p> }
				<UpgradeButton />
				<p className="gs-proupgrade__note">
					{ __( 'Already have GemSecurity Pro? Install and activate it to use this page.', 'gemsecurity' ) }
				</p>
			</section>

			{ others.length > 0 && (
				<section className="gs-proupgrade__more">
					<h3>{ __( 'Also included in Pro', 'gemsecurity' ) }</h3>
					<ul>
						{ others.map( ( [ key, f ] ) => (
							<li key={ key }>
								<a
									href={ pageUrl( key ) }
									onClick={ ( e ) => {
										if ( e.metaKey || e.ctrlKey || e.shiftKey || e.altKey ) {
											return;
										}
										e.preventDefault();
										navigate( pageUrl( key ) );
									} }
								>
									<Icon name="check" size={ 16 } />
									<span>
										<strong>{ f.title }</strong>
										{ f.desc && <em>{ f.desc }</em> }
									</span>
								</a>
							</li>
						) ) }
					</ul>
				</section>
			) }
		</div>
	);
}

/** Renders children when Pro is active, the upgrade page otherwise. */
export function ProGate( { title, description, children } ) {
	return isPro() ? children : <ProUpgrade title={ title } description={ description } />;
}

/**
 * ProSection — wrapper for a settings block that exists only in the Pro
 * add-on: rendered when Pro is active, absent otherwise.
 */
export function ProSection( { title, description, children } ) {
	if ( isPro() ) {
		return children;
	}

	// Nothing is shown for features this plugin does not contain.
	return null;
}

