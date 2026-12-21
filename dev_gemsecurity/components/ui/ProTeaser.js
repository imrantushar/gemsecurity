import React from 'react';
import { __ } from '@wordpress/i18n';
import { Card } from '@Components/ui/Controls';
import Icon from '@Components/ui/Icon';
import { ProBadge, UpgradeButton, proFeatures } from '@Components/ui/Pro';

/**
 * Shown in place of the License section while GemSecurity Pro is not active.
 * The free plugin has no license of its own; this points to Pro and lists what
 * it adds, taken from the same feature map that locks the Pro pages.
 */
export default function ProTeaser() {
	const features = Object.values( proFeatures() );

	return (
		<Card
			title={ <>{ __( 'GemSecurity Pro', 'gemsecurity' ) } <ProBadge /></> }
			description={ __( 'Pro is not active on this site, so there is no license to manage yet. Upgrade to unlock the features below, then enter your license key here.', 'gemsecurity' ) }
		>
			{ features.length > 0 && (
				<ul className="gs-proteaser__list">
					{ features.map( ( f ) => (
						<li key={ f.title } className="gs-proteaser__item">
							<Icon name="check" size={ 16 } />
							<span>
								<strong>{ f.title }</strong>
								{ f.desc && <em>{ f.desc }</em> }
							</span>
						</li>
					) ) }
				</ul>
			) }
			<UpgradeButton>{ __( 'Upgrade to Pro', 'gemsecurity' ) }</UpgradeButton>
		</Card>
	);
}
