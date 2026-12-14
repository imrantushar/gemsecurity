import { GS } from '@Utils/api';

/** StoreEngine SDK payload localized from PHP (`SeSdk`). */
export function getSdk() {
	return GS.SeSdk || {};
}

/**
 * Is there a license to manage? Only the Pro client sends a REST URL with
 * `is_free` false. Deliberately independent of isPro(), so the key can still be
 * entered if Pro features are ever locked for want of a license.
 */
export function hasLicense() {
	const sdk = getSdk();
	return !! sdk.rest_url && ! sdk.is_free;
}
