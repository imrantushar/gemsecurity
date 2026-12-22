/**
 * CAPTCHA on Academy LMS's login, registration and password-reset forms.
 *
 * Academy sends these forms with fetch and may add them after the page has
 * loaded (the login popup), so widgets are drawn explicitly when they appear,
 * and the provider's script is only loaded once one is needed.
 */
( function () {
	'use strict';

	var config = window.gemsecAcademyCaptcha;
	if ( ! config ) {
		return;
	}

	var WIDGET = '.gs-academy-captcha';
	var TOKEN = '.gs-academy-captcha-token';
	var loading = null;

	function api() {
		var lib = window[ config.api ];
		return lib && ( config.v3 ? lib.execute : lib.render ) ? lib : null;
	}

	function load() {
		if ( loading ) {
			return loading;
		}
		loading = new Promise( function ( resolve, reject ) {
			// The comment form may already have loaded the same script.
			if ( ! api() && ! document.getElementById( 'gemsecurity-captcha-js' ) ) {
				var script = document.createElement( 'script' );
				script.src = config.src;
				script.async = true;
				document.head.appendChild( script );
			}
			var tries = 0;
			var timer = setInterval( function () {
				if ( api() ) {
					clearInterval( timer );
					resolve( api() );
				} else if ( ++tries > 150 ) {
					clearInterval( timer );
					loading = null;
					reject( new Error( 'CAPTCHA script did not load' ) );
				}
			}, 100 );
		} );
		return loading;
	}

	function draw( element ) {
		if ( element.gemsecSeen ) {
			return;
		}
		element.gemsecSeen = true;
		load().then( function ( lib ) {
			element.gemsecId = lib.render( element, { sitekey: config.siteKey } );
		} ).catch( function () {
			element.gemsecSeen = false;
		} );
	}

	function scan() {
		if ( config.v3 ) {
			if ( document.querySelector( TOKEN ) ) {
				load().catch( function () {} );
			}
			return;
		}
		document.querySelectorAll( WIDGET ).forEach( draw );
	}

	function submitAgain( form, submitter ) {
		if ( form.requestSubmit ) {
			form.requestSubmit( submitter || undefined );
		} else {
			form.dispatchEvent( new Event( 'submit', { bubbles: true, cancelable: true } ) );
		}
	}

	// Capture phase: runs before Academy's own submit handler reads the form.
	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		if ( ! form || ! form.querySelector ) {
			return;
		}

		var field = form.querySelector( TOKEN );
		if ( field ) {
			if ( field.value ) {
				// A token works once; the next try needs a new one.
				setTimeout( function () {
					field.value = '';
				}, 0 );
				return;
			}
			event.preventDefault();
			event.stopImmediatePropagation();
			if ( field.gemsecBusy ) {
				return;
			}
			field.gemsecBusy = true;
			load().then( function ( lib ) {
				return new Promise( function ( resolve, reject ) {
					lib.ready( function () {
						lib.execute( config.siteKey, { action: 'login' } ).then( resolve, reject );
					} );
				} );
			} ).catch( function () {
				// Send it anyway: the server answers with a readable error.
				return 'unavailable';
			} ).then( function ( token ) {
				field.gemsecBusy = false;
				field.value = token;
				submitAgain( form, event.submitter );
			} );
			return;
		}

		var widget = form.querySelector( WIDGET );
		if ( widget && widget.gemsecId !== undefined ) {
			setTimeout( function () {
				var lib = api();
				if ( lib && document.contains( widget ) ) {
					lib.reset( widget.gemsecId );
				}
			}, 0 );
		}
	}, true );

	function start() {
		scan();
		new MutationObserver( scan ).observe( document.body, { childList: true, subtree: true } );
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', start );
	} else {
		start();
	}
} )();
