/* Sentinel Shield admin: confirmation prompts for destructive actions and copy buttons. */
( function () {
    'use strict';
    document.addEventListener( 'click', function ( event ) {
        var el = event.target.closest ? event.target.closest( '[data-sentinel-confirm]' ) : null;
        if ( el && ! window.confirm( el.getAttribute( 'data-sentinel-confirm' ) ) ) {
            event.preventDefault();
            event.stopPropagation();
        }
    }, true );

    // Copy buttons for command lines.
    document.addEventListener( 'click', function ( event ) {
        var btn = event.target.closest ? event.target.closest( '[data-ss-copy]' ) : null;
        if ( ! btn || ! navigator.clipboard ) {
            return;
        }
        navigator.clipboard.writeText( btn.getAttribute( 'data-ss-copy' ) ).then( function () {
            var label = btn.textContent;
            btn.textContent = '\u2713';
            setTimeout( function () { btn.textContent = label; }, 1500 );
        } );
    } );

    // User Permissions: show only the capabilities whose name contains the text typed.
    document.addEventListener( 'input', function ( event ) {
        if ( ! event.target.matches || ! event.target.matches( '[data-ss-cap-filter]' ) ) {
            return;
        }
        var text = event.target.value.trim().toLowerCase();
        document.querySelectorAll( '.ss-cap-group' ).forEach( function ( group ) {
            var shown = 0;
            group.querySelectorAll( 'tr[data-ss-cap]' ).forEach( function ( row ) {
                var match = '' === text || row.getAttribute( 'data-ss-cap' ).toLowerCase().indexOf( text ) !== -1;
                row.hidden = ! match;
                shown += match ? 1 : 0;
            } );
            group.hidden = 0 === shown;
            if ( '' !== text && shown ) {
                group.open = true;
            }
        } );
    } );
}() );
