/**
 * NullState Security™ – Tooltips.
 *
 * Any element with the class `nullstatesecurity-tooltip` and a `data-tooltip` attribute
 * shows its explanation on hover (desktop) or tap (touch devices).
 */
(function() {
    'use strict';

    var root = document.documentElement;

    function init() {
        var tips = document.querySelectorAll('.nullstatesecurity-tooltip[data-tooltip]');
        tips.forEach(function(el) {
            if (el.getAttribute('data-tooltip-ready')) {
                return;
            }
            el.setAttribute('data-tooltip-ready', '1');
            el.setAttribute('tabindex', '0');

            var text = el.getAttribute('data-tooltip') || '';
            var link = el.getAttribute('data-link') || '';
            var html = '<span class="nullstatesecurity-tooltip-text">' + text +
                (link ? ' <a href="' + link + '" target="_blank" rel="noopener">' +
                    (el.getAttribute('data-link-text') || 'Learn More') + '</a>' : '') +
                '</span>';

            var bubble = document.createElement('span');
            bubble.innerHTML = html;
            el.appendChild(bubble);

            // Tap-to-toggle for touch devices.
            el.addEventListener('click', function(e) {
                if (window.matchMedia('(hover: none)').matches) {
                    e.preventDefault();
                    el.classList.toggle('nullstatesecurity-tooltip-open');
                }
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
