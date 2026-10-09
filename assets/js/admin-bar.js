/**
 * NullState Security™ – Admin bar widgets.
 *
 * 1. Dark mode toggle: flips the `nullstatesecurity-dark-mode` body class and persists
 *    the preference per user via AJAX.
 * 2. Notification bell: opens the dropdown, marks notifications as read.
 */
(function() {
    'use strict';

    var cfg = window.nullstatesecurity_admin_bar || {};

    /* ------------------------------------------------------------------
     * Dark mode
     * ------------------------------------------------------------------ */
    function applyDarkMode(enabled) {
        document.body.classList.toggle('nullstatesecurity-dark-mode', !!enabled);
    }

    var darkToggle = document.getElementById('wp-admin-bar-nullstatesecurity-dark-mode');
    if (darkToggle) {
        darkToggle.addEventListener('click', function(e) {
            e.preventDefault();
            var enabled = !document.body.classList.contains('nullstatesecurity-dark-mode');
            applyDarkMode(enabled);

            if (cfg.ajax_url && cfg.nonce) {
                var body = new FormData();
                body.append('action', 'nullstatesecurity_toggle_dark_mode');
                body.append('nonce', cfg.nonce);
                body.append('enabled', enabled ? '1' : '0');
                fetch(cfg.ajax_url, { method: 'POST', credentials: 'same-origin', body: body }).catch(function() {});
            }
        });
    }

    /* ------------------------------------------------------------------
     * Notification center
     * ------------------------------------------------------------------ */
    var bell = document.getElementById('wp-admin-bar-nullstatesecurity-notifications');
    var dropdown = document.getElementById('nullstatesecurity-notifications-dropdown');

    function closeDropdown() {
        if (dropdown) { dropdown.classList.add('hidden'); }
    }

    if (bell && dropdown) {
        bell.addEventListener('click', function(e) {
            e.preventDefault();
            var isHidden = dropdown.classList.contains('hidden');
            closeDropdown();
            if (isHidden) { dropdown.classList.remove('hidden'); }
        });

        document.addEventListener('click', function(e) {
            if (!bell.contains(e.target) && !dropdown.contains(e.target)) {
                closeDropdown();
            }
        });

        // Clicking an item marks it as read.
        dropdown.addEventListener('click', function(e) {
            var item = e.target.closest('.nullstatesecurity-ntf-item');
            if (!item) { return; }
            var id = item.getAttribute('data-ntf-id');
            if (!id || !cfg.ajax_url || !cfg.ntf_nonce) { return; }
            var body = new FormData();
            body.append('action', 'nullstatesecurity_notifications_read');
            body.append('nonce', cfg.ntf_nonce);
            body.append('id', id);
            fetch(cfg.ajax_url, { method: 'POST', credentials: 'same-origin', body: body })
                .then(function(res) { return res.json(); })
                .then(function(json) {
                    if (json && json.success) {
                        item.classList.remove('nullstatesecurity-ntf-unread');
                        updateBadge(json.data.unread);
                    }
                })
                .catch(function() {});
        });

        var readAllBtn = document.getElementById('nullstatesecurity-ntf-read-all');
        if (readAllBtn) {
            readAllBtn.addEventListener('click', function() {
                var body = new FormData();
                body.append('action', 'nullstatesecurity_notifications_read_all');
                body.append('nonce', cfg.ntf_nonce);
                fetch(cfg.ajax_url, { method: 'POST', credentials: 'same-origin', body: body })
                    .then(function(res) { return res.json(); })
                    .then(function(json) {
                        if (json && json.success) {
                            document.querySelectorAll('.nullstatesecurity-ntf-item').forEach(function(el) {
                                el.classList.remove('nullstatesecurity-ntf-unread');
                            });
                            updateBadge(0);
                        }
                    })
                    .catch(function() {});
            });
        }
    }

    function updateBadge(count) {
        var badge = document.querySelector('#wp-admin-bar-nullstatesecurity-notifications .nullstatesecurity-ntf-badge');
        if (!badge) { return; }
        if (count > 0) {
            badge.textContent = String(Math.min(99, count));
            badge.style.display = '';
        } else {
            badge.style.display = 'none';
        }
    }

    /* ------------------------------------------------------------------
     * Dismissible notice persistence
     * ------------------------------------------------------------------ */
    document.addEventListener('click', function(e) {
        var dismissBtn = e.target.closest('.nullstatesecurity-dismiss-notice .notice-dismiss');
        if (!dismissBtn) { return; }
        var notice = dismissBtn.closest('.nullstatesecurity-dismiss-notice');
        if (!notice || !cfg.ajax_url || !cfg.nonce) { return; }
        var body = new FormData();
        body.append('action', 'nullstatesecurity_dismiss_notice');
        body.append('nonce', cfg.nonce);
        fetch(cfg.ajax_url, { method: 'POST', credentials: 'same-origin', body: body }).catch(function() {});
    });
})();
