/**
 * NullState Security™ – Live Traffic Monitor admin script.
 *
 * Polls the traffic AJAX endpoint every 5 seconds, renders the request
 * table with filters + pagination, and handles block-IP / details / clear /
 * settings actions.
 *
 * Localized data: window.nullstatesecurity_traffic = { ajax_url, nonce, per_page, poll_ms, i18n }.
 */
(function() {
    'use strict';

    var cfg = window.nullstatesecurity_traffic || {};
    var pollTimer = null;
    var paused = false;
    var currentPage = 1;

    function post(action, data) {
        var body = new FormData();
        body.append('action', action);
        body.append('nonce', cfg.nonce || '');
        Object.keys(data || {}).forEach(function(k) { body.append(k, data[k]); });
        return fetch(cfg.ajax_url, {
            method: 'POST',
            credentials: 'same-origin',
            body: body
        }).then(function(res) {
            return res.json();
        }).then(function(json) {
            if (!json || json.success !== true) {
                var msg = (json && json.data && json.data.message) ? json.data.message : 'Request failed.';
                throw new Error(msg);
            }
            return json.data;
        });
    }

    function escapeHtml(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function truncate(value, max) {
        var str = String(value === null || value === undefined ? '' : value);
        return str.length > max ? str.substring(0, max) + '…' : str;
    }

    function classificationBadge(classification) {
        var map = {
            'human': { cls: 'bg-green-100 text-green-800 border-green-200', label: 'Human' },
            'bot': { cls: 'bg-gray-100 text-gray-600 border-gray-200', label: 'Bot' },
            'attack': { cls: 'bg-red-100 text-red-800 border-red-200', label: 'Attack' },
            'authenticated': { cls: 'bg-blue-100 text-blue-800 border-blue-200', label: 'Auth' }
        };
        var entry = map[classification] || { cls: 'bg-gray-100 text-gray-600 border-gray-200', label: '—' };
        return '<span class="px-2 py-0.5 text-xs font-semibold rounded-full border ' + entry.cls + '">' + entry.label + '</span>';
    }

    function getFilters() {
        var el = function(id) { return document.getElementById(id); };
        return {
            ip: el('tf-ip') ? el('tf-ip').value.trim() : '',
            method: el('tf-method') ? el('tf-method').value : '',
            status: el('tf-status') ? el('tf-status').value.trim() : '',
            url: el('tf-url') ? el('tf-url').value.trim() : '',
            user_agent: el('tf-ua') ? el('tf-ua').value.trim() : ''
        };
    }

    /* ------------------------------------------------------------------
     * Rendering
     * ------------------------------------------------------------------ */

    function statusBadge(status) {
        if (status === null || status === undefined || status === '') {
            return '<span class="px-2 py-0.5 text-xs rounded-full bg-gray-100 text-gray-600 border border-gray-200">—</span>';
        }
        var cls = 'bg-green-100 text-green-800 border-green-200';
        if (status >= 400 && status < 500) { cls = 'bg-yellow-100 text-yellow-800 border-yellow-200'; }
        if (status >= 500) { cls = 'bg-red-100 text-red-800 border-red-200'; }
        return '<span class="px-2 py-0.5 text-xs font-semibold rounded-full border ' + cls + '">' + escapeHtml(status) + '</span>';
    }

    function methodBadge(method) {
        var cls = 'bg-gray-100 text-gray-700 border-gray-200';
        if (method === 'POST') { cls = 'bg-blue-100 text-blue-800 border-blue-200'; }
        if (method === 'DELETE') { cls = 'bg-red-100 text-red-800 border-red-200'; }
        if (method === 'PUT' || method === 'PATCH') { cls = 'bg-yellow-100 text-yellow-800 border-yellow-200'; }
        return '<span class="px-2 py-0.5 text-xs font-bold rounded-full border ' + cls + '">' + escapeHtml(method || '') + '</span>';
    }

    function flagEmoji(countryCode) {
        if (!countryCode || !/^[A-Za-z]{2}$/.test(countryCode)) {
            return '';
        }
        var code = countryCode.toUpperCase();
        return String.fromCodePoint(0x1F1E6 + code.charCodeAt(0) - 65) +
               String.fromCodePoint(0x1F1E6 + code.charCodeAt(1) - 65);
    }

    function countryCell(countryCode) {
        var code = countryCode || '';
        if (!code) {
            return '<td class="px-4 py-3 text-xs text-gray-400">&mdash;</td>';
        }
        return '<td class="px-4 py-3 text-sm text-gray-700 whitespace-nowrap" title="' + escapeHtml(code) + '">' +
            flagEmoji(code) + ' ' + escapeHtml(code) + '</td>';
    }

    function renderLogs(data) {
        var body = document.getElementById('tf-body');
        if (!body) { return; }

        var logs = data.logs || [];

        if (!logs.length) {
            body.innerHTML = '<tr><td colspan="9" class="px-4 py-10 text-center text-sm text-gray-500">' +
                escapeHtml(cfg.i18n.no_results || 'No traffic logged yet.') + '</td></tr>';
        } else {
            body.innerHTML = logs.map(function(entry) {
                var classification = entry.classification || 'human';
                var badge = classificationBadge(classification);
                return '<tr>' +
                    '<td class="px-4 py-3 text-xs text-gray-500 whitespace-nowrap">' + escapeHtml(entry.timestamp) + '</td>' +
                    '<td class="px-4 py-3 text-sm text-gray-700">' + escapeHtml(entry.ip) + '</td>' +
                    countryCell(entry.country) +
                    '<td class="px-4 py-3">' + methodBadge(entry.method) + '</td>' +
                    '<td class="px-4 py-3 text-sm text-gray-700 break-all max-w-xs" title="' + escapeHtml(entry.url) + '">' + escapeHtml(truncate(entry.url, 60)) + '</td>' +
                    '<td class="px-4 py-3">' + statusBadge(entry.status) + '</td>' +
                    '<td class="px-4 py-3">' + badge + '</td>' +
                    '<td class="px-4 py-3 text-xs text-gray-500 break-all max-w-xs" title="' + escapeHtml(entry.user_agent) + '">' + escapeHtml(truncate(entry.user_agent, 40)) + '</td>' +
                    '<td class="px-4 py-3 whitespace-nowrap text-sm">' +
                        '<button type="button" class="button button-small" data-tf-block="' + escapeHtml(entry.ip) + '">Block</button> ' +
                        '<button type="button" class="button button-small" data-tf-details="' + escapeHtml(entry.id) + '">Details</button>' +
                    '</td>' +
                '</tr>';
            }).join('');
        }

        renderPagination(data);
        renderStats(data.stats);
    }

    function renderPagination(data) {
        var wrap = document.getElementById('tf-pagination');
        if (!wrap) { return; }

        var page = parseInt(data.page, 10) || 1;
        var pages = parseInt(data.pages, 10) || 1;
        var total = parseInt(data.total, 10) || 0;

        wrap.innerHTML =
            '<span class="text-xs text-gray-500">' + total + ' requests · Page ' + page + ' of ' + pages + '</span>' +
            '<div class="flex gap-2">' +
                '<button type="button" class="button button-small" data-tf-page="prev" ' + (page <= 1 ? 'disabled' : '') + '>Prev</button>' +
                '<button type="button" class="button button-small" data-tf-page="next" ' + (page >= pages ? 'disabled' : '') + '>Next</button>' +
            '</div>';
    }

    function renderStats(stats) {
        if (!stats) { return; }
        var statEls = document.querySelectorAll('#nullstatesecurity-traffic-stats > div');
        if (statEls.length >= 2) {
            statEls[0].querySelector('p.text-2xl').textContent = String(stats.total_requests);
            statEls[1].querySelector('p.text-2xl').textContent = String(stats.unique_ips);
        }
        var topUrl = document.getElementById('nullstatesecurity-traffic-top-url');
        var topIp = document.getElementById('nullstatesecurity-traffic-top-ip');
        if (topUrl) {
            var urls = Object.keys(stats.top_urls || {});
            topUrl.textContent = urls.length ? truncate(urls[0], 50) : '—';
        }
        if (topIp) {
            var ips = Object.keys(stats.top_ips || {});
            topIp.textContent = ips.length ? ips[0] + ' (' + stats.top_ips[ips[0]] + ')' : '—';
        }
    }

    /* ------------------------------------------------------------------
     * Data loading
     * ------------------------------------------------------------------ */

    function loadLogs() {
        var filters = getFilters();
        return post('nullstatesecurity_traffic_get_logs', {
            page: currentPage,
            per_page: cfg.per_page || 50,
            filter_ip: filters.ip,
            filter_method: filters.method,
            filter_status: filters.status,
            filter_url: filters.url,
            filter_user_agent: filters.user_agent
        }).then(renderLogs).catch(function(err) {
            console.error('[NullStateSecurity Traffic] Failed to load logs:', err);
        });
    }

    function startPolling() {
        stopPolling();
        pollTimer = setInterval(loadLogs, cfg.poll_ms || 5000);
    }

    function stopPolling() {
        if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
        }
    }

    function togglePause() {
        paused = !paused;
        var btn = document.getElementById('tf-pause');
        if (!btn) { return; }
        if (paused) {
            stopPolling();
            btn.textContent = cfg.i18n.resume || 'Resume Auto-Refresh';
            btn.classList.remove('bg-indigo-600', 'hover:bg-indigo-700');
            btn.classList.add('bg-gray-600', 'hover:bg-gray-700');
        } else {
            btn.textContent = cfg.i18n.pause || 'Pause Auto-Refresh';
            btn.classList.add('bg-indigo-600', 'hover:bg-indigo-700');
            btn.classList.remove('bg-gray-600', 'hover:bg-gray-700');
            currentPage = 1;
            loadLogs();
            startPolling();
        }
    }

    /* ------------------------------------------------------------------
     * Actions
     * ------------------------------------------------------------------ */

    function blockIp(ip) {
        if (!window.confirm(cfg.i18n.block_confirm || 'Block this IP address?')) { return; }
        post('nullstatesecurity_traffic_block_ip', { ip: ip }).then(function() {
            loadLogs();
        }).catch(function(err) { window.alert(err.message); });
    }

    function showDetails(id) {
        post('nullstatesecurity_traffic_get_details', { id: id }).then(function(data) {
            var entry = data.entry || {};
            var rows = [
                ['ID', entry.id],
                ['Timestamp', entry.timestamp],
                ['IP', entry.ip],
                ['Country', entry.country ? flagEmoji(entry.country) + ' ' + entry.country : '—'],
                ['Method', entry.method],
                ['URL', entry.url],
                ['Status', entry.status === null || entry.status === undefined ? '—' : entry.status],
                ['User Agent', entry.user_agent],
                ['Referer', entry.referer || '—'],
                ['Request Size', entry.request_size === null || entry.request_size === undefined ? '—' : entry.request_size + ' bytes'],
                ['Response Time', entry.response_time === null || entry.response_time === undefined ? '—' : entry.response_time + ' s'],
                ['User ID', entry.user_id || 0],
                ['AJAX', entry.is_ajax ? 'Yes' : 'No'],
                ['Cron', entry.is_cron ? 'Yes' : 'No'],
                ['REST API', entry.is_rest ? 'Yes' : 'No']
            ];
            var html = '<table class="min-w-full divide-y divide-gray-200 m-0">' +
                rows.map(function(r) {
                    return '<tr><th class="px-3 py-2 text-left text-xs font-bold text-gray-500 uppercase w-32">' + escapeHtml(r[0]) + '</th>' +
                        '<td class="px-3 py-2 text-sm text-gray-800 break-all">' + escapeHtml(r[1]) + '</td></tr>';
                }).join('') +
                '</table>';

            // Enriched IP details (geo, ISP, optional threat score).
            var ipDetails = data.ip_details;
            if (ipDetails) {
                var extra = [];
                if (ipDetails.isp) { extra.push(['ISP', ipDetails.isp]); }
                if (ipDetails.city) {
                    extra.push(['Location', ipDetails.city + (ipDetails.region ? ', ' + ipDetails.region : '')]);
                }
                if (typeof ipDetails.threat_score === 'number') {
                    var scoreLabel = ipDetails.threat_score + '/100';
                    if (ipDetails.threat_score >= 50) { scoreLabel += ' (high risk)'; }
                    else if (ipDetails.threat_score >= 25) { scoreLabel += ' (elevated)'; }
                    extra.push(['Threat Score', scoreLabel]);
                }
                if (extra.length) {
                    html = '<table class="min-w-full divide-y divide-gray-200 m-0">' +
                        extra.map(function(r) {
                            return '<tr><th class="px-3 py-2 text-left text-xs font-bold text-gray-500 uppercase w-32">' + escapeHtml(r[0]) + '</th>' +
                                '<td class="px-3 py-2 text-sm text-gray-800 break-all">' + escapeHtml(r[1]) + '</td></tr>';
                        }).join('') +
                        '</table><div class="border-t border-gray-200 mt-3 pt-3">' + html + '</div>';
                }
            }

            var body = document.getElementById('tf-modal-body');
            var modal = document.getElementById('tf-modal');
            if (body) { body.innerHTML = html; }
            if (modal) { modal.classList.remove('hidden'); }
        }).catch(function(err) { window.alert(err.message); });
    }

    function clearLogs() {
        if (!window.confirm(cfg.i18n.clear_confirm || 'Clear all traffic logs?')) { return; }
        post('nullstatesecurity_traffic_clear_logs', {}).then(function() {
            currentPage = 1;
            loadLogs();
        }).catch(function(err) { window.alert(err.message); });
    }

    /* ------------------------------------------------------------------
     * Bindings
     * ------------------------------------------------------------------ */

    function init() {
        if (!cfg.ajax_url) { return; }

        var applyBtn = document.getElementById('tf-apply');
        if (applyBtn) {
            applyBtn.addEventListener('click', function() {
                currentPage = 1;
                loadLogs();
            });
        }

        var refreshBtn = document.getElementById('tf-refresh');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', loadLogs);
        }

        var pauseBtn = document.getElementById('tf-pause');
        if (pauseBtn) {
            pauseBtn.addEventListener('click', togglePause);
        }

        var clearBtn = document.getElementById('tf-clear');
        if (clearBtn) {
            clearBtn.addEventListener('click', clearLogs);
        }

        ['tf-ip', 'tf-status', 'tf-url', 'tf-ua'].forEach(function(id) {
            var el = document.getElementById(id);
            if (el) {
                el.addEventListener('keydown', function(e) {
                    if (e.key === 'Enter') {
                        currentPage = 1;
                        loadLogs();
                    }
                });
            }
        });

        var methodEl = document.getElementById('tf-method');
        if (methodEl) {
            methodEl.addEventListener('change', function() {
                currentPage = 1;
                loadLogs();
            });
        }

        document.addEventListener('click', function(e) {
            var target = e.target;
            if (!target || !target.closest) { return; }

            var blockBtn = target.closest('[data-tf-block]');
            if (blockBtn) {
                e.preventDefault();
                blockIp(blockBtn.getAttribute('data-tf-block'));
                return;
            }
            var detailsBtn = target.closest('[data-tf-details]');
            if (detailsBtn) {
                e.preventDefault();
                showDetails(detailsBtn.getAttribute('data-tf-details'));
                return;
            }
            var pageBtn = target.closest('[data-tf-page]');
            if (pageBtn && !pageBtn.disabled) {
                e.preventDefault();
                var dir = pageBtn.getAttribute('data-tf-page');
                var pageText = document.getElementById('tf-pagination');
                var match = pageText ? pageText.textContent.match(/Page (\d+) of (\d+)/) : null;
                if (match) {
                    var next = dir === 'prev' ? currentPage - 1 : currentPage + 1;
                    if (next >= 1 && next <= parseInt(match[2], 10)) {
                        currentPage = next;
                        loadLogs();
                    }
                }
            }
        });

        var modalClose = document.getElementById('tf-modal-close');
        if (modalClose) {
            modalClose.addEventListener('click', function() {
                document.getElementById('tf-modal').classList.add('hidden');
            });
        }
        var modal = document.getElementById('tf-modal');
        if (modal) {
            modal.addEventListener('click', function(e) {
                if (e.target === modal) {
                    modal.classList.add('hidden');
                }
            });
        }

        var settingsForm = document.getElementById('tf-settings-form');
        if (settingsForm) {
            settingsForm.addEventListener('submit', function(e) {
                e.preventDefault();
                var fd = new FormData(settingsForm);
                var data = {};
                fd.forEach(function(v, k) { data[k] = v; });
                data.enable_live_traffic = document.querySelector('input[name="enable_live_traffic"]').checked ? '1' : '0';

                post('nullstatesecurity_traffic_save_settings', data)
                    .then(function() { window.location.reload(); })
                    .catch(function(err) { window.alert(err.message); });
            });
        }

        // Initial load + polling.
        loadLogs();
        startPolling();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
