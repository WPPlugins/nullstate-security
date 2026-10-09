(function() {
    'use strict';

    var data = window.nullstatesecurity_dashboard || {};

    if (!window.Chart) {
        return;
    }

    var labels  = data.labels || [];
    var counts  = data.counts || [];
    var classes = data.classes || { human: 0, bot: 0, attack: 0, authenticated: 0 };

    if (document.getElementById('nullstatesecurity-chart-threats')) {
        new Chart(document.getElementById('nullstatesecurity-chart-threats'), {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Events',
                    data: counts,
                    backgroundColor: 'rgba(99, 102, 241, 0.75)',
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
            }
        });
    }

    if (document.getElementById('nullstatesecurity-chart-traffic')) {
        new Chart(document.getElementById('nullstatesecurity-chart-traffic'), {
            type: 'doughnut',
            data: {
                labels: ['Human', 'Bot', 'Attack', 'Authenticated'],
                datasets: [{
                    data: [classes.human, classes.bot, classes.attack, classes.authenticated],
                    backgroundColor: ['#22c55e', '#94a3b8', '#ef4444', '#3b82f6']
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: 'bottom' } }
            }
        });
    }
})();
