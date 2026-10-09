/**
 * NullState Security™ – Onboarding Wizard interactions.
 *
 * Handles multi-step navigation, the progress bar and the step counter.
 * Enqueued only on the wizard page (admin.php?page=nullstatesecurity-onboarding).
 */
(function() {
    'use strict';

    var panels = document.querySelectorAll('.nullstatesecurity-ob-panel');
    var steps  = document.querySelectorAll('.nullstatesecurity-ob-step');
    var prevBtn = document.getElementById('nullstatesecurity-ob-prev');
    var nextBtn = document.getElementById('nullstatesecurity-ob-next');
    var finishBtn = document.getElementById('nullstatesecurity-ob-finish');
    var progress = document.getElementById('nullstatesecurity-ob-progress');
    var counter = document.getElementById('nullstatesecurity-ob-counter');
    var current = 0;
    var total = panels.length;

    function render() {
        panels.forEach(function(panel, i) {
            panel.classList.toggle('hidden', i !== current);
            panel.classList.toggle('nullstatesecurity-ob-panel-active', i === current);
        });
        steps.forEach(function(step, i) {
            step.classList.toggle('nullstatesecurity-ob-step-active', i <= current);
        });
        if (progress) {
            progress.style.width = Math.round(((current + 1) / total) * 100) + '%';
        }
        if (counter) {
            counter.textContent = (current + 1) + ' / ' + total;
        }
        if (prevBtn) { prevBtn.disabled = current === 0; }
        if (nextBtn) { nextBtn.classList.toggle('hidden', current === total - 1); }
        if (finishBtn) { finishBtn.classList.toggle('hidden', current !== total - 1); }
        if (finishBtn && current === total - 1) { finishBtn.focus(); }
    }

    if (prevBtn) {
        prevBtn.addEventListener('click', function(e) {
            e.preventDefault();
            if (current > 0) { current--; render(); }
        });
    }

    if (nextBtn) {
        nextBtn.addEventListener('click', function(e) {
            e.preventDefault();
            if (current < total - 1) { current++; render(); }
        });
    }

    // The finish element is a plain link (id="nullstatesecurity-ob-finish") that redirects
    // to the dashboard via nullstatesecurity_force_finish – no JS interception needed.

    render();
})();
