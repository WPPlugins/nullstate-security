(function() {
    'use strict';

    var runAllBtn = document.getElementById('run-all-scans');
    var forms = document.querySelectorAll('.scan-form');

    if (!runAllBtn || !forms.length) {
        return;
    }

    var progressDiv = document.getElementById('scan-progress');
    var progressBar = document.getElementById('progress-bar');
    var progressText = document.getElementById('progress-text');
    var totalScans = forms.length;
    var currentIndex = 0;

    function updateProgress(index) {
        var percent = Math.round((index / totalScans) * 100);
        progressBar.style.width = percent + '%';
        progressText.textContent = index + ' / ' + totalScans;
        if (index >= totalScans) {
            progressText.textContent = 'All scans completed!';
            runAllBtn.disabled = false;
            runAllBtn.textContent = 'Run All Scans';
        }
    }

    function submitNextScan() {
        if (currentIndex >= totalScans) {
            window.location.href = window.location.href + '&all_swept=1';
            return;
        }
        var form = forms[currentIndex];
        var formData = new FormData(form);

        runAllBtn.disabled = true;
        runAllBtn.textContent = 'Running...';
        var btn = form.querySelector('.scan-btn');
        btn.disabled = true;
        btn.textContent = 'Running...';

        fetch(form.action, {
            method: 'POST',
            body: formData
        }).then(function() {
            currentIndex++;
            updateProgress(currentIndex);
            setTimeout(function() {
                btn.disabled = false;
                btn.textContent = 'Run Scan';
                if (currentIndex < totalScans) {
                    submitNextScan();
                } else {
                    runAllBtn.disabled = false;
                    runAllBtn.textContent = 'Run All Scans';
                    window.location.href = window.location.href + '&all_swept=1';
                }
            }, 500);
        }).catch(function() {
            currentIndex++;
            updateProgress(currentIndex);
            setTimeout(function() {
                btn.disabled = false;
                btn.textContent = 'Run Scan';
                if (currentIndex < totalScans) {
                    submitNextScan();
                } else {
                    runAllBtn.disabled = false;
                    runAllBtn.textContent = 'Run All Scans';
                    window.location.href = window.location.href + '&all_swept=1';
                }
            }, 500);
        });
    }

    runAllBtn.addEventListener('click', function(e) {
        e.preventDefault();
        currentIndex = 0;
        progressDiv.classList.remove('hidden');
        updateProgress(0);
        submitNextScan();
    });

    if (window.location.search.indexOf('all_swept=1') > -1) {
        var alertDiv = document.createElement('div');
        alertDiv.className = 'mb-4 p-4 rounded-md bg-green-50 text-green-800 border border-green-200';
        alertDiv.innerHTML = '<p class="text-sm font-medium">All scans completed successfully.</p>';
        document.querySelector('.max-w-full').insertBefore(alertDiv, document.querySelector('#scan-cards'));
        var url = new URL(window.location);
        url.searchParams.delete('all_swept');
        window.history.replaceState({}, document.title, url.toString());
    }
})();
