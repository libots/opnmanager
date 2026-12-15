/* Updates page: while deploy/update.sh works, poll its status and log, then reload to show the result. The web
   server restarts during an install, so failed requests are expected for a few seconds and are retried. */
(function () {
  var box = document.getElementById('update-status');
  if (!box || box.dataset.busy !== '1') return;
  var log = document.getElementById('update-log'), message = box.querySelector('[data-update-message]');
  function poll() {
    fetch(box.dataset.statusUrl, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (data) {
        if (log && data.log) { log.textContent = data.log; log.scrollTop = log.scrollHeight; }
        if (message && data.message) message.textContent = data.message;
        if (data.busy) setTimeout(poll, 2000); else location.reload();
      })
      .catch(function () { setTimeout(poll, 3000); });
  }
  setTimeout(poll, 2000);
})();
