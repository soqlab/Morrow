/* The window GitHub returns the user to after an OAuth round trip (/auth/github/callback,
   app.py: _gh_callback_page). The outcome and the GitHub login are on the box as data-connected
   and data-login; nothing is written into a script by the server. */
(function () {
  "use strict";
  var box = document.getElementById("ghResult");
  document.getElementById("ghClose").addEventListener("click", function () { window.close(); });
  if (box.dataset.connected === "true") {
    // Notify the opener that GitHub is now connected
    if (window.opener) {
      window.opener.postMessage({type:'github_connected',login:box.dataset.login || ''}, '*');
    }
    setTimeout(() => window.close(), 2000);
  }
})();
