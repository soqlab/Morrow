/* The vendor self-attestation portal (/vendor-attestation/<token>, app.py: _vendor_attestation_portal_html).
   The invite's token is on the form as data-token; nothing is written into a script by the server. */
    const token = document.getElementById('attestForm').dataset.token || '';
    const checks = [...document.querySelectorAll('.q')];
    const scoreEl = document.getElementById('score');
    function score() {
      const checked = checks.filter(x => x.checked).length;
      const value = Math.round((checked / Math.max(1, checks.length)) * 100);
      scoreEl.textContent = String(value);
      return value;
    }
    checks.forEach(x => x.addEventListener('change', score));
    document.getElementById('attestForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById('submitBtn');
      const msg = document.getElementById('msg');
      btn.disabled = true;
      msg.className = 'msg';
      msg.textContent = 'Submitting attestation...';
      const domains = document.getElementById('domains').value.split(/\r?\n|,/).map(x => x.trim()).filter(Boolean);
      const evidenceLines = document.getElementById('evidence').value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
      const payload = {
        submitted_by: document.getElementById('submitted_by').value.trim(),
        signer_title: document.getElementById('signer_title').value.trim(),
        domains,
        readiness_score: score(),
        answers: Object.fromEntries(checks.map(x => [x.id.replace(/^q_/, ''), x.checked])),
        evidence_refs: { notes: evidenceLines }
      };
      try {
        const res = await fetch(`/vendor-attestation/${encodeURIComponent(token)}/submit`, {
          method:'POST',
          headers: {'Content-Type':'application/json'},
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'submission failed');
        msg.className = 'msg ok';
        msg.textContent = `Submitted. Attestation id: ${data.submission && data.submission.id ? data.submission.id : 'recorded'}`;
      } catch (e) {
        msg.className = 'msg bad';
        msg.textContent = e.message || String(e);
      } finally {
        btn.disabled = false;
      }
    });
    score();
