(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  let activeTab = 'text';
  let ocrText = '';
  let lastResult = null, lastInput = '';

  // ---------- Tabs ----------
  document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => setTab(t.dataset.tab)));
  function setTab(name) {
    activeTab = name;
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('hidden', p.dataset.panel !== name));
  }

  // ---------- Samples ----------
  const samplesEl = $('#samples');
  window.SCAM_SAMPLES.forEach((s) => {
    const b = document.createElement('button');
    b.className = 'chip' + (/genuine/i.test(s.tag) ? ' safe' : '');
    b.textContent = s.tag;
    b.onclick = () => { setTab('text'); $('#input-text').value = s.text; run(); };
    samplesEl.appendChild(b);
  });

  // ---------- Screenshot OCR ----------
  const drop = $('#drop'), fileInput = $('#input-image');
  ['dragenter', 'dragover'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.remove('drag'); }));
  drop.addEventListener('drop', (ev) => { const f = ev.dataTransfer.files[0]; if (f) handleImage(f); });
  fileInput.addEventListener('change', () => { if (fileInput.files[0]) handleImage(fileInput.files[0]); });
  document.addEventListener('paste', (ev) => {
    const item = [...(ev.clipboardData?.items || [])].find((i) => i.type.startsWith('image/'));
    if (item) { setTab('image'); handleImage(item.getAsFile()); }
  });

  function loadTesseract() {
    if (window.Tesseract) return Promise.resolve();
    return new Promise((res, rej) => {
      const s = document.createElement('script');
      s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js';
      s.onload = res; s.onerror = () => rej(new Error('Could not load the OCR library. Check your internet connection.'));
      document.head.appendChild(s);
    });
  }
  async function handleImage(file) {
    const status = $('#ocr-status');
    const url = URL.createObjectURL(file);
    $('#preview').src = url; $('#preview').classList.remove('hidden');
    ocrText = '';
    status.textContent = '⏳ Loading on-device text reader…';
    try {
      await loadTesseract();
      const { data } = await Tesseract.recognize(file, 'eng', {
        logger: (m) => { if (m.status === 'recognizing text') status.textContent = `🔎 Reading text… ${Math.round(m.progress * 100)}%`; }
      });
      ocrText = (data.text || '').trim();
      if (!ocrText) { status.textContent = 'No readable text found in this image. Try a clearer screenshot or paste the text.'; return; }
      status.innerHTML = '✅ Text extracted. Analyzing…';
      run();
    } catch (e) { status.textContent = '⚠️ ' + e.message; }
  }

  // ---------- Analyze ----------
  $('#analyze').addEventListener('click', run);
  $('#input-text').addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run(); });
  $('#input-link').addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  $('#clear').addEventListener('click', () => {
    $('#input-text').value = ''; $('#input-link').value = ''; ocrText = '';
    $('#preview').classList.add('hidden'); $('#ocr-status').textContent = '';
    $('#result').classList.add('hidden');
  });

  function currentInput() {
    if (activeTab === 'link') { const v = $('#input-link').value.trim(); return v ? 'Link: ' + v : ''; }
    if (activeTab === 'image') return ocrText;
    return $('#input-text').value;
  }

  function run() {
    const input = currentInput();
    if (!input.trim()) { toast(activeTab === 'image' ? 'Upload a screenshot first' : 'Paste something to check first'); return; }
    const btn = $('#analyze'); btn.disabled = true; btn.textContent = 'Analyzing…';
    setTimeout(() => {
      const r = window.ScamEngine.analyze(input);
      lastResult = r; lastInput = input;
      render(r, input);
      btn.disabled = false; btn.textContent = 'Analyze for scams';
      $('#result').classList.remove('hidden');
      $('#result').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 250);
  }

  function colorFor(level) { return level === 'high' ? 'var(--high)' : level === 'medium' ? 'var(--med)' : 'var(--low)'; }

  function render(r, input) {
    // Gauge
    const fill = $('#gauge-fill');
    fill.style.stroke = colorFor(r.level);
    fill.style.strokeDashoffset = 157 - (157 * r.score) / 100;
    animateNumber($('#score'), r.score);
    const v = $('#verdict'); v.textContent = (r.level === 'high' ? '⛔ ' : r.level === 'medium' ? '⚠️ ' : '✅ ') + r.verdict; v.className = 'verdict ' + r.level;
    $('#summary').textContent = r.summary;
    $('#type-badges').innerHTML = r.types.map((t) => `<span class="badge">${t.icon} ${esc(t.name)}</span>`).join('');

    // Highlights
    let html = '', pos = 0;
    r.spans.forEach((s) => {
      html += esc(input.slice(pos, s.index));
      html += `<mark tabindex="0" data-why="${esc(s.labels.join(' • '))}">${esc(input.substr(s.index, s.length))}</mark>`;
      pos = s.index + s.length;
    });
    html += esc(input.slice(pos));
    $('#highlighted').innerHTML = html;

    // Flags
    $('#flags').innerHTML = r.flags.length ? r.flags.map((f) => {
      const cls = f.weight >= 0.4 ? '' : f.weight >= 0.2 ? 'w-med' : 'w-low';
      const sev = f.weight >= 0.4 ? 'High' : f.weight >= 0.2 ? 'Medium' : 'Low';
      const ev = f.id !== 'url' && f.evidence?.length ? `<div class="flag-ev">Found: “${f.evidence.map(esc).join('”, “')}”</div>` : '';
      const why = f.id === 'url' ? 'The link shows warning signs. See Link forensics below.' : f.explain;
      return `<li class="${cls}"><div class="flag-head"><span>${esc(f.label)}</span><span class="flag-weight">${sev} risk</span></div><div class="flag-why">${esc(why)}</div>${ev}</li>`;
    }).join('') : '<li class="none" style="border:none;background:none">No common scam red flags found.</li>';
    $('#safe-signals').innerHTML = r.safeSignals.map((s) => `<div class="safe-sig">✅ <strong>${esc(s.label)}.</strong> ${esc(s.explain)}</div>`).join('');

    // URLs
    if (r.urls.length) {
      $('#url-card').classList.remove('hidden');
      $('#urls').innerHTML = r.urls.map((u) => {
        const lvl = u.score >= 0.5 ? 'high' : u.score >= 0.2 ? 'medium' : 'low';
        const txt = lvl === 'high' ? 'Dangerous' : lvl === 'medium' ? 'Suspicious' : (u.official ? 'Official domain' : 'No issues found');
        const items = u.flags.map((f) => `<li><strong>${esc(f.label)}</strong>: ${esc(f.explain)}</li>`).join('');
        return `<div class="url-row"><div class="url-top"><span class="url-host">${esc(u.url)}</span><span class="tag ${lvl}">${txt}</span></div>${items ? `<ul>${items}</ul>` : ''}</div>`;
      }).join('');
    } else $('#url-card').classList.add('hidden');

    // Prevention
    const types = r.types.length ? r.types : [];
    let prevent = types.map((t) => `<div class="prevent-type"><h4>${t.icon} ${esc(t.name)}</h4><p>${esc(t.about)}</p><ol>${t.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol></div>`).join('');
    if (r.level !== 'low' || !prevent) {
      prevent += `<div class="prevent-type"><h4>✅ Golden rules</h4><ol>
        <li>Stop. Don't click links, call numbers, scan QR codes or install apps from this message.</li>
        <li>Never share OTP, UPI PIN, CVV or passwords. No genuine organisation asks for them.</li>
        <li>Verify independently using the official app or website, or a number you already trust.</li>
        <li>Talk to someone you trust before paying anything. Scammers depend on secrecy and panic.</li>
        <li>If you lost money, call <strong>1930</strong> immediately and report at <a href="https://cybercrime.gov.in" target="_blank" rel="noopener">cybercrime.gov.in</a>.</li></ol></div>`;
    }
    $('#prevent').innerHTML = prevent;

    // ML insight
    $('#ml-insight').innerHTML = `<div>Text classifier scam probability: <strong>${r.ml.probability}%</strong></div>
      <div class="ml-bar"><span style="width:${r.ml.probability}%"></span></div>
      ${r.ml.topWords.length ? `<div class="hint">Words that pushed the classifier toward "scam": ${r.ml.topWords.map((w) => `<span class="word">${esc(w)}</span>`).join('')}</div>` : ''}
      <div class="hint">Rule engine flags: ${r.flags.length} · Links checked: ${r.urls.length} · Safe signals: ${r.safeSignals.length}</div>`;

    // Share
    $('#share-wa').href = 'https://wa.me/?text=' + encodeURIComponent(shareText(r));
  }

  function shareText(r) {
    const flags = r.flags.slice(0, 4).map((f) => '• ' + f.label).join('\n');
    return `🛡️ Scam Shield check: ${r.verdict} (risk ${r.score}/100)\n\n${flags ? 'Red flags:\n' + flags + '\n\n' : ''}Never share OTP / UPI PIN. Lost money? Call 1930 or report at cybercrime.gov.in\nCheck any message: ${location.href.split('#')[0]}`;
  }

  $('#copy-report').addEventListener('click', async () => {
    if (!lastResult) return;
    const t = shareText(lastResult) + '\n\nSummary: ' + lastResult.summary;
    try { await navigator.clipboard.writeText(t); toast('Safety report copied'); } catch { toast('Copy failed: select and copy manually'); }
  });

  function animateNumber(el, to) {
    const start = performance.now(); const from = 0;
    const step = (now) => { const p = Math.min(1, (now - start) / 900); el.textContent = Math.round(from + (to - from) * p); if (p < 1) requestAnimationFrame(step); };
    requestAnimationFrame(step);
  }
  function toast(msg) {
    const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg; document.body.appendChild(t);
    setTimeout(() => t.remove(), 2200);
  }

  // ---------- Scam library ----------
  $('#library').innerHTML = Object.values(window.ScamEngine.SCAM_TYPES).map((t) =>
    `<div class="lib"><div class="ic">${t.icon}</div><h4>${esc(t.name)}</h4><p>${esc(t.about)}</p></div>`).join('');

  // ---------- Quiz ----------
  const QUIZ = [
    { text: 'Your HDFC account will be suspended today. Update PAN now at hdfc-netbanking-kyc.in to avoid block.', scam: true },
    { text: 'Rs 1,250.00 debited from A/c XX4321 to VPA zomato@hdfcbank on 06-12. Not you? Call 1800-202-6161.', scam: false },
    { text: 'Hi, I am HR from a top MNC. Earn ₹4000/day liking Instagram posts. Pay ₹999 registration to start, join t.me/earnhub', scam: true },
    { text: 'Your OTP for Flipkart login is 739201. Do not share this OTP with anyone.', scam: false },
    { text: 'Customs officer here. Your parcel has illegal passports. You are under digital arrest. Do not tell your family and stay on the video call.', scam: true },
    { text: 'Congratulations! You won an iPhone 16 in our lucky draw. Pay ₹49 delivery charge at bit.ly/claim-iph', scam: true }
  ];
  let qi = 0, qScore = 0;
  function renderQuiz() {
    const box = $('#quiz-box');
    if (qi >= QUIZ.length) {
      box.innerHTML = `<p><strong>You scored ${qScore}/${QUIZ.length}.</strong> ${qScore === QUIZ.length ? 'Excellent! You can spot scams like a pro. 🎉' : 'Good effort! Remember: urgency, links, fees and secrecy are the biggest giveaways.'}</p><button class="btn" id="q-restart">Try again</button>`;
      $('#q-restart').onclick = () => { qi = 0; qScore = 0; renderQuiz(); };
      return;
    }
    const q = QUIZ[qi];
    box.innerHTML = `<div class="q-progress">Question ${qi + 1} of ${QUIZ.length} · Score ${qScore}</div><div class="q-msg">“${esc(q.text)}”</div>
      <div class="q-actions"><button class="btn" data-a="1">🚩 Scam</button><button class="btn" data-a="0">✅ Safe</button></div><div id="q-fb"></div>`;
    box.querySelectorAll('[data-a]').forEach((b) => b.onclick = () => {
      const ans = b.dataset.a === '1'; const right = ans === q.scam; if (right) qScore++;
      const r = window.ScamEngine.analyze(q.text);
      const why = q.scam ? r.flags.slice(0, 3).map((f) => f.label).join(', ') : (r.safeSignals.map((s) => s.label).join(', ') || 'it is an expected, informational message with no requests for money or codes');
      $('#q-fb').innerHTML = `<div class="q-feedback ${right ? 'right' : 'wrong'}">${right ? '✅ Correct!' : '❌ Not quite.'} This is <strong>${q.scam ? 'a scam' : 'genuine'}</strong>. ${q.scam ? 'Red flags: ' : 'Why: '}${esc(why)}. <br/><button class="btn small" id="q-next" style="margin-top:8px">Next →</button></div>`;
      box.querySelectorAll('[data-a]').forEach((x) => x.disabled = true);
      $('#q-next').onclick = () => { qi++; renderQuiz(); };
    });
  }
  renderQuiz();
})();
