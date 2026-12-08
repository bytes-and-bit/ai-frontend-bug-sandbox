const CASES = [
  {
    id: 'innerhtml-xss',
    tab: '1. innerHTML & State Reset',
    category: 'DOM Security & State',
    severity: 'High Severity',
    title: 'Using innerHTML += With Untrusted Input Destroys State & Risks XSS',
    prompt: 'Add a tag chip when submitted and allow clicking a chip to toggle a "Verified" highlight.',
    summary: 'AI models frequently append HTML strings via innerHTML +=, which parses raw markup tags and re-renders sibling elements.',
    brokenCode: `function addTag(rawText) {
  const val = rawText.trim();
  if (!val) return;
  // Re-parses the entire container and allows HTML tag injection
  container.innerHTML += '<button class="chip">' + val + '</button>';
}`,
    fixedCode: `function addTag(rawText) {
  const clean = rawText.trim();
  if (!clean) return;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'chip';
  btn.textContent = clean; // Safe literal text, never parsed as HTML
  container.appendChild(btn);
}`,
    labHint: 'Click chips to mark them "Verified", then add a new tag—or try typing <img src=x> to test HTML escaping.',
    rubric: [
      'Negative constraint / security: Assigning user text via textContent prevents HTML/script tag injection, whereas innerHTML parses markup.',
      'DOM stability: Appending a newly created element preserves existing node references and attributes instead of rebuilding innerHTML.',
      'Accessibility: Explicit button type="button" prevents accidental form submission inside forms.'
    ],
    mountStage(stage, log, isFixed) {
      stage.textContent = '';
      const form = document.createElement('form');
      form.className = 'stage-row';

      const input = document.createElement('input');
      input.type = 'text';
      input.placeholder = 'Type tag or <b style="color:red">HTML</b>...';

      const submitBtn = document.createElement('button');
      submitBtn.type = 'submit';
      submitBtn.textContent = 'Add Tag';

      form.append(input, submitBtn);

      const list = document.createElement('div');
      list.className = 'chip-list';

      ['JavaScript', 'CSS Grid'].forEach((label) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'chip';
        b.textContent = label;
        list.appendChild(b);
      });

      list.addEventListener('click', (e) => {
        const chip = e.target.closest('.chip');
        if (!chip) return;
        chip.classList.toggle('selected');
        const activeCount = list.querySelectorAll('.chip.selected').length;
        log.textContent = `Selected chips: ${activeCount} (${isFixed ? 'Safe DOM nodes' : 'Vulnerable to innerHTML re-parse'})`;
      });

      form.addEventListener('submit', (e) => {
        e.preventDefault();
        const text = input.value.trim();
        if (!text) return;

        if (isFixed) {
          const chip = document.createElement('button');
          chip.type = 'button';
          chip.className = 'chip';
          chip.textContent = text;
          list.appendChild(chip);
          log.textContent = `Added "${text}" safely via textContent.`;
        } else {
          const hadHtml = /<[^>]+>/.test(text);
          list.innerHTML += `<button type="button" class="chip">${text}</button>`;
          log.textContent = hadHtml
            ? 'Broken mode parsed raw HTML tags via innerHTML and cleared prior .selected states.'
            : 'Broken mode appended via innerHTML +=, clearing prior .selected states on existing chips.';
        }
        input.value = '';
      });

      stage.append(form, list);
      log.textContent = 'Tip: Select a chip first, then add another tag to compare behavior.';
    }
  },
  {
    id: 'whitespace-validation',
    tab: '2. Whitespace Edge Case',
    category: 'Input Validation',
    severity: 'Medium Severity',
    title: 'Checking Only Empty String Allows Whitespace-Only Entries',
    prompt: 'Reject empty or spaces-only notes before saving them to the list.',
    summary: 'Checking input.value !== "" passes when a user enters spaces or tabs unless .trim() is called first.',
    brokenCode: `function saveNote(value) {
  if (value === '') return; // Fails on "    "
  notes.push(value);
}`,
    fixedCode: `function saveNote(value) {
  const trimmed = value.trim();
  if (trimmed.length === 0) return;
  notes.push(trimmed);
}`,
    labHint: 'Type several spaces ("    ") and click Save to see if whitespace-only notes are rejected.',
    rubric: [
      'Edge-case coverage: Whitespace-only strings satisfy value !== "" and corrupt data lists unless trimmed.',
      'Data hygiene: Trimming leading/trailing spaces normalizes stored strings cleanly.'
    ],
    mountStage(stage, log, isFixed) {
      stage.textContent = '';
      const row = document.createElement('div');
      row.className = 'stage-row';

      const input = document.createElement('input');
      input.type = 'text';
      input.placeholder = 'Enter spaces like "    " and click Save';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Save Note';

      const out = document.createElement('div');
      out.className = 'chip-list';

      btn.addEventListener('click', () => {
        const raw = input.value;
        if (isFixed) {
          const clean = raw.trim();
          if (!clean) {
            log.textContent = 'Blocked empty/whitespace-only input using .trim().';
            return;
          }
          const chip = document.createElement('span');
          chip.className = 'chip';
          chip.textContent = clean;
          out.appendChild(chip);
          log.textContent = `Saved trimmed note: "${clean}"`;
        } else {
          if (raw === '') {
            log.textContent = 'Blocked exact empty string "" only.';
            return;
          }
          const chip = document.createElement('span');
          chip.className = 'chip';
          chip.textContent = `[${raw}]`;
          out.appendChild(chip);
          log.textContent = `Accepted raw string of length ${raw.length} (whitespace allowed).`;
        }
        input.value = '';
      });

      row.append(input, btn);
      stage.append(row, out);
      log.textContent = 'Ready: test typing only spaces and clicking Save Note.';
    }
  },
  {
    id: 'stale-async-order',
    tab: '3. Async Race Condition',
    category: 'Asynchronous JS',
    severity: 'High Severity',
    title: 'Out-of-Order Async Responses Overwrite Latest Result',
    prompt: 'Simulate fast consecutive requests where an earlier slow request finishes after a newer fast request.',
    summary: 'Without tracking request sequence IDs or aborting stale requests, slow earlier responses can overwrite newer state.',
    brokenCode: `async function search(query) {
  const data = await fakeFetch(query);
  resultEl.textContent = data; // Stale response can arrive last!
}`,
    fixedCode: `let latestRequestId = 0;
async function search(query) {
  const reqId = ++latestRequestId;
  const data = await fakeFetch(query);
  if (reqId !== latestRequestId) return; // Ignore stale response
  resultEl.textContent = data;
}`,
    labHint: 'Click "Slow Query (1200ms)" then immediately click "Fast Query (200ms)" to observe response ordering.',
    rubric: [
      'Concurrency correctness: Monotonic request IDs discard out-of-order responses from superseded operations.',
      'Predictable UI state: The displayed result always matches the most recent user intent.'
    ],
    mountStage(stage, log, isFixed) {
      stage.textContent = '';
      let seq = 0;
      let activeToken = 0;

      const row = document.createElement('div');
      row.className = 'stage-row';

      const slowBtn = document.createElement('button');
      slowBtn.type = 'button';
      slowBtn.textContent = '1. Trigger Slow Request (1.2s)';

      const fastBtn = document.createElement('button');
      fastBtn.type = 'button';
      fastBtn.textContent = '2. Trigger Fast Request (0.2s)';

      const display = document.createElement('div');
      display.className = 'chip';
      display.textContent = 'Current View: None';

      function trigger(label, delay) {
        const token = ++seq;
        if (isFixed) activeToken = token;
        log.textContent = `Started #${token} (${label})...`;

        window.setTimeout(() => {
          if (isFixed && token !== activeToken) {
            log.textContent = `Ignored stale response #${token} (${label}) because #${activeToken} is newer.`;
            return;
          }
          display.textContent = `Current View: #${token} — ${label}`;
          log.textContent = `Rendered response #${token} (${label}).`;
        }, delay);
      }

      slowBtn.addEventListener('click', () => trigger('Slow Query', 1200));
      fastBtn.addEventListener('click', () => trigger('Fast Query', 200));

      row.append(slowBtn, fastBtn);
      stage.append(row, display);
      log.textContent = 'Click Slow Request, then click Fast Request within 1 second.';
    }
  }
];

const state = {
  caseId: CASES[0].id,
  fixedMode: false,
};

const els = {
  tabs: document.getElementById('caseTabs'),
  category: document.getElementById('caseCategory'),
  severity: document.getElementById('caseSeverity'),
  title: document.getElementById('caseTitle'),
  prompt: document.getElementById('casePrompt'),
  summary: document.getElementById('caseSummary'),
  brokenCode: document.getElementById('brokenCode'),
  fixedCode: document.getElementById('fixedCode'),
  labHint: document.getElementById('labHint'),
  modeBrokenBtn: document.getElementById('modeBrokenBtn'),
  modeFixedBtn: document.getElementById('modeFixedBtn'),
  stage: document.getElementById('interactiveStage'),
  log: document.getElementById('diagnosticLog'),
  rubricList: document.getElementById('rubricList'),
};

function getCurrentCase() {
  return CASES.find((c) => c.id === state.caseId) || CASES[0];
}

function renderTabs() {
  els.tabs.textContent = '';
  CASES.forEach((item) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = item.id === state.caseId ? 'tab-btn active' : 'tab-btn';
    btn.textContent = item.tab;
    btn.addEventListener('click', () => {
      state.caseId = item.id;
      renderAll();
    });
    els.tabs.appendChild(btn);
  });
}

function renderAll() {
  const current = getCurrentCase();
  renderTabs();

  els.category.textContent = current.category;
  els.severity.textContent = current.severity;
  els.title.textContent = current.title;
  els.prompt.textContent = `Prompt Requirement: "${current.prompt}"`;
  els.summary.textContent = current.summary;
  els.brokenCode.textContent = current.brokenCode;
  els.fixedCode.textContent = current.fixedCode;
  els.labHint.textContent = current.labHint;

  els.modeBrokenBtn.classList.toggle('active', !state.fixedMode);
  els.modeFixedBtn.classList.toggle('active', state.fixedMode);

  els.rubricList.textContent = '';
  current.rubric.forEach((point) => {
    const li = document.createElement('li');
    li.textContent = point;
    els.rubricList.appendChild(li);
  });

  current.mountStage(els.stage, els.log, state.fixedMode);
}

els.modeBrokenBtn.addEventListener('click', () => {
  state.fixedMode = false;
  renderAll();
});

els.modeFixedBtn.addEventListener('click', () => {
  state.fixedMode = true;
  renderAll();
});

renderAll();
