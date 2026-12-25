(() => {
  'use strict';

  // Supports both standalone root (/) and mounted HoneyMux preview (/novacampus/)
  const isMountedPreview = window.location.pathname.startsWith('/novacampus');
  const BASE_PATH = isMountedPreview ? '/novacampus' : '';
  const API_BASE = `${BASE_PATH}/api`;
  const IMG_BASE = `${BASE_PATH}/images`;

  const state = {
    catalog: { schools: [], courses: [], research: [], events: [], resources: [] },
    searchQuery: '',
    schoolFilter: 'all',
    levelFilter: 'all',
    searchResults: null,
    portalUser: null,
    portalToken: null,
    loginError: null,
    admissionsNotice: null,
  };

  try {
    const saved = sessionStorage.getItem('nc_portal_user');
    if (saved) state.portalUser = JSON.parse(saved);
  } catch {
    // Ignore storage error
  }

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function resolveImg(src) {
    const clean = String(src || '').replace(/^\/images\//, '');
    return `${IMG_BASE}/${clean}`;
  }

  function getRoute() {
    const raw = (window.location.hash || '#/').replace(/^#/, '');
    if (raw.startsWith('/academics')) return 'academics';
    if (raw.startsWith('/research')) return 'research';
    if (raw.startsWith('/admissions')) return 'admissions';
    if (raw.startsWith('/campus')) return 'campus';
    if (raw.startsWith('/portal')) return 'portal';
    return 'home';
  }

  function updateHeader(route) {
    document.querySelectorAll('.main-nav a').forEach((link) => {
      link.classList.toggle('is-active', link.getAttribute('data-nav') === route);
    });
    const portalBtn = document.getElementById('header-portal-btn');
    if (portalBtn) {
      portalBtn.textContent = state.portalUser ? 'My Dashboard' : 'Student Portal';
    }
  }

  /* --------------------------- Home View --------------------------- */
  function renderHome() {
    const { schools, research, events } = state.catalog;
    const r0 = research[0];
    const r1 = research[1];
    const r2 = research[2];
    const r3 = research[3];

    return `
      <div class="view-fade">
        <section class="hero">
          <img
            src="${resolveImg('/images/hero-campus.jpg')}"
            alt="NovaCampus University quadrangle at golden hour"
            class="hero-img"
            referrerpolicy="no-referrer"
          />
          <div class="hero-scrim" aria-hidden="true"></div>
          <div class="container">
            <div class="hero-content">
              <div class="eyebrow">Northbridge Campus · Fall 2026 Admissions Open</div>
              <h1>Where rigorous inquiry meets real-world engineering.</h1>
              <p>
                A modern research university uniting computer science, biomedical engineering, sustainable architecture, and public policy across four collaborative schools.
              </p>
              <div class="hero-actions">
                <a href="#/academics" class="btn btn-amber">Explore Course Catalog</a>
                <a href="#/admissions" class="btn btn-ghost-light">Plan a Campus Visit</a>
              </div>
            </div>
          </div>
        </section>

        <section class="stats-strip" aria-label="University highlights">
          <div class="container stats-grid">
            <div class="stat-item">
              <div class="stat-value">14,200</div>
              <div class="stat-label">Undergraduate &amp; graduate students</div>
            </div>
            <div class="stat-item">
              <div class="stat-value">86</div>
              <div class="stat-label">Accredited degree programs</div>
            </div>
            <div class="stat-item">
              <div class="stat-value">$410M</div>
              <div class="stat-label">Annual sponsored research funding</div>
            </div>
            <div class="stat-item">
              <div class="stat-value">96%</div>
              <div class="stat-label">Graduates placed within 6 months</div>
            </div>
          </div>
        </section>

        <section class="section">
          <div class="container">
            <div class="section-head">
              <div>
                <div class="eyebrow">Research &amp; Discovery</div>
                <h2>Active laboratories shaping resilient systems.</h2>
                <p>Faculty and students collaborate directly on verifiable cybersecurity, autonomous robotics, biomedical imaging, and low-carbon civic design.</p>
              </div>
              <a href="#/research" class="text-link">View all research centers →</a>
            </div>

            <div class="bento-grid">
              ${
                r0
                  ? `<article class="bento-card bento-wide">
                      <div class="bento-media">
                        <img src="${resolveImg(r0.image)}" alt="${esc(r0.title)}" referrerpolicy="no-referrer" />
                      </div>
                      <div class="bento-body">
                        <div class="meta-line">
                          <span>${esc(r0.lead)}</span>
                          <span aria-hidden="true">·</span>
                          <span>${esc(r0.funding)}</span>
                        </div>
                        <h3>${esc(r0.title)}</h3>
                        <p>${esc(r0.focus)}</p>
                        <div class="bento-foot">
                          <span>${esc(r0.paper)}</span>
                        </div>
                      </div>
                    </article>`
                  : ''
              }
              ${
                r1
                  ? `<article class="bento-card bento-narrow">
                      <div class="bento-media">
                        <img src="${resolveImg(r1.image)}" alt="${esc(r1.title)}" referrerpolicy="no-referrer" />
                      </div>
                      <div class="bento-body">
                        <div class="meta-line">
                          <span>${esc(r1.lead)}</span>
                          <span aria-hidden="true">·</span>
                          <span>${esc(r1.funding)}</span>
                        </div>
                        <h3>${esc(r1.title)}</h3>
                        <p>${esc(r1.focus)}</p>
                      </div>
                    </article>`
                  : ''
              }
              ${
                r2
                  ? `<article class="bento-card bento-half">
                      <div class="bento-media">
                        <img src="${resolveImg(r2.image)}" alt="${esc(r2.title)}" referrerpolicy="no-referrer" />
                      </div>
                      <div class="bento-body">
                        <div class="meta-line">
                          <span>${esc(r2.lead)}</span>
                          <span aria-hidden="true">·</span>
                          <span>${esc(r2.funding)}</span>
                        </div>
                        <h3>${esc(r2.title)}</h3>
                        <p>${esc(r2.focus)}</p>
                      </div>
                    </article>`
                  : ''
              }
              ${
                r3
                  ? `<article class="bento-card bento-half">
                      <div class="bento-media">
                        <img src="${resolveImg(r3.image)}" alt="${esc(r3.title)}" referrerpolicy="no-referrer" />
                      </div>
                      <div class="bento-body">
                        <div class="meta-line">
                          <span>${esc(r3.lead)}</span>
                          <span aria-hidden="true">·</span>
                          <span>${esc(r3.funding)}</span>
                        </div>
                        <h3>${esc(r3.title)}</h3>
                        <p>${esc(r3.focus)}</p>
                      </div>
                    </article>`
                  : ''
              }
            </div>
          </div>
        </section>

        <section class="section section-subtle">
          <div class="container">
            <div class="section-head">
              <div>
                <div class="eyebrow">Academic Schools</div>
                <h2>Four colleges. One interconnected campus.</h2>
              </div>
              <a href="#/academics" class="text-link">Browse all 18 featured courses →</a>
            </div>
            <div class="bento-grid">
              ${schools
                .map(
                  (s) => `
                  <article class="bento-card bento-half">
                    <div class="bento-body">
                      <div class="meta-line tabular">
                        <span>${s.students.toLocaleString()} students</span>
                        <span aria-hidden="true">·</span>
                        <span>${s.programs} programs</span>
                        <span aria-hidden="true">·</span>
                        <span>Dean: ${esc(s.dean)}</span>
                      </div>
                      <h3>${esc(s.name)}</h3>
                      <p>${esc(s.highlight)}</p>
                      <div class="bento-foot">
                        <a href="#/academics" data-jump-school="${esc(s.id)}" class="text-link">Explore courses →</a>
                      </div>
                    </div>
                  </article>
                `,
                )
                .join('')}
            </div>
          </div>
        </section>

        <section class="section">
          <div class="container split-grid">
            <div>
              <div class="eyebrow">Upcoming on Campus</div>
              <h2 style="font-family: var(--font-display); font-size: clamp(1.75rem, 2.6vw, 2.25rem); margin: 0 0 24px; color: var(--bg-navy); line-height: 1.2;">
                Lectures, symposia, and open house dates.
              </h2>
              <div class="event-list">
                ${events
                  .map(
                    (e) => `
                    <div class="event-row">
                      <div>
                        <div class="event-date">${esc(e.date)}</div>
                        <div class="event-time">${esc(e.time)}</div>
                      </div>
                      <div>
                        <div class="event-title">${esc(e.title)}</div>
                        <div class="event-loc">${esc(e.location)} · ${esc(e.category)}</div>
                      </div>
                      <a href="#/admissions" class="text-link">RSVP</a>
                    </div>
                  `,
                  )
                  .join('')}
              </div>
            </div>
            <div class="split-media">
              <img
                src="${resolveImg('/images/campus-courtyard.jpg')}"
                alt="NovaCampus Student Union courtyard in late afternoon"
                referrerpolicy="no-referrer"
              />
            </div>
          </div>
        </section>

        <section class="section section-navy">
          <div class="container section-head" style="margin-bottom: 0; align-items: center;">
            <div>
              <div class="eyebrow" style="color: #fbbf24;">Student &amp; Faculty Access</div>
              <h2>Ready to manage courses, grades, and advising?</h2>
              <p>Sign in with your NovaCampus ID to access enrolled schedules, upcoming assignments, and library records.</p>
            </div>
            <a href="#/portal" class="btn btn-amber">Open Student Portal</a>
          </div>
        </section>
      </div>
    `;
  }

  /* ------------------------- Academics View ------------------------- */
  function renderAcademics() {
    const list = state.searchResults ?? state.catalog.courses;
    const schools = state.catalog.schools;

    return `
      <div class="view-fade">
        <div class="page-banner">
          <div class="container">
            <div class="eyebrow" style="color: #fbbf24;">Academics · Spring 2026</div>
            <h1>Course Catalog &amp; Syllabi</h1>
            <p>Search courses across four colleges by title, department, course code, or instructor. Click any row to review the full syllabus.</p>
          </div>
        </div>

        <section class="section">
          <div class="container">
            <form id="catalog-search-form" class="search-bar-panel">
              <input
                type="search"
                id="catalog-q"
                class="input"
                value="${esc(state.searchQuery)}"
                placeholder="Search courses (e.g., Distributed Systems, CS-342, Vance)..."
                aria-label="Search course catalog"
              />
              <select id="catalog-school" class="select" aria-label="Filter by school">
                <option value="all" ${state.schoolFilter === 'all' ? 'selected' : ''}>All Schools</option>
                ${schools
                  .map(
                    (s) =>
                      `<option value="${esc(s.id)}" ${state.schoolFilter === s.id ? 'selected' : ''}>${esc(s.name)}</option>`,
                  )
                  .join('')}
              </select>
              <select id="catalog-level" class="select" aria-label="Filter by level">
                <option value="all" ${state.levelFilter === 'all' ? 'selected' : ''}>All Levels</option>
                <option value="Undergraduate" ${state.levelFilter === 'Undergraduate' ? 'selected' : ''}>Undergraduate</option>
                <option value="Graduate" ${state.levelFilter === 'Graduate' ? 'selected' : ''}>Graduate</option>
              </select>
              <button type="submit" class="btn btn-navy">Search</button>
            </form>

            <div style="font-size: 13px; color: var(--ink-muted); margin-bottom: 14px;" class="tabular">
              Showing ${list.length} course${list.length === 1 ? '' : 's'}${state.searchQuery ? ` matching “${esc(state.searchQuery)}”` : ''}
            </div>

            <div class="course-table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>Code</th>
                    <th>Course Title</th>
                    <th>Department</th>
                    <th>Level</th>
                    <th>Instructor</th>
                    <th>Credits</th>
                  </tr>
                </thead>
                <tbody>
                  ${
                    list.length === 0
                      ? `<tr><td colspan="6" style="text-align: center; padding: 36px; color: var(--ink-muted);">No matching courses found for your query. Try searching another keyword or resetting filters.</td></tr>`
                      : list
                          .map(
                            (c) => `
                          <tr class="clickable" data-course-code="${esc(c.code)}">
                            <td class="mono" style="color: var(--accent); font-weight: 500; white-space: nowrap;">${esc(c.code)}</td>
                            <td>
                              <div style="font-weight: 600; color: var(--bg-navy);">${esc(c.title)}</div>
                              <div style="font-size: 12.5px; color: var(--ink-muted); margin-top: 2px;">${esc(c.schedule)}</div>
                            </td>
                            <td>${esc(c.department)}</td>
                            <td style="color: var(--ink-secondary);">${esc(c.level)}</td>
                            <td>${esc(c.instructor)}</td>
                            <td class="mono tabular">${c.credits}</td>
                          </tr>
                        `,
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </div>
    `;
  }

  /* ------------------------- Research View ------------------------- */
  function renderResearch() {
    return `
      <div class="view-fade">
        <div class="page-banner">
          <div class="container">
            <div class="eyebrow" style="color: #fbbf24;">Scholarship &amp; Innovation</div>
            <h1>Research Centers &amp; Institutes</h1>
            <p>With $410M in active annual grants, NovaCampus supports open, peer-reviewed research spanning security, robotics, health sciences, and architecture.</p>
          </div>
        </div>

        <section class="section">
          <div class="container bento-grid">
            ${state.catalog.research
              .map(
                (r) => `
                <article class="bento-card bento-half">
                  <div class="bento-media">
                    <img src="${resolveImg(r.image)}" alt="${esc(r.title)}" referrerpolicy="no-referrer" />
                  </div>
                  <div class="bento-body">
                    <div class="meta-line">
                      <span>Lead: ${esc(r.lead)}</span>
                      <span aria-hidden="true">·</span>
                      <span>${esc(r.funding)}</span>
                    </div>
                    <h3>${esc(r.title)}</h3>
                    <p>${esc(r.focus)}</p>
                    <div class="bento-foot">
                      <span>Recent paper: ${esc(r.paper)}</span>
                    </div>
                  </div>
                </article>
              `,
              )
              .join('')}
          </div>
        </section>
      </div>
    `;
  }

  /* ------------------------- Admissions View ------------------------- */
  function renderAdmissions() {
    return `
      <div class="view-fade">
        <div class="page-banner">
          <div class="container">
            <div class="eyebrow" style="color: #fbbf24;">Admissions &amp; Financial Aid</div>
            <h1>Join the Class of 2030</h1>
            <p>We review applicants holistically across academic preparation, original curiosity, and community contribution. Need-based aid covers 100% of demonstrated need.</p>
          </div>
        </div>

        <section class="section">
          <div class="container split-grid" style="align-items: start;">
            <div class="space-y-6">
              <div>
                <h2 style="font-family: var(--font-display); font-size: 26px; margin: 0 0 14px; color: var(--bg-navy);">Annual Tuition &amp; Aid Overview</h2>
                <div class="course-table-wrap">
                  <table class="data-table">
                    <thead>
                      <tr>
                        <th>Program</th>
                        <th>Tuition</th>
                        <th>Median Aid</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td><strong>Undergraduate</strong><div style="font-size:12px;color:var(--ink-muted)">Full-time B.S. / B.A.</div></td>
                        <td class="mono tabular">$46,200</td>
                        <td class="mono tabular">$29,400</td>
                      </tr>
                      <tr>
                        <td><strong>Graduate Master’s</strong><div style="font-size:12px;color:var(--ink-muted)">Engineering &amp; Policy</div></td>
                        <td class="mono tabular">$39,800</td>
                        <td class="mono tabular">$18,500</td>
                      </tr>
                      <tr>
                        <td><strong>Doctoral (Ph.D.)</strong><div style="font-size:12px;color:var(--ink-muted)">Fully funded fellowship</div></td>
                        <td class="mono tabular">$0</td>
                        <td class="mono tabular">$42,000 stipend</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <div style="margin-top: 32px;">
                <h2 style="font-family: var(--font-display); font-size: 24px; margin: 0 0 14px; color: var(--bg-navy);">Key Deadlines</h2>
                <div class="event-list">
                  <div class="event-row" style="grid-template-columns: 110px 1fr;">
                    <div class="event-date">Nov 01</div>
                    <div><div class="event-title">Early Action Application</div><div class="event-loc">Non-binding · Decisions released Dec 18</div></div>
                  </div>
                  <div class="event-row" style="grid-template-columns: 110px 1fr;">
                    <div class="event-date">Jan 15</div>
                    <div><div class="event-title">Regular Decision</div><div class="event-loc">Undergraduate &amp; transfer applications</div></div>
                  </div>
                  <div class="event-row" style="grid-template-columns: 110px 1fr;">
                    <div class="event-date">Feb 01</div>
                    <div><div class="event-title">Graduate Priority Review</div><div class="event-loc">Includes merit &amp; research assistantship awards</div></div>
                  </div>
                </div>
              </div>
            </div>

            <div class="panel">
              <div class="eyebrow">Connect with Admissions</div>
              <h2 style="font-family: var(--font-display); font-size: 24px; margin: 0 0 6px; color: var(--bg-navy);">Schedule a Campus Visit</h2>
              <p style="font-size: 13.5px; color: var(--ink-secondary); margin: 0 0 22px;">
                Reserve a student-led quadrangle tour or request a program brochure by email.
              </p>

              ${
                state.admissionsNotice
                  ? `<div class="notice ${state.admissionsNotice.ok ? 'notice-success' : 'notice-error'}" style="margin-bottom: 18px;">${esc(state.admissionsNotice.text)}</div>`
                  : ''
              }

              <form id="admissions-form" class="form-grid">
                <label class="field full">
                  <span>Full Name</span>
                  <input required name="fullName" class="input" placeholder="Alex Rivera" />
                </label>
                <label class="field full">
                  <span>Email Address</span>
                  <input required type="email" name="email" class="input" placeholder="alex.rivera@example.edu" />
                </label>
                <label class="field">
                  <span>Academic Interest</span>
                  <select name="program" class="select">
                    <option>Engineering &amp; Computing</option>
                    <option>Life &amp; Health Sciences</option>
                    <option>Architecture &amp; Design</option>
                    <option>Economics &amp; Policy</option>
                  </select>
                </label>
                <label class="field">
                  <span>Preferred Format</span>
                  <select name="visitType" class="select">
                    <option>In-person tour</option>
                    <option>Virtual info session</option>
                    <option>Program brochure</option>
                  </select>
                </label>
                <label class="field full">
                  <span>Questions (optional)</span>
                  <textarea name="note" rows="3" class="textarea" placeholder="Tell us about your academic interests or preferred dates..."></textarea>
                </label>
                <div class="field full">
                  <button type="submit" class="btn btn-amber" style="width: 100%;">Submit Request</button>
                </div>
              </form>
            </div>
          </div>
        </section>
      </div>
    `;
  }

  /* ------------------------- Campus Life View ------------------------- */
  function renderCampus() {
    return `
      <div class="view-fade">
        <div class="page-banner">
          <div class="container">
            <div class="eyebrow" style="color: #fbbf24;">Community &amp; Library</div>
            <h1>Campus Life at Northbridge</h1>
            <p>Explore residential colleges, student societies, quiet study spaces, and public academic publications.</p>
          </div>
        </div>

        <section class="section">
          <div class="container split-grid">
            <div class="split-media">
              <img src="${resolveImg('/images/library-atrium.jpg')}" alt="NovaCampus sunlit main library atrium" referrerpolicy="no-referrer" />
            </div>
            <div>
              <div class="eyebrow">Main Library &amp; Archives</div>
              <h2 style="font-family: var(--font-display); font-size: 28px; margin: 0 0 12px; color: var(--bg-navy);">Over 2.4 million volumes and open study tables.</h2>
              <p style="font-size: 15px; color: var(--ink-secondary); margin: 0 0 24px;">
                Open daily until midnight during term, the Northbridge Library Atrium pairs quiet reading balconies with collaborative media rooms and research librarians.
              </p>

              <div class="event-list">
                ${state.catalog.resources
                  .map(
                    (res) => `
                    <div class="event-row" style="grid-template-columns: 108px 1fr auto;">
                      <div class="mono" style="font-size: 12px; color: var(--accent);">${esc(res.code)}</div>
                      <div>
                        <div class="event-title">${esc(res.title)}</div>
                        <div class="event-loc">${esc(res.detail)} · ${esc(res.format)}</div>
                      </div>
                      <a href="${BASE_PATH}${esc(res.href)}" target="_blank" rel="noreferrer" class="text-link">Open</a>
                    </div>
                  `,
                  )
                  .join('')}
              </div>
            </div>
          </div>
        </section>

        <section class="section section-subtle">
          <div class="container split-grid">
            <div>
              <div class="eyebrow">Student Organizations</div>
              <h2 style="font-family: var(--font-display); font-size: 28px; margin: 0 0 12px; color: var(--bg-navy);">More than 140 student-run clubs and studios.</h2>
              <p style="font-size: 15px; color: var(--ink-secondary); margin: 0 0 18px;">
                From the Autonomous Robotics Society and Cybersecurity Capture-the-Flag Team to Chamber Music Collective and Alpine Outing Club, campus life thrives well beyond lecture halls.
              </p>
              <a href="#/admissions" class="btn btn-navy">Request Student Life Guide</a>
            </div>
            <div class="split-media">
              <img src="${resolveImg('/images/campus-courtyard.jpg')}" alt="Students gathered in the student union courtyard" referrerpolicy="no-referrer" />
            </div>
          </div>
        </section>
      </div>
    `;
  }

  /* ------------------------- Student Portal View ------------------------- */
  function renderPortal() {
    if (!state.portalUser) {
      return `
        <div class="view-fade">
          <div class="portal-login-wrap">
            <div class="portal-side-photo">
              <img src="${resolveImg('/images/lecture-hall.jpg')}" alt="NovaCampus lecture hall interior" referrerpolicy="no-referrer" />
              <div class="portal-side-scrim">
                <div class="eyebrow" style="color: #fbbf24; margin-bottom: 6px;">Single Sign-On</div>
                <h2>NovaCampus Portal</h2>
                <p>Access enrolled courses, assignment submissions, academic advising, and library loans in one place.</p>
              </div>
            </div>

            <div class="panel" style="display: flex; flex-direction: column; justify-content: center;">
              <h1 style="font-family: var(--font-display); font-size: 28px; margin: 0 0 6px; color: var(--bg-navy);">Sign in</h1>
              <p style="font-size: 13.5px; color: var(--ink-secondary); margin: 0 0 22px;">
                Enter your NovaCampus university email and password.
              </p>

              ${
                state.loginError
                  ? `<div class="notice notice-error" style="margin-bottom: 16px;">${esc(state.loginError)}</div>`
                  : ''
              }

              <form id="portal-login-form" style="display: flex; flex-direction: column; gap: 14px;">
                <label class="field">
                  <span>University Email</span>
                  <input required type="email" name="email" id="login-email" class="input" placeholder="you@novacampus.edu" autocomplete="username" />
                </label>
                <label class="field">
                  <span>Password</span>
                  <input required type="password" name="password" id="login-password" class="input" placeholder="Enter your password" autocomplete="current-password" />
                </label>
                <button type="submit" class="btn btn-navy" style="margin-top: 4px; width: 100%;">
                  Sign In to Portal
                </button>
              </form>

              <div class="portal-creds">
                <div style="font-weight: 600; color: var(--ink-primary);">Demo accounts (click to fill):</div>
                <button type="button" class="portal-cred-btn" data-fill-email="demo.student@novacampus.edu" data-fill-pass="NovaCampus2026!">
                  <span><strong>Student</strong> · demo.student@novacampus.edu</span>
                  <span class="mono" style="color: var(--accent);">Fill</span>
                </button>
                <button type="button" class="portal-cred-btn" data-fill-email="e.vance@novacampus.edu" data-fill-pass="Faculty2026!">
                  <span><strong>Faculty</strong> · e.vance@novacampus.edu</span>
                  <span class="mono" style="color: var(--accent);">Fill</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      `;
    }

    const u = state.portalUser;
    const enrolled = state.catalog.courses.filter((c) => (u.enrolledCourses || []).includes(c.code));

    return `
      <div class="view-fade">
        <div class="page-banner">
          <div class="container" style="display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 16px;">
            <div>
              <div class="eyebrow" style="color: #fbbf24;">${esc(u.role)} Portal · ${esc(u.term)}</div>
              <h1>Welcome back, ${esc(u.name)}.</h1>
              <p>${esc(u.program)} · ID ${esc(u.id)} · Advisor: ${esc(u.advisor)}</p>
            </div>
            <button type="button" id="portal-logout-btn" class="btn btn-ghost-light">Sign Out</button>
          </div>
        </div>

        <section class="section">
          <div class="container">
            <div class="portal-kpi-grid">
              <div class="kpi-card">
                <div class="kpi-label">${u.role === 'Faculty' ? 'Courses Teaching' : 'Cumulative GPA'}</div>
                <div class="kpi-val">${esc(u.role === 'Faculty' ? String(enrolled.length) : u.gpa)}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Active Credits</div>
                <div class="kpi-val">${esc(u.creditsEnrolled)}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Tuition Balance</div>
                <div class="kpi-val">${esc(u.tuitionBalance)}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Library Holds</div>
                <div class="kpi-val">${esc(u.libraryHolds)}</div>
              </div>
            </div>

            <div class="bento-grid">
              <div class="panel bento-wide">
                <h2 style="font-family: var(--font-display); font-size: 21px; margin: 0 0 16px; color: var(--bg-navy);">
                  ${u.role === 'Faculty' ? 'Teaching Schedule' : 'Enrolled Courses'}
                </h2>
                <div class="course-table-wrap">
                  <table class="data-table">
                    <thead>
                      <tr><th>Code</th><th>Course</th><th>Schedule</th><th>Credits</th></tr>
                    </thead>
                    <tbody>
                      ${enrolled
                        .map(
                          (c) => `
                          <tr class="clickable" data-course-code="${esc(c.code)}">
                            <td class="mono" style="color: var(--accent); font-weight: 500;">${esc(c.code)}</td>
                            <td><strong>${esc(c.title)}</strong></td>
                            <td style="font-size: 13px; color: var(--ink-secondary);">${esc(c.schedule)}</td>
                            <td class="mono tabular">${c.credits}</td>
                          </tr>
                        `,
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>

                <h2 style="font-family: var(--font-display); font-size: 20px; margin: 28px 0 12px; color: var(--bg-navy);">
                  Upcoming Tasks &amp; Deadlines
                </h2>
                <div class="event-list">
                  ${(u.assignments || [])
                    .map(
                      (a) => `
                      <div class="event-row" style="grid-template-columns: 84px 1fr auto;">
                        <div class="mono" style="font-size: 12px; color: var(--accent);">${esc(a.course)}</div>
                        <div>
                          <div class="event-title">${esc(a.title)}</div>
                          <div class="event-loc">Due ${esc(a.due)}</div>
                        </div>
                        <span style="font-size: 12.5px; color: var(--ink-secondary); font-weight: 500;">${esc(a.status)}</span>
                      </div>
                    `,
                    )
                    .join('')}
                </div>
              </div>

              <div class="bento-narrow" style="display: flex; flex-direction: column; gap: 20px;">
                <div class="panel">
                  <h2 style="font-family: var(--font-display); font-size: 19px; margin: 0 0 12px; color: var(--bg-navy);">Announcements</h2>
                  <div class="event-list">
                    ${(u.announcements || [])
                      .map(
                        (an) => `
                        <div class="event-row" style="grid-template-columns: 62px 1fr; padding: 12px 0;">
                          <div class="mono" style="font-size: 12px; color: var(--ink-muted);">${esc(an.date)}</div>
                          <div style="font-size: 13.5px; color: var(--ink-primary);">${esc(an.title)}</div>
                        </div>
                      `,
                      )
                      .join('')}
                  </div>
                </div>

                <div class="panel">
                  <h2 style="font-family: var(--font-display); font-size: 19px; margin: 0 0 12px; color: var(--bg-navy);">Library Checkouts</h2>
                  <div class="event-list">
                    ${(u.checkedOutBooks || [])
                      .map(
                        (bk) => `
                        <div class="event-row" style="grid-template-columns: 1fr; padding: 12px 0; gap: 2px;">
                          <div style="font-weight: 600; font-size: 13.5px;">${esc(bk.title)}</div>
                          <div style="font-size: 12.5px; color: var(--ink-secondary);">${esc(bk.author)} · Due ${esc(bk.due)}</div>
                        </div>
                      `,
                      )
                      .join('')}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>
      </div>
    `;
  }

  /* ------------------------- Syllabus Drawer ------------------------- */
  function openCourseDrawer(code) {
    const course = state.catalog.courses.find((c) => c.code === code);
    if (!course) return;
    document.getElementById('drawer-code').textContent = `${course.code} · ${course.department} · ${course.level}`;
    document.getElementById('drawer-title').textContent = course.title;
    document.getElementById('drawer-body').innerHTML = `
      <p style="margin: 0; font-size: 14.5px; color: var(--ink-secondary);">${esc(course.summary)}</p>
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 14px; padding: 16px 0; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); font-size: 13px;">
        <div><div style="color: var(--ink-muted);">Instructor</div><div style="font-weight: 600;">${esc(course.instructor)}</div></div>
        <div><div style="color: var(--ink-muted);">Credits</div><div class="mono">${course.credits} credits</div></div>
        <div><div style="color: var(--ink-muted);">Schedule</div><div>${esc(course.schedule)}</div></div>
        <div><div style="color: var(--ink-muted);">Enrollment</div><div class="mono">${esc(course.seats)}</div></div>
        <div style="grid-column: 1 / -1;"><div style="color: var(--ink-muted);">Prerequisites</div><div>${esc(course.prerequisites)}</div></div>
      </div>
      <div>
        <h3 style="font-family: var(--font-display); font-size: 17px; margin: 0 0 10px; color: var(--bg-navy);">Syllabus Outline</h3>
        <ul style="margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 8px; font-size: 13.5px; color: var(--ink-secondary);">
          ${(course.syllabus || []).map((line) => `<li>${esc(line)}</li>`).join('')}
        </ul>
      </div>
      <a href="#/admissions" class="btn btn-navy" id="drawer-enroll-link" style="margin-top: 8px;">Request Advising Information</a>
    `;
    document.getElementById('course-drawer').hidden = false;
    document.getElementById('drawer-enroll-link')?.addEventListener('click', closeCourseDrawer);
  }

  function closeCourseDrawer() {
    document.getElementById('course-drawer').hidden = true;
  }

  /* --------------------------- Render & Bind --------------------------- */
  function render() {
    const route = getRoute();
    updateHeader(route);
    const root = document.getElementById('app-root');
    if (route === 'academics') root.innerHTML = renderAcademics();
    else if (route === 'research') root.innerHTML = renderResearch();
    else if (route === 'admissions') root.innerHTML = renderAdmissions();
    else if (route === 'campus') root.innerHTML = renderCampus();
    else if (route === 'portal') root.innerHTML = renderPortal();
    else root.innerHTML = renderHome();
    bindViewHandlers();
  }

  async function runCatalogSearch() {
    const qs = new URLSearchParams({
      q: state.searchQuery,
      school: state.schoolFilter,
      level: state.levelFilter,
    });
    try {
      const resp = await fetch(`${API_BASE}/catalog/search?${qs.toString()}`);
      if (resp.ok) {
        const json = await resp.json();
        state.searchResults = json.courses;
      }
    } catch {
      state.searchResults = state.catalog.courses;
    }
    render();
  }

  function bindViewHandlers() {
    // Course drawer clicks
    document.querySelectorAll('[data-course-code]').forEach((row) => {
      row.addEventListener('click', () => openCourseDrawer(row.getAttribute('data-course-code')));
    });

    // School jump links on home
    document.querySelectorAll('[data-jump-school]').forEach((link) => {
      link.addEventListener('click', () => {
        state.schoolFilter = link.getAttribute('data-jump-school') || 'all';
        state.searchQuery = '';
        void runCatalogSearch();
      });
    });

    // Catalog search form
    const searchForm = document.getElementById('catalog-search-form');
    if (searchForm) {
      searchForm.addEventListener('submit', (e) => {
        e.preventDefault();
        state.searchQuery = document.getElementById('catalog-q').value.trim();
        state.schoolFilter = document.getElementById('catalog-school').value;
        state.levelFilter = document.getElementById('catalog-level').value;
        void runCatalogSearch();
      });
      ['catalog-school', 'catalog-level'].forEach((id) => {
        const el = document.getElementById(id);
        el?.addEventListener('change', () => {
          state.searchQuery = document.getElementById('catalog-q').value.trim();
          state.schoolFilter = document.getElementById('catalog-school').value;
          state.levelFilter = document.getElementById('catalog-level').value;
          void runCatalogSearch();
        });
      });
    }

    // Admissions form
    const admForm = document.getElementById('admissions-form');
    if (admForm) {
      admForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(admForm);
        try {
          const resp = await fetch(`${API_BASE}/admissions/inquire`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(Object.fromEntries(fd.entries())),
          });
          const json = await resp.json();
          if (!resp.ok) throw new Error(json.error || 'Submission failed.');
          state.admissionsNotice = { ok: true, text: json.message };
        } catch (err) {
          state.admissionsNotice = { ok: false, text: err.message || 'Unable to submit request.' };
        }
        render();
      });
    }

    // Portal demo credential autofill
    document.querySelectorAll('[data-fill-email]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const emailEl = document.getElementById('login-email');
        const passEl = document.getElementById('login-password');
        if (emailEl && passEl) {
          emailEl.value = btn.getAttribute('data-fill-email');
          passEl.value = btn.getAttribute('data-fill-pass');
        }
      });
    });

    // Portal login
    const loginForm = document.getElementById('portal-login-form');
    if (loginForm) {
      loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        state.loginError = null;
        const email = document.getElementById('login-email').value.trim();
        const password = document.getElementById('login-password').value;
        try {
          const resp = await fetch(`${API_BASE}/portal/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password }),
          });
          const json = await resp.json();
          if (!resp.ok) {
            state.loginError = json.error || 'Sign-in failed.';
          } else {
            state.portalToken = json.token;
            state.portalUser = json.profile;
            try {
              sessionStorage.setItem('nc_portal_user', JSON.stringify(json.profile));
            } catch {
              // ignore
            }
          }
        } catch {
          state.loginError = 'Unable to reach NovaCampus sign-in service.';
        }
        render();
      });
    }

    // Portal logout
    const logoutBtn = document.getElementById('portal-logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', async () => {
        try {
          await fetch(`${API_BASE}/portal/logout`, {
            method: 'POST',
            headers: state.portalToken ? { Authorization: `Bearer ${state.portalToken}` } : {},
          });
        } catch {
          // ignore
        }
        state.portalUser = null;
        state.portalToken = null;
        try {
          sessionStorage.removeItem('nc_portal_user');
        } catch {
          // ignore
        }
        render();
      });
    }
  }

  async function init() {
    document.getElementById('drawer-close-btn')?.addEventListener('click', closeCourseDrawer);
    document.getElementById('course-drawer')?.addEventListener('click', (e) => {
      if (e.target.id === 'course-drawer') closeCourseDrawer();
    });
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeCourseDrawer();
    });
    window.addEventListener('hashchange', () => {
      state.admissionsNotice = null;
      state.loginError = null;
      render();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    try {
      const resp = await fetch(`${API_BASE}/catalog`);
      if (resp.ok) {
        state.catalog = await resp.json();
      }
    } catch {
      // Fallback empty catalog
    }
    render();
  }

  void init();
})();
