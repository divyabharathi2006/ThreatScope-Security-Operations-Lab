<!-- cinematic-vfx-2026:begin -->
<p align="center"><img src="./readme-vfx/cinematic-2026.svg" width="100%" alt="Project-specific animated artwork" /></p>

## Investigation notebook

> A browser-based defensive security lab for learning how to organize evidence and analyze indicators.

- **Observe:** review the lab's sample indicators.
- **Analyze:** organize the supplied evidence and case context.
- **Document:** record findings in the learning workspace.

The case graph is illustrative, not an active incident.

<!-- cinematic-vfx-2026:end -->


<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=700&size=42&duration=3000&pause=1000&color=00E5FF&center=true&vCenter=true&width=850&height=90&lines=THREATSCOPE;BROWSER-BASED+SOC+LAB;INVESTIGATE.+ANALYZE.+DEFEND." alt="ThreatScope Animated Header" />

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:020024,50:003B5C,100:00E5FF&height=3&section=header" width="100%" />

### `CYBERSECURITY INVESTIGATION // IOC ANALYSIS // SOC SIMULATION`

<p>
  <img src="https://img.shields.io/badge/PROJECT-ThreatScope-00E5FF?style=for-the-badge&logo=target&logoColor=white" />
  <img src="https://img.shields.io/badge/PLATFORM-BROWSER-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white" />
  <img src="https://img.shields.io/badge/HTML-5-E34F26?style=for-the-badge&logo=html5&logoColor=white" />
  <img src="https://img.shields.io/badge/CSS-3-1572B6?style=for-the-badge&logo=css3&logoColor=white" />
  <img src="https://img.shields.io/badge/JAVASCRIPT-VANILLA-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" />
</p>

<p>
  <img src="https://img.shields.io/badge/BACKEND-NOT_REQUIRED-00C853?style=flat-square" />
  <img src="https://img.shields.io/badge/STORAGE-LOCALSTORAGE-8A2BE2?style=flat-square" />
  <img src="https://img.shields.io/badge/DEPLOYMENT-STATIC_WEB-00E5FF?style=flat-square" />
  <img src="https://img.shields.io/badge/PROJECT_TYPE-SOC_LAB-FF5252?style=flat-square" />
</p>

**A browser-based Security Operations Center lab for investigating suspicious URLs, domains, indicators of compromise, security events, and simulated attack scenarios.**

<img src="https://capsule-render.vercel.app/api?type=wave&color=0:00E5FF,50:003B5C,100:020024&height=100&section=header" width="100%" />

</div>

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+01+%5D+PROJECT+OVERVIEW" />

**ThreatScope** is a browser-based SOC lab designed for investigating suspicious URLs, domains, IOCs, alerts, and attack scenarios.

It runs entirely in the browser using:

- HTML
- CSS
- Vanilla JavaScript
- Browser `localStorage` persistence

<blockquote>
  <b>MISSION:</b> Provide an interactive cybersecurity investigation environment without requiring a backend server.
</blockquote>

### System characteristics

| Component | Implementation |
|---|---|
| Frontend | HTML, CSS, Vanilla JavaScript |
| Execution | Browser-based |
| Backend | Not required |
| Persistence | Browser localStorage |
| Data | Simulated cybersecurity dataset |
| Reports | JSON and CSV |
| Deployment | Static web application |

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+02+%5D+CORE+FEATURES" />

### <img src="https://img.shields.io/badge/01-DASHBOARD-00E5FF?style=flat-square" />

- Overview dashboard.
- KPI cards.
- Charts.
- Recent activity.

### <img src="https://img.shields.io/badge/02-URL+%26+DOMAIN+INSPECTION-FF5252?style=flat-square" />

- URL risk inspection.
- Domain risk inspection.
- Heuristic-based risk scoring.

### <img src="https://img.shields.io/badge/03-IOC+ANALYSIS-8A2BE2?style=flat-square" />

- IOC analysis.
- IOC type detection.
- Watchlist management.
- Investigation notes and tags.

### <img src="https://img.shields.io/badge/04-EVENT+EXPLORER-00C853?style=flat-square" />

- Security event timeline.
- Event explorer.
- Filtering and pagination.
- Event detail views.

### <img src="https://img.shields.io/badge/05-ATTACK+SIMULATIONS-FF9800?style=flat-square" />

Simulated security scenarios:

- Phishing.
- Brute-force.
- Malware.
- DNS.
- Exfiltration.

### <img src="https://img.shields.io/badge/06-THREAT+INTELLIGENCE-00E5FF?style=flat-square" />

- Threat intelligence source configuration panel.
- External integration configuration.

### <img src="https://img.shields.io/badge/07-REPORTING-2196F3?style=flat-square" />

- JSON reporting exports.
- CSV reporting exports.

### <img src="https://img.shields.io/badge/08-LOCAL+PERSISTENCE-8A2BE2?style=flat-square" />

Local persistence for:

- Investigations.
- Notes.
- Preferences.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+03+%5D+TECHNOLOGY+STACK" />

<div align="center">

| Technology | Purpose |
|---|---|
| <img src="https://skillicons.dev/icons?i=html" width="25"/> HTML5 | Application structure |
| <img src="https://skillicons.dev/icons?i=css" width="25"/> CSS3 | Visual design |
| <img src="https://skillicons.dev/icons?i=js" width="25"/> JavaScript | Application logic |
| Browser localStorage | Local data persistence |

</div>

### Architecture

```text
                 ┌─────────────────────────┐
                 │       THREATSCOPE       │
                 │     Browser SOC Lab     │
                 └────────────┬────────────┘
                              │
                 ┌────────────▼────────────┐
                 │       index.html        │
                 │    Application Shell    │
                 └────────────┬────────────┘
                              │
                 ┌────────────▼────────────┐
                 │      CSS STYLING        │
                 │  style.css / responsive │
                 └────────────┬────────────┘
                              │
                 ┌────────────▼────────────┐
                 │    JAVASCRIPT MODULES   │
                 │                         │
                 │ Routing & Validation    │
                 │ Risk Scoring            │
                 │ Insight Generation      │
                 │ Reporting & Exports     │
                 └────────────┬────────────┘
                              │
                 ┌────────────▼────────────┐
                 │      localStorage       │
                 │   Browser Persistence  │
                 └─────────────────────────┘
```

<sub>Conceptual architecture based on the supplied project description. No backend service is required.</sub>

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+04+%5D+LOCAL+INSTALLATION" />

### Step 1 — Open the project

Open the ThreatScope project folder in Visual Studio Code.

### Step 2 — Start a local web server

**Option A — Python HTTP server**

Open the terminal from the project root:

```powershell
python -m http.server 8000
```

**Option B — VS Code Live Server**

Use the Live Server extension if it is installed.

### Step 3 — Launch ThreatScope

Open your browser:

```text
http://localhost:8000
```

<details>
<summary><b>⚡ Quick launch commands</b></summary>

```powershell
# Navigate to your project folder
cd path\to\ThreatScope

# Start the local server
python -m http.server 8000
```

Then visit:

```text
http://localhost:8000
```

</details>

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+05+%5D+PROJECT+STRUCTURE" />

```text
ThreatScope/
│
├── index.html
│
├── css/
│   ├── style.css
│   └── responsive.css
│
├── js/
│   └── *.js
│
└── data/
    └── demo-data.js
```

### File descriptions

| File / Directory | Description |
|---|---|
| `index.html` | Application shell |
| `css/style.css` | Visual design |
| `css/responsive.css` | Responsive layout rules |
| `js/*.js` | Application modules for routing, validation, scoring, insight generation, and exports |
| `data/demo-data.js` | Simulated cybersecurity dataset for local testing |

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+06+%5D+API+CONFIGURATION" />

ThreatScope does not embed private API keys.

### External threat intelligence integrations

Potential services include:

- VirusTotal.
- Google Safe Browsing.

Direct browser-based API calls to these services are discouraged without a secure backend proxy.

### Integration behavior

If credentials are supplied in settings:

1. The application attempts a browser-safe lookup pattern.
2. Network policies may affect the request.
3. CORS restrictions may prevent successful access.
4. Quotas or rate limits may restrict requests.
5. Unavailable, unconfigured, or failed integrations are handled gracefully.

> [!WARNING]
> Never expose private API credentials in frontend JavaScript, browser settings, or exported files. Use a secure backend proxy for integrations that require secret credentials.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+07+%5D+DATA+PRIVACY+%26+SECURITY" />

ThreatScope uses browser-local persistence.

### Privacy principles

- No API secrets are stored in localStorage.
- Sensitive secrets should never be placed in browser settings.
- Sensitive secrets should never be included in exported files.
- Browser localStorage is not encrypted.
- Browser localStorage is not server-backed.

### Storage limitations

| Property | Behavior |
|---|---|
| Storage location | Browser localStorage |
| Persistence | Survives browser refresh |
| Encryption | Not provided by localStorage |
| Server synchronization | Not available |
| Browser-specific | Yes |

> [!CAUTION]
> localStorage is browser-specific and is not an encrypted storage system. Do not store sensitive credentials or confidential investigation secrets there.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+08+%5D+TESTING+CHECKLIST" />

Use this checklist to validate the application's main workflows.

### Dashboard

- [ ] Dashboard loads successfully.
- [ ] KPI cards display values.

### URL and domain inspector

- [ ] URL inspector validates malformed input.
- [ ] URL inspector calculates a risk score.

### IOC analyzer

- [ ] IOC type detection works.
- [ ] Notes can be added.
- [ ] Tags can be added.
- [ ] Watchlist actions work.

### Event explorer

- [ ] Event filtering works.
- [ ] Pagination works.
- [ ] Timeline events open the correct detail view.

### Attack simulations

- [ ] Simulation scenarios can run.
- [ ] Scenarios can reset.
- [ ] Scenarios calculate scores.

### Reporting

- [ ] JSON exports generate valid files.
- [ ] CSV exports generate valid files.

### Persistence and settings

- [ ] Data persists after refresh.
- [ ] Theme switching works.
- [ ] Settings can be imported.
- [ ] Settings can be exported without breaking the schema.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+09+%5D+PROJECT+LIMITATIONS" />

> [!IMPORTANT]
> ThreatScope is intentionally built as a frontend-only demonstration.

### What ThreatScope does not claim to do

- It does not inspect real network traffic.
- It does not collect live external detections without explicit configuration.
- It is not a production SOC system.
- It does not provide a backend service.
- It does not provide encrypted localStorage.

### Intended use

ThreatScope is intended as a browser-based SOC lab for exploring investigation workflows, analyzing simulated security data, and practicing security operations concepts.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+10+%5D+PROJECT+SUMMARY" />

<div align="center">

| Capability | Implementation |
|---|---|
| SOC dashboard | Browser-based |
| URL/domain analysis | Heuristic scoring |
| IOC investigation | Analysis and watchlist |
| Security events | Timeline and explorer |
| Attack scenarios | Simulated |
| Threat intelligence | Configurable sources |
| Reporting | JSON and CSV |
| Persistence | localStorage |
| Backend | Not required |

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:00E5FF,50:003B5C,100:020024&height=3&section=footer" width="100%" />

<img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=700&size=25&duration=3000&pause=1000&color=00E5FF&center=true&vCenter=true&width=750&height=55&lines=THREATSCOPE;INVESTIGATE+SMARTER.+UNDERSTAND+THREATS." alt="ThreatScope Animated Footer" />

**THREATSCOPE — BROWSER-BASED SOC LAB**

<sub>Cybersecurity Investigation • IOC Analysis • Security Event Exploration • Attack Simulation</sub>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:020024,50:003B5C,100:00E5FF&height=100&section=footer" width="100%" />

</div>
