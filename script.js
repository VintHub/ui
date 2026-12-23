// Automatically build header and footer on DOM load
document.addEventListener('DOMContentLoaded', () => {
    renderHeader();
    renderFooter();

    // Handle search page hash on load if present
    const hash = window.location.hash.substring(1);
    if (hash && document.getElementById('cveInput')) { 
        document.getElementById('cveInput').value = decodeURIComponent(hash).replace(/[–—−‑‒―]/g, '-').replace(/,/g, '\n'); 
        startAnalysis();
    }

    // Handle clear button visibility based on input content
    const searchInput = document.getElementById('cve-search-input');
    if (searchInput) {
        searchInput.addEventListener('input', updateClearButtonVisibility);
        updateClearButtonVisibility(); // Initial check on load
    }

    // Details page initialization & hash change binding
    if (document.body.dataset.page === 'details') {
        window.onhashchange = startDetailsAnalysis;
        startDetailsAnalysis();
    }
});

// ==========================================
// SHARED HELPER FOR UNIFIED API
// ==========================================

function parseProductsList(rawProducts) {
    const rawItems = Array.isArray(rawProducts)
        ? rawProducts
        : typeof rawProducts === 'string'
            ? rawProducts.split(',')
            : [];

    const cleaned = rawItems
        .map(item => String(item ?? '').trim())
        .filter(item => item && item.toUpperCase() !== 'N/A');

    return [...new Set(cleaned)];
}

async function fetchUnifiedCveData(cveId) {
    const parts = cveId.split('-');
    const year = parts[1];
    try {
        const res = await fetch(`https://cve.vinthub.io/${year}/${cveId}`);
        if (!res.ok) return null;
        return await res.json();
    } catch (e) {
        console.error(`Failed to fetch CVE data for ${cveId}:`, e);
        return null;
    }
}

// Shared helper to sort any CVSS list consistently
function sortCvssList(cvssList) {
    const getVersion = (item) => {
        const itemVector = item.vector || item.vectorString || undefined;
        const vec = itemVector || String(item.version || "");
        const match = vec.match(/(?:CVSS:)?(\d+)(?:\.(\d+))?/i);
        if (match) {
            const major = parseInt(match[1], 10);
            const minor = match[2] ? parseInt(match[2], 10) : 0;
            return { num: major + (minor / 10), label: `${major}.${minor}` };
        }
        // Fallback for v2 or text-only versions
        if (/^AV:[NAL]\/AC:[LMH]\/Au:[NSM]\//i.test(vec) || (!vec.startsWith("CVSS:") && vec.includes("Au:"))) {
            return { num: 2.0, label: '2.0' };
        }
        return { num: 0, label: String(item.version || 'N/A') };
    };

    const getSourcePriority = (item) => {
        const src = (item.source || "").trim().toUpperCase();
        if (src === "NVD") return 1;
        if (src === "CVELIST (CNA)") return 2;
        return 3;
    };

    return [...cvssList]
        .map((item, index) => ({
            item,
            index,
            ver: getVersion(item),
            sourcePrio: getSourcePriority(item)
        }))
        .sort((a, b) => {
            if (b.ver.num !== a.ver.num) return b.ver.num - a.ver.num;
            if (a.sourcePrio !== b.sourcePrio) return a.sourcePrio - b.sourcePrio;
            return a.index - b.index;
        });
}

function getBestCvss(cvssList) {
    if (!cvssList || !Array.isArray(cvssList) || cvssList.length === 0) return {};
    const sorted = sortCvssList(cvssList);
    const getScore = (item) => {
        const raw = item?.score ?? item?.baseScore;
        const num = typeof raw === 'number' ? raw : Number(raw);
        return Number.isNaN(num) ? 0 : num;
    };
    const nonZero = sorted.find(({ item }) => getScore(item) > 0);
    return (nonZero || sorted[0]).item;
}

function getCvssCalculatorUrl(vector, versionHint = "") {
    if (!vector || vector === "N/A") return null;

    const [{ ver }] = sortCvssList([{ vectorString: vector, version: versionHint }]);

    switch (ver.label) {
        case "2.0":
            return `https://nvd.nist.gov/vuln-metrics/cvss/v2-calculator?vector=${encodeURIComponent(vector)}`;
        case "3.0": {
            const vec = /^CVSS:3\.0\//i.test(vector) ? vector : `CVSS:3.0/${vector}`;
            return `https://www.first.org/cvss/calculator/3.0#${vec}`;
        }
        case "3.1": {
            const vec = /^CVSS:3\.1\//i.test(vector) ? vector : `CVSS:3.1/${vector}`;
            return `https://www.first.org/cvss/calculator/3.1#${vec}`;
        }
        case "4.0": {
            const vec = /^CVSS:4\.0\//i.test(vector) ? vector : `CVSS:4.0/${vector}`;
            return `https://www.first.org/cvss/calculator/4.0#${vec}`;
        }
        default:
            return null;
    }
}

function updateClearButtonVisibility() {
    const inputEl = document.getElementById('cve-search-input');
    const clearBtn = document.querySelector('.clear-btn');
    if (!inputEl || !clearBtn) return;

    if (inputEl.value.trim() === '') {
        clearBtn.style.display = 'none';
    } else {
        clearBtn.style.display = ''; // Reverts to default CSS layout when text is present
    }
}

function renderHeader() {
    const currentPage = document.body.dataset.page || 'home';

    const navLinks = [
        { name: 'Home', href: 'index.html', key: 'home' },
        { name: 'Search', href: 'search.html', key: 'search' },
        { name: 'News', href: 'news.html', key: 'news' },
        { name: 'API', href: 'api.html', key: 'api' }
    ];

    let navHtml = '';
    navLinks.forEach(link => {
        const isActive = currentPage === link.key ? 'active-nav' : '';
        const onclickAttr = link.onclick ? `onclick="${link.onclick}"` : '';
        const badgeHtml = link.badge ? `<span class="tag-new">${link.badge}</span>` : '';
        const styleAttr = link.key === 'api' ? 'style="position: relative;"' : '';

        navHtml += `<a href="${link.href}" class="nav-link ${isActive}" ${onclickAttr} ${styleAttr}>${link.name}${badgeHtml}</a>`;
    });

    const headerHtml = `
        <header>
            <div class="header-inner">
                <a href="index.html" class="brand-logo">
                    <img src="vinthub.svg" alt="Vulnerability Intelligence Hub">
                    <div class="brand-title-group">
                        <span class="brand-title">VINTHUB</span>
                        <span class="brand-subtitle">Vulnerability Intelligence Hub</span>
                    </div>
                </a>
                <nav class="main-nav">
                    ${navHtml}
                </nav>
            </div>
        </header>
    `;

    document.body.insertAdjacentHTML('afterbegin', headerHtml);
}

function renderFooter() {
    const footerContainer = document.getElementById('footer-container');
    if (!footerContainer) return;

    const currentYear = new Date().getFullYear();

    footerContainer.innerHTML = `
        <footer>
            <div class="footer-inner">
                <span class="footer-brand">Vinthub © ${currentYear}</span>
                <nav class="footer-nav">
                    <a href="about.html">About & FAQ</a>
                    <a href="https://www.linkedin.com/company/vinthub/" target="_blank" rel="noopener">LinkedIn</a>
            
                </nav>
            </div>
        </footer>
    `;
}

// Search trigger
function executeAnalysis() {
    const inputEl = document.getElementById('cve-search-input');
    if (!inputEl) return;

    const { cves, ghsas, euvds } = extractVulnInputs(inputEl.value);
    const allIds = [...cves, ...ghsas, ...euvds];

    if (allIds.length === 0) {
        alert("Please enter at least one valid CVE, GHSA, or EUVD ID.");
        return;
    }

    window.location.href = 'search.html#' + allIds.join(',');
}

function clearSearchInput() {
    const inputEl = document.getElementById('cve-search-input');
    if (inputEl) {
        inputEl.value = '';
        updateClearButtonVisibility();
    }
}

// Code Tab Switcher
function switchApiTab(tab) {
    ['curl', 'python'].forEach(t => {
        const tabEl = document.getElementById(`tab-${t}`);
        const codeEl = document.getElementById(`code-${t}`);
        if (tabEl) tabEl.classList.remove('active');
        if (codeEl) codeEl.classList.add('hidden');
    });

    const targetTab = document.getElementById(`tab-${tab}`);
    const targetCode = document.getElementById(`code-${tab}`);
    if (targetTab) targetTab.classList.add('active');
    if (targetCode) targetCode.classList.remove('hidden');
}

function copyCodeSnippet() {
    let textToCopy = '';
    const curlEl = document.getElementById('code-curl');
    const pyEl = document.getElementById('code-python');
    const jsEl = document.getElementById('code-js');

    if (curlEl && !curlEl.classList.contains('hidden')) {
        textToCopy = curlEl.innerText;
    } else if (pyEl && !pyEl.classList.contains('hidden')) {
        textToCopy = pyEl.innerText;
    } else if (jsEl && !jsEl.classList.contains('hidden')) {
        textToCopy = jsEl.innerText;
    } else if (curlEl) {
        textToCopy = curlEl.innerText;
    }

    const tempTextArea = document.createElement('textarea');
    tempTextArea.value = textToCopy;
    document.body.appendChild(tempTextArea);
    tempTextArea.select();
    document.execCommand('copy');
    document.body.removeChild(tempTextArea);

    const copyTextSpan = document.getElementById('copy-code-text');
    if (copyTextSpan) {
        copyTextSpan.innerText = 'Copied!';
        setTimeout(() => { copyTextSpan.innerText = 'Copy'; }, 2000);
    }
}

function showToast(msg) {
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.innerText = msg;
    document.body.appendChild(toast);
    setTimeout(() => { toast.style.transform = 'translateY(0)'; }, 10);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(0.5rem)';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

function scrollToSearch() {
    const searchSection = document.getElementById('search-section');
    const searchInput = document.getElementById('cve-search-input');
    if (searchSection) searchSection.scrollIntoView({ behavior: 'smooth' });
    if (searchInput) searchInput.focus();
}

function scrollToSection(id) {
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth' });
}

// ==========================================
// SEARCH PAGE LOGIC
// ==========================================

let globalData = [];
let currentSort = { col: 'score', desc: true };

const capitalize = (str) => {
    if (!str) return "";
    return str.split(/[\s_]+/).map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
};

const ssvcMap = {
    "Exploitation": { key: "E", values: { "none": "N", "poc": "P", "active": "A" } },
    "Automatable": { key: "A", values: { "no": "N", "yes": "Y" } },
    "Technical Impact": { key: "T", values: { "partial": "P", "total": "T" } }
};

const getSSVCDecision = (vector) => {
    if (!vector || vector === "N/A") return { label: "N/A", key: "N/A" };
    
    const decisionVector = vector.includes('/') ? vector.split('/').slice(1).join('/') : vector;

    const map = {
        "E:N/A:N/T:P": { label: "Track", key: "T" }, "E:N/A:N/T:T": { label: "Track*", key: "R" },
        "E:N/A:Y/T:P": { label: "Attend", key: "A" }, "E:N/A:Y/T:T": { label: "Attend", key: "A" },
        "E:P/A:N/T:P": { label: "Track*", key: "R" }, "E:P/A:N/T:T": { label: "Attend", key: "A" },
        "E:P/A:Y/T:P": { label: "Attend", key: "A" }, "E:P/A:Y/T:T": { label: "Attend", key: "A" },
        "E:A/A:N/T:P": { label: "Attend", key: "A" }, "E:A/A:N/T:T": { label: "Act", key: "C" },
        "E:A/A:Y/T:P": { label: "Act", key: "C" }, "E:A/A:Y/T:T": { label: "Act", key: "C" }
    };
    return map[decisionVector] || { label: "N/A", key: "N/A" };
};

function cleanPocLinks(urls) {
    if (!urls || urls.length === 0) return [];
    let normalized = urls.map(u => {
        let clean = u.trim().replace(/\/$/, "");
        return clean;
    });
    let uniqueMap = new Map();
    normalized.forEach(url => {
        let purePath = url.replace(/^https?:\/\//, "");
        let isHttps = url.startsWith("https");
        if (!uniqueMap.has(purePath)) {
            uniqueMap.set(purePath, url);
        } else {
            if (isHttps) uniqueMap.set(purePath, url);
        }
    });
    return [...new Set(Array.from(uniqueMap.values()))];
}

function getCvssSeverity(score) {
    if (typeof score !== 'number' || score < 0 || score > 10) return "Invalid Score";
    if (score === 0.0) return "Info";
    if (score <= 3.9) return "Low";
    if (score <= 6.9) return "Medium";
    if (score <= 8.9) return "High";
    return "Critical";
}

function normalizeGhsaId(rawId) {
    const match = rawId.trim().match(/^GHSA-([a-z0-9]{4})-([a-z0-9]{4})-([a-z0-9]{4})$/i);
    if (!match) return null;
    return `GHSA-${match[1].toLowerCase()}-${match[2].toLowerCase()}-${match[3].toLowerCase()}`;
}

function normalizeEuvdId(rawId) {
    const match = rawId.trim().match(/^EUVD-(\d{4})-\d+$/i);
    if (!match) return null;
    return rawId.trim().toUpperCase();
}

function extractVulnInputs(text) {
    const cleaned = (text || '').replace(/[–—−‑‒―]/g, '-');
    const cves = [...new Set((cleaned.match(/\bCVE-\d{4}-\d+\b/gi) || []).map(id => id.toUpperCase()))];
    const ghsas = [...new Set((cleaned.match(/\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/gi) || []).map(id => normalizeGhsaId(id)).filter(Boolean))];
    const euvds = [...new Set((cleaned.match(/\bEUVD-\d{4}-\d+\b/gi) || []).map(id => normalizeEuvdId(id)).filter(Boolean))];
    return { cves, ghsas, euvds };
}

async function tryResolveAltIdToCve(rawId) {
    try {
        return await resolveIdToCve(rawId);
    } catch (_) {
        return null;
    }
}

// Runs worker over items with at most `limit` in flight
async function runPool(items, limit, worker) {
    let next = 0;
    const run = async () => {
        while (next < items.length) {
            const i = next++;
            await worker(items[i], i);
        }
    };
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
}

async function startAnalysis() {
    const cveInputEl = document.getElementById('cveInput');
    if (!cveInputEl) return;

    let input = cveInputEl.value.replace(/[–—−‑‒―]/g, '-');
    cveInputEl.value = input;
    const status = document.getElementById('status');
    if (status) status.innerText = "Working...";

    const { cves, ghsas, euvds } = extractVulnInputs(input);
    const totalInputs = cves.length + ghsas.length + euvds.length;

    globalData = [];
    const tbody = document.getElementById('tableBody');
    if (!tbody) return;

    if (totalInputs === 0) {
        if (status) status.innerText = "No valid CVE, GHSA, or EUVD IDs found.";
        tbody.innerHTML = "";
        return;
    }

    tbody.innerHTML = `<tr><td colspan="13" style="text-align:center; padding: 4rem; color: #94a3b8;">Resolving IDs and scanning database...</td></tr>`;

    // Map cveId -> { ghsa: Set<string>, euvd: Set<string> }
    const cveAliasMap = new Map();
    const ensureAliasEntry = (cveId) => {
        if (!cveAliasMap.has(cveId)) {
            cveAliasMap.set(cveId, { ghsa: new Set(), euvd: new Set() });
        }
        return cveAliasMap.get(cveId);
    };

    cves.forEach(cveId => ensureAliasEntry(cveId));

    let stepCount = 0;
    const unresolvedAltIds = [];

    for (const ghsaId of ghsas) {
        stepCount++;
        if (status) status.innerText = `Resolving ${ghsaId}... (${stepCount}/${totalInputs})`;
        const resolvedCve = await tryResolveAltIdToCve(ghsaId);
        if (resolvedCve) {
            ensureAliasEntry(resolvedCve).ghsa.add(ghsaId);
        } else {
            unresolvedAltIds.push(ghsaId);
        }
    }

    for (const euvdId of euvds) {
        stepCount++;
        if (status) status.innerText = `Resolving ${euvdId}... (${stepCount}/${totalInputs})`;
        const resolvedCve = await tryResolveAltIdToCve(euvdId);
        if (resolvedCve) {
            ensureAliasEntry(resolvedCve).euvd.add(euvdId);
        } else {
            unresolvedAltIds.push(euvdId);
        }
    }

    for (const badId of unresolvedAltIds) {
        globalData.push({
            cveId: badId,
            sourceGhsa: [],
            sourceEuvd: [],
            isInvalid: true,
            isRejected: false,
            published: "—",
            products: "—",
            cwe: "—",
            capec: "—",
            sev: "—",
            score: 0,
            vector: "—",
            ssvc: "—",
            ssvcDecision: { label: "—", key: "N/A" },
            epss: "—",
            epssVal: 0,
            kev: "-",
            knownRansomware: false,
            pocs: []
        });
    }

    const uniqueCves = Array.from(cveAliasMap.keys());
    let processedCveCount = 0;

    const baseRows = globalData.slice();
    const cveRows = new Array(uniqueCves.length);
    // Keeps rows in input order, whatever order the requests finish in
    const addRow = (i, row) => {
        cveRows[i] = row;
        globalData = [...baseRows, ...cveRows.filter(Boolean)];
    };

    await runPool(uniqueCves, 6, async (cveId, index) => {

        const aliases = cveAliasMap.get(cveId);
        const sourceGhsa = Array.from(aliases.ghsa);
        const sourceEuvd = Array.from(aliases.euvd);

        const data = await fetchUnifiedCveData(cveId);
        processedCveCount++;
        const overallDone = stepCount + processedCveCount;
        const overallTotal = stepCount + uniqueCves.length;
        if (status) status.innerText = `Working... ${overallDone} out of ${overallTotal} done [${Math.round((overallDone / overallTotal) * 100)}%]`;
        const isRejected = data && (data.state === "REJECTED" || data.status === "REJECTED" || data.cveMetadata?.state === "REJECTED" || data.cveMetadata?.status === "REJECTED");

        if (!data || isRejected) {
            addRow(index, {
                cveId,
                sourceGhsa,
                sourceEuvd,
                isInvalid: !data,
                isRejected: !!isRejected,
                published: "—",
                products: "—",
                cwe: "—",
                capec: "—",
                sev: "—",
                score: 0,
                vector: "—",
                ssvc: "—",
                ssvcDecision: { label: "—", key: "N/A" },
                epss: "—",
                epssVal: 0,
                kev: "-",
                knownRansomware: false,
                pocs: []
            });
            renderTable();
            return;
        }

        const products = parseProductsList(data.products);
        const published = data.published_date?.nvd || data.published_date?.cveorg || "Unpublished";

        const cvssObj = getBestCvss(data.cvss);
        const rawScore = cvssObj.score ?? cvssObj.baseScore;
        const hasScore = typeof rawScore === 'number' && !Number.isNaN(rawScore);
        const score = hasScore ? rawScore : 0;
        const vector = cvssObj.vector || cvssObj.vectorString || "N/A";
        const rawSev = cvssObj.baseSeverity || cvssObj.severity;
        const sev = rawSev
            ? String(rawSev).toUpperCase()
            : (hasScore ? getCvssSeverity(score).toUpperCase() : "UNKNOWN");

        const epssVal = typeof data.epss?.score === 'number' && !isNaN(data.epss.score) ? data.epss.score : 0;
        const epss = (typeof data.epss?.score === 'number' && !isNaN(data.epss.score)) ? (data.epss.score * 100).toFixed(3) + "%" : "N/A";

        const kevInfo = data.cisa_kev || {};
        const isKev = kevInfo.in_cisa_kev || false;
        const kev = isKev ? (kevInfo.added_date || "Yes") : "-";
        const knownRansomware = kevInfo.ransomware_campaign_use || false;

        const pocs = cleanPocLinks(data.pocs || []);
        const cwe = (data.cwe || []).map(c => c.id || c).join(', ') || "N/A";
        const capec = (data.capec || []).map(c => c.id || c).join(', ') || "N/A";

        let ssvcVec = "N/A";
        const ssvcFactors = data.ssvc?.factors;
        const rawExploitation = ssvcFactors?.Exploitation ?? ssvcFactors?.exploitation;
        const rawAutomatable = ssvcFactors?.Automatable ?? ssvcFactors?.automatable;
        const rawTechImpact = ssvcFactors?.["Technical Impact"] ?? ssvcFactors?.technical_impact;

        if (rawExploitation && rawAutomatable && rawTechImpact) {
            const eVal = ssvcMap.Exploitation.values[String(rawExploitation).toLowerCase()] || "N";
            const aVal = ssvcMap.Automatable.values[String(rawAutomatable).toLowerCase()] || "N";
            const tVal = String(rawTechImpact).toLowerCase() === "total" ? "T" : "P";
            ssvcVec = `SSVCv2/E:${eVal}/A:${aVal}/T:${tVal}`;
        }
        const decision = getSSVCDecision(ssvcVec);

        addRow(index, {
            cveId,
            sourceGhsa,
            sourceEuvd,
            published,
            products,
            cwe,
            capec,
            sev,
            score,
            vector,
            ssvc: ssvcVec,
            ssvcDecision: decision,
            epss,
            epssVal,
            kev,
            knownRansomware,
            pocs
        });
        renderTable();
    });

    if (status) status.innerText = `Analysis complete. Vulnerabilities: ${globalData.length}`;
}

function renderTable() {
    const formatVulnIdCell = (item, color = 'var(--brand-accent)', hoverOutColor = '#3b82f6', linkable = true) => {
        const origins = [...(item.sourceGhsa || []), ...(item.sourceEuvd || [])];
        const originSuffix = origins.length > 0
            ? ` <span style="color:#94a3b8; font-weight:normal; font-size:0.78rem;">(${origins.join(', ')})</span>`
            : '';

        const idBold = `<b style="color:${color}" onmouseover="this.style.color='#f1f5f9';" onmouseout="this.style.color='${hoverOutColor}';">${item.cveId}</b>`;
        const idEl = linkable
            ? `<a href="./details.html#${item.cveId}" style="text-decoration: none;">${idBold}</a>`
            : idBold;

        return `${idEl}${originSuffix}`;
    };

    const filterEl = document.getElementById('tableFilter');
    const tbody = document.getElementById('tableBody');
    if (!tbody) return;

    const filter = filterEl ? filterEl.value.toLowerCase() : '';
    let displayData = globalData.filter(item => Object.values(item).some(val => String(val?.label || val).toLowerCase().includes(filter)));

    const getBOD2604SLA = (ssvcVec, isKev) => {
        if (!ssvcVec || ssvcVec === "N/A") {
            return { ext: "N/A", int: "N/A" };
        }

        const parts = ssvcVec.split('/');
        const aPart = parts.find(p => p.startsWith('A:'));
        const tPart = parts.find(p => p.startsWith('T:'));

        if (!aPart || !tPart) {
            return { ext: "N/A", int: "N/A" };
        }

        const isA = aPart.split(':')[1] === 'Y';
        const isT = tPart.split(':')[1] === 'T';
        const isK = isKev;

        const getSla = (isPublic, isK, isA, isT) => {
            if (isK && isT) return "3 Days + Triage";
            if (isPublic) {
                if (!isK && isA && isT) return "3 Days";
                if (!isK && !isA && !isT) return "60 Days";
                return "14 Days"; 
            } else {
                if ((isK && !isT) || (!isK && isA && isT)) return "14 Days";
                if (!isK && !isA && !isT) return "Next Upgrade";
                return "60 Days"; 
            }
        };

        return { ext: getSla(true, isK, isA, isT), int: getSla(false, isK, isA, isT) };
    };

    displayData.sort((a, b) => {
        let valA = a[currentSort.col], valB = b[currentSort.col];
        if (currentSort.col === 'pocs') { valA = valA.length; valB = valB.length; }
        if (currentSort.col === 'bod') {
            const bodA = getBOD2604SLA(a.ssvc, a.kev !== '-').ext;
            const bodB = getBOD2604SLA(b.ssvc, b.kev !== '-').ext;
            const weight = { "3 Days + Triage": 1, "3 Days": 2, "14 Days": 3, "60 Days": 4, "Next Upgrade": 5, "N/A": 6 };
            valA = weight[bodA] || 7;
            valB = weight[bodB] || 7;
        }

        if (typeof valA === 'string') return currentSort.desc ? valB.localeCompare(valA) : valA.localeCompare(valB);
        return currentSort.desc ? valB - valA : valA - valB;
    });

    tbody.innerHTML = displayData.map(item => {
        if (item.isInvalid || item.isRejected) {
            const label = item.isRejected ? "REJECTED" : "INVALID ID";
            const color = item.isRejected ? "#f59e0b" : "#ef4444";
            const bg = item.isRejected ? "rgba(245, 158, 11, 0.05)" : "rgba(239, 68, 68, 0.05)";
            return `<tr>
                <td class="no-break">${formatVulnIdCell(item, color, color, !item.isInvalid)}</td>
                <td colspan="12" style="text-align:center; color:${item.isRejected ? '#f59e0b' : '#94a3b8'}; letter-spacing: 0.1em; font-weight: bold; padding: 1rem; background: ${bg};">${label}</td>
            </tr>`;
        }
        
        const isKev = item.kev !== '-';
        const bod = getBOD2604SLA(item.ssvc, isKev);
        const productsDisplay = Array.isArray(item.products)
            ? (item.products.length > 0 ? item.products.join(', ') : 'N/A')
            : String(item.products || '');
        
        return `
        <tr>
            <td class="no-break">${formatVulnIdCell(item)}</td>
            <td style="color:#94a3b8; font-size: 0.75rem;">${item.published}</td>
            <td class="products-cell">
                <div id="prod-text-${item.cveId}" class="products-text truncated">${productsDisplay}</div>
                ${productsDisplay.length > 200 ? `<span id="prod-btn-${item.cveId}" class="toggle-products" onclick="toggleProducts('${item.cveId}')">Show More</span>` : ''}
            </td>
            <td><span class="badge sev-${item.sev.replace('/', '')}">${item.sev}</span></td>
            <td><b style="color:#f1f5f9">${item.score > 0 ? item.score.toFixed(1) : '—'}</b></td>
            <td class="vector-cell">${item.vector}</td>
            <td class="vector-cell">${item.ssvc}</td>
            <td>${item.epss}</td>
            <td>
                ${item.kev !== '-' ? `<span class="kev-warning">⚠️ ${item.kev}</span>` : ''}
                ${item.knownRansomware ? `<span class="ransom-badge">☣️ RANSOMWARE</span>` : (item.kev === '-' ? '—' : '')}
            </td>
            <td>
                ${item.pocs.length > 0 ? (
                    item.pocs.length <= 2 
                    ? item.pocs.map((url, idx) => `<a href="${url}" class="poc-btn" target="_blank" title="${url}">💀 ${idx + 1}</a>`).join('')
                    : item.pocs.slice(0, 2).map((url, idx) => `<a href="${url}" class="poc-btn" target="_blank" title="${url}">💀 ${idx + 1}</a>`).join('') + 
                      `<button class="poc-btn" onclick="showAllPocs('${item.cveId}')" style="background:#7f1d1d; color:white; border:none; cursor:pointer;">+${item.pocs.length - 2}</button>`
                ) : '—'}
            </td>
            <td>
                <div style="background: rgba(0, 0, 0, 0.2); font-size: 9px; padding: 4px; border-radius: 4px; border: 1px solid rgba(255,255,255,0.1);">
                    <div style="display: grid; grid-template-columns: auto 1fr; gap: 2px 6px; align-items: center;">
                        <span style="color: #94a3b8; text-align: right; padding-bottom: 5px;">PUB:</span>
                        <span style="text-align: left; font-weight: 600; padding-bottom: 5px;">${bod.ext}</span>
                        <span style="color: #94a3b8; text-align: right;">INT:</span>
                        <span style="text-align: left; font-weight: 600;">${bod.int}</span>
                    </div>
                </div>
            </td>
            <td>
                ${item.cwe === "N/A" ? "" : item.cwe.split(', ').map(c => `<a href="https://cwe.mitre.org/data/definitions/${c.replace('CWE-', '')}.html" class="cwe-link" target="_blank">${c}</a>`).join(', ')}
                ${item.capec !== "N/A" && item.cwe !== "N/A" ? '<br/>' : ''}
                ${item.capec === "N/A" ? (item.cwe === "N/A" ? "N/A" : "") : item.capec.split(', ').map(c => `<a href="https://capec.mitre.org/data/definitions/${c.replace('CAPEC-', '')}.html" class="capec-link" target="_blank">${c}</a>`).join(', ')}
            </td>
            <td>
                <a class="btn-action btn-nvd" href="https://nvd.nist.gov/vuln/detail/${item.cveId}" target="_blank">NVD ↗</a>
                <a class="btn-action btn-cve" href="https://www.cve.org/CVERecord?id=${item.cveId}" target="_blank">CVE ↗</a>
                ${item.kev !== '-' ? `<a class="btn-action btn-kev-link" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${item.cveId}" target="_blank">KEV ↗</a>` : ''}
            </td>
        </tr>
    `;
    }).join('');
}

function sortTable(col) {
    if (currentSort.col === col) currentSort.desc = !currentSort.desc;
    else { currentSort.col = col; currentSort.desc = true; }
    renderTable();
}

function exportCSV() {
    const headers = ["VULN ID", "CVE/NVD Published", "Product", "Severity", "Score", "CVSS Vector", "SSVC Vector", "BOD 26-04 Ext SLA", "BOD 26-04 Int SLA", "EPSS", "KEV", "Ransomware", "PoCs", "CWE", "CAPEC"];
    
    const rows = globalData.map(r => {
        const origins = [...(r.sourceGhsa || []), ...(r.sourceEuvd || [])];
        const vulnIdLabel = origins.length > 0 ? `${r.cveId} (${origins.join(', ')})` : r.cveId;
        const productsCsv = Array.isArray(r.products) ? r.products.join('; ') : String(r.products ?? '');
        return `"${vulnIdLabel}","${r.published}","${productsCsv}","${r.sev}",${r.score},"${r.vector}","${r.ssvc}","N/A","N/A","${r.epss}","${r.kev}","${r.knownRansomware ? 'Known' : 'Unknown'}","${r.pocs.join('; ')}","${r.cwe}","${r.capec}"`;
    });
    
    const blob = new Blob([[headers.join(','), ...rows].join('\n')], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `CVE_Intelligence_${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
}

function generatePermalink() {
    const inputEl = document.getElementById('cveInput');
    if (!inputEl) return;

    const { cves, ghsas, euvds } = extractVulnInputs(inputEl.value);
    const allIds = [...cves, ...ghsas, ...euvds];

    if (allIds.length === 0) return alert("No valid CVE, GHSA, or EUVD IDs to link!");

    const url = `${window.location.origin}${window.location.pathname}#${allIds.join(',')}`;
    navigator.clipboard.writeText(url).then(() => alert("Permalink copied to clipboard!"));
}

function showAllPocs(cveId) {
    const item = globalData.find(d => d.cveId === cveId);
    if (!item) return;
    const modalTitle = document.getElementById('modalTitle');
    const modalBody = document.getElementById('modalBody');
    const pocModal = document.getElementById('pocModal');

    if (modalTitle) modalTitle.innerText = `PoCs for ${cveId}`;
    if (modalBody) {
        modalBody.innerHTML = item.pocs.map((url, idx) => 
            `<a href="${url}" class="poc-btn" style="font-size: 13px;" target="_blank" title="${url}">💀 #${idx + 1}</a>`
        ).join('');
    }
    if (pocModal) pocModal.style.display = 'block';
}

function closePocModal() { 
    const pocModal = document.getElementById('pocModal');
    if (pocModal) pocModal.style.display = 'none'; 
}

window.addEventListener('click', (event) => {
    const pocModal = document.getElementById('pocModal');
    if (pocModal && event.target === pocModal) {
        closePocModal();
    }
});

function toggleProducts(cveId) {
    const textElement = document.getElementById(`prod-text-${cveId}`);
    const btnElement = document.getElementById(`prod-btn-${cveId}`);
    
    if (!textElement || !btnElement) return;

    if (textElement.classList.contains('truncated')) {
        textElement.classList.remove('truncated');
        btnElement.innerText = 'Show Less';
    } else {
        textElement.classList.add('truncated');
        btnElement.innerText = 'Show More';
    }
}

// ==========================================
// DETAILS PAGE LOGIC & CVSS PARSERS
// ==========================================

const cvss2Labels = {
    AV: { name: "Access Vector", N: "Network", A: "Adjacent", L: "Local" },
    AC: { name: "Access Complexity", L: "Low", M: "Medium", H: "High" },
    Au: { name: "Authentication", N: "None", S: "Single", M: "Multiple" },
    C: { name: "Confidentiality Impact", N: "None", P: "Partial", C: "Complete" },
    I: { name: "Integrity Impact", N: "None", P: "Partial", C: "Complete" },
    A: { name: "Availability Impact", N: "None", P: "Partial", C: "Complete" }
};

const cvss3Labels = {
    AV: { name: "Attack Vector", N: "Network", A: "Adjacent", L: "Local", P: "Physical" },
    AC: { name: "Attack Complexity", L: "Low", H: "High" },
    PR: { name: "Privileges Required", N: "None", L: "Low", H: "High" },
    UI: { name: "User Interaction", N: "None", R: "Required" },
    S: { name: "Scope", U: "Unchanged", C: "Changed" },
    C: { name: "Confidentiality Impact", N: "None", L: "Low", H: "High" },
    I: { name: "Integrity Impact", N: "None", L: "Low", H: "High" },
    A: { name: "Availability Impact", N: "None", L: "Low", H: "High" },
    // CVSS 3.x Temporal Metrics
    E: { name: "Exploit Code Maturity", X: "Not Defined", U: "Unproven", P: "Proof-of-Concept", F: "Functional", H: "High" },
    RL: { name: "Remediation Level", X: "Not Defined", O: "Official Fix", T: "Temporary Fix", W: "Workaround", U: "Unavailable" },
    RC: { name: "Report Confidence", X: "Not Defined", U: "Unknown", R: "Reasonable", C: "Confirmed" }
};

const cvss4Labels = {
    // Base Metrics
    AV: { name: "Attack Vector", N: "Network", A: "Adjacent", L: "Local", P: "Physical" },
    AC: { name: "Attack Complexity", L: "Low", H: "High" },
    AT: { name: "Attack Requirements", N: "None", P: "Present" },
    PR: { name: "Privileges Required", N: "None", L: "Low", H: "High" },
    UI: { name: "User Interaction", N: "None", P: "Passive", A: "Active" },
    VC: { name: "Vulnerability Confidentiality", H: "High", L: "Low", N: "None" },
    VI: { name: "Vulnerability Integrity", H: "High", L: "Low", N: "None" },
    VA: { name: "Vulnerability Availability", H: "High", L: "Low", N: "None" },
    SC: { name: "Subsequent Confidentiality", H: "High", L: "Low", N: "None" },
    SI: { name: "Subsequent Integrity", H: "High", L: "Low", N: "None" },
    SA: { name: "Subsequent Availability", H: "High", L: "Low", N: "None" },
    // Threat Metrics
    E: { name: "Exploitation", X: "Not Defined", U: "Unproven", P: "Proof-of-Concept", A: "Attacking" },
    // Environmental Requirements
    CR: { name: "Confidentiality Requirement", X: "Not Defined", L: "Low", M: "Medium", H: "High" },
    IR: { name: "Integrity Requirement", X: "Not Defined", L: "Low", M: "Medium", H: "High" },
    AR: { name: "Availability Requirement", X: "Not Defined", L: "Low", M: "Medium", H: "High" },
    // Modified Base Metrics
    MAV: { name: "Modified Attack Vector", X: "Not Defined", N: "Network", A: "Adjacent", L: "Local", P: "Physical" },
    MAC: { name: "Modified Attack Complexity", X: "Not Defined", L: "Low", H: "High" },
    MAT: { name: "Modified Attack Requirements", X: "Not Defined", N: "None", P: "Present" },
    MPR: { name: "Modified Privileges Required", X: "Not Defined", N: "None", L: "Low", H: "High" },
    MUI: { name: "Modified User Interaction", X: "Not Defined", N: "None", P: "Passive", A: "Active" },
    MVC: { name: "Modified Vulnerability Confidentiality", X: "Not Defined", H: "High", L: "Low", N: "None" },
    MVI: { name: "Modified Vulnerability Integrity", X: "Not Defined", H: "High", L: "Low", N: "None" },
    MVA: { name: "Modified Vulnerability Availability", X: "Not Defined", H: "High", L: "Low", N: "None" },
    MSC: { name: "Modified Subsequent Confidentiality", X: "Not Defined", H: "High", L: "Low", N: "None" },
    MSI: { name: "Modified Subsequent Integrity", X: "Not Defined", H: "High", L: "Low", N: "None" },
    MSA: { name: "Modified Subsequent Availability", X: "Not Defined", H: "High", L: "Low", N: "None" },
    // Supplementary Metrics
    S: { name: "Safety", X: "Not Defined", N: "Negligible", P: "Present" },
    AU: { name: "Automatable", X: "Not Defined", Y: "Yes", N: "No" },
    R: { name: "Recovery", X: "Not Defined", A: "Automatic", U: "User", I: "Irrecoverable" },
    V: { name: "Value Density", X: "Not Defined", D: "Diffuse", C: "Concentrated", F: "Focused" },
    RE: { name: "Response Effort", X: "Not Defined", L: "Low", M: "Moderate", H: "High" },
    U: { name: "Provider Urgency", X: "Not Defined", C: "Clear", G: "Green", A: "Amber", R: "Red" }
};

function parseCvssMetrics(vectorString) {
    if (!vectorString || vectorString === "N/A") return [];
    
    let parts = vectorString.split('/');
    let version = "";
    let metrics = parts;
    
    if (parts[0].startsWith("CVSS:")) {
        version = parts[0];
        metrics = parts.slice(1);
    }
    
    let labelsMap = cvss3Labels;
    const isV4 = version.startsWith("CVSS:4");
    const isV2 = version.startsWith("CVSS:2") || (!version.startsWith("CVSS:") && metrics.some(m => m.startsWith("Au:")));

    if (isV4) {
        labelsMap = cvss4Labels;
    } else if (isV2) {
        labelsMap = cvss2Labels;
    } else {
        labelsMap = cvss3Labels;
    }

    const results = [];
    metrics.forEach(item => {
        const [k, v] = item.split(':');
        if (!k || !v) return;
        
        const metricConfig = labelsMap[k];
        const label = metricConfig ? metricConfig.name : k;
        
        let value = "";
        if (metricConfig && metricConfig[v]) {
            value = metricConfig[v];
        } else if (v === 'X') {
            value = "Not Defined";
        } else {
            value = capitalize(v.toLowerCase());
        }
        
        results.push(`<div class="metric-item"><div class="metric-label">${label}</div><div class="metric-val">${value}</div></div>`);
    });
    
    return results;
}

function highlightJSON(jsonObj) {
    let json = JSON.stringify(jsonObj, null, 2);
    json = json.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    return json.replace(/("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g, function (match) {
        let cls = 'json-number';
        if (/^"/.test(match)) {
            cls = /:$/.test(match) ? 'json-key' : 'json-string';
        } else if (/true|false/.test(match)) {
            cls = 'json-boolean';
        } else if (/null/.test(match)) {
            cls = 'json-null';
        }
        return '<span class="' + cls + '">' + match + '</span>';
    });
}

function compareVersions(v1, v2) {
    if (!v1 || !v2) return 0;

    // Normalize by stripping any leading 'v' or 'V' (e.g., "V1.2.1.S0" -> "1.2.1.S0")
    v1 = String(v1).replace(/^v/i, '');
    v2 = String(v2).replace(/^v/i, '');

    if (!isNaN(v1) && !isNaN(v2)) {
        const n1 = Number(v1), n2 = Number(v2);
        if (n1 !== n2) return n1 > n2 ? 1 : -1;
        return 0;
    }
    
    // Tokenize segments to handle things like "3p1" -> [3, "p", 1]
    const tokenize = (str) => {
        return String(str).split(/([^\d]+)/).filter(Boolean).map(part => {
            return /^\d+$/.test(part) ? parseInt(part, 10) : part;
        });
    };

    const p1 = tokenize(v1);
    const p2 = tokenize(v2);
    
    for (let i = 0; i < Math.max(p1.length, p2.length); i++) {
        const s1 = p1[i];
        const s2 = p2[i];
        
        // If v1 runs out of parts, check if remaining parts in v2 are > 0
        if (s1 === undefined) {
            for (let j = i; j < p2.length; j++) {
                if (typeof p2[j] === 'number' && p2[j] > 0) return -1;
            }
            return 0; 
        }
        
        // If v2 runs out of parts, check if remaining parts in v1 are > 0
        if (s2 === undefined) {
            for (let j = i; j < p1.length; j++) {
                if (typeof p1[j] === 'number' && p1[j] > 0) return 1;
            }
            return 0;
        }

        const isNum1 = typeof s1 === 'number';
        const isNum2 = typeof s2 === 'number';

        if (isNum1 && isNum2) {
            if (s1 !== s2) return s1 > s2 ? 1 : -1;
        } else if (isNum1 || isNum2) {
            // A number takes precedence over a suffix tag (e.g., 3 vs 3p1 -> 3 comes first, 3p1 is greater)
            if (isNum1) {
                // s1 is number, s2 is string (e.g. "3" vs "3p") -> base number is equal, but string suffix makes it a patch/sub-version
                // Actually, if comparing "3" and "3p1", tokenized: p1=[3], p2=[3, "p", 1]. 
                // At i=1, s1 is undefined. Handled by out-of-bounds check above.
            }
            return isNum1 ? -1 : 1; 
        } else {
            const cmp = String(s1).localeCompare(String(s2));
            if (cmp !== 0) return cmp < 0 ? -1 : 1;
        }
    }
    return 0;
}

function checkIsVulnerable(targetProduct, targetVersion, targetPlatform, rawAffected) {
    let matchedExplicitly = false;
    let isExplicitlyUnaffected = false;
    let matchedByDefault = false;
    let isUndetermined = false;
    const tProd = targetProduct.toLowerCase();
    
    if (rawAffected.nvd_cpes) {
        rawAffected.nvd_cpes.forEach(node => {
            if (!node.nodes) return;
            node.nodes.forEach(n => {
                if (!n.cpeMatch) return;
                n.cpeMatch.forEach(m => {
                    const parts = m.criteria.split(':');
                    if (parts.length >= 6) {
                        const cpeProd = parts[4].toLowerCase().replace(/_/g, ' ');
                        if (tProd === cpeProd || tProd.includes(cpeProd) || cpeProd.includes(tProd)) {
                            const exactVersion = parts[5];
                            const hasRange = m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding;
                            
                            if (exactVersion !== '*' && exactVersion !== '-') {
                                if (compareVersions(exactVersion, targetVersion) === 0) matchedExplicitly = true;
                            }
                            
                            if (hasRange) {
                                let inRange = true;
                                if (m.versionStartIncluding && compareVersions(targetVersion, m.versionStartIncluding) < 0) inRange = false;
                                if (m.versionStartExcluding && compareVersions(targetVersion, m.versionStartExcluding) <= 0) inRange = false;
                                if (m.versionEndIncluding && compareVersions(targetVersion, m.versionEndIncluding) > 0) inRange = false;
                                if (m.versionEndExcluding && compareVersions(targetVersion, m.versionEndExcluding) >= 0) inRange = false;
                                if (inRange) matchedExplicitly = true;
                            } else if (exactVersion === '*' || exactVersion === '-') {
                                isUndetermined = true;
                            }
                        }
                    }
                });
            });
        });
    }
    
    if (rawAffected.cna_affected) {
        for (const a of rawAffected.cna_affected) {
            const aProd = (a.product || "").toLowerCase();
            const aPkg = (a.packageName || "").toLowerCase();
            
            const prodMatch = aProd && (tProd === aProd || tProd.includes(aProd) || aProd.includes(tProd));
            const pkgMatch = aPkg && (tProd === aPkg || tProd.includes(aPkg) || aPkg.includes(tProd));

            if (prodMatch || pkgMatch) {
                let matchedAnyCnaVersion = false;
                if (a.versions && a.versions.length > 0) {
                    for (const v of a.versions) {
                        let start = v.version;
                        let inRange = false;

                        let lessThan = v.lessThan;

                        // Quick helper to parse strings like "< 6.8.172"
                        if (typeof start === 'string' && start.trim().startsWith('<')) {
                            lessThan = start.replace('<', '').trim();
                            start = undefined; // No lower bound constraint
                        }

                        const isAll = start && start.toLowerCase() === 'all';
                        const isVague = !isAll && (!start || start === '*' || start === 'unspecified' || start === 'n/a' || start === '-' || start.toLowerCase().includes('custom') || start.toLowerCase().includes('reference'));
                        
                        if (isAll) {
                            inRange = true;
                        } else if (!isVague && !v.lessThan && !v.lessThanOrEqual) {
                            inRange = (compareVersions(targetVersion, start) === 0);
                        } else if (v.lessThan || v.lessThanOrEqual || (!isVague && start !== undefined)) {
                            inRange = true;
                            if (start && !isVague) {
                                if (compareVersions(targetVersion, start) < 0) inRange = false;
                            }
                            if (v.lessThan && v.lessThan !== '*') {
                                if (compareVersions(targetVersion, v.lessThan) >= 0) inRange = false;
                            }
                            if (v.lessThanOrEqual && v.lessThanOrEqual !== '*') {
                                if (compareVersions(targetVersion, v.lessThanOrEqual) > 0) inRange = false;
                            }
                        } else if (isVague) {
                            isUndetermined = true;
                        }

                        if (inRange) {
                            matchedAnyCnaVersion = true;
                            if (v.status === "unaffected") {
                                isExplicitlyUnaffected = true;
                            } else if (v.status === "affected") {
                                matchedExplicitly = true;
                            }
                        }
                    }
                }

                if (!matchedAnyCnaVersion && a.defaultStatus === "affected") {
                    matchedByDefault = true;
                }
            }
        }
    }
    
    if (isExplicitlyUnaffected) return "not_vulnerable";
    if (matchedExplicitly || matchedByDefault) return "vulnerable";
    if (isUndetermined) return "undetermined";
    return "not_vulnerable";
}

function getSsvcDecisionBadgeClass(decisionLabel) {
    const normalized = String(decisionLabel || "").trim();
    const classMap = {
        "Track": "ssvc-T",
        "Track*": "ssvc-R",
        "Attend": "ssvc-A",
        "Act": "ssvc-C"
    };
    return classMap[normalized] || "sev-UNKNOWN";
}

function renderSsvcArrows() {
    const diagram = document.getElementById("ssvcDiagram");
    const svg = document.getElementById("ssvcSvgLayer");
    const source = document.getElementById("ssvcSource");
    if (!diagram || !svg || !source) return;

    const branches = Array.from(diagram.querySelectorAll(".ssvc-branch"));
    svg.querySelectorAll(".ssvc-arrow-path").forEach((el) => el.remove());

    const box = diagram.getBoundingClientRect();
    const sBox = source.getBoundingClientRect();
    if (!box.width || !sBox.width || branches.length === 0) return;

    const padding = 8;
    const curveTension = 0.5;
    const originSpread = 4;

    const startX = sBox.right - box.left + padding;
    const centerY = sBox.top - box.top + sBox.height / 2;

    branches.forEach((branch, i) => {
        const bBox = branch.getBoundingClientRect();
        const endX = bBox.left - box.left - padding;
        const endY = bBox.top - box.top + bBox.height / 2;

        const offset = (i - (branches.length - 1) / 2) * originSpread;
        const startY = centerY + offset;

        const dx = Math.max(12, endX - startX);
        const cp1x = startX + dx * curveTension;
        const cp2x = endX - dx * curveTension;

        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("class", "ssvc-arrow-path");
        path.setAttribute(
            "d",
            `M ${startX} ${startY} C ${cp1x} ${startY}, ${cp2x} ${endY}, ${endX} ${endY}`
        );
        path.setAttribute("marker-end", "url(#ssvc-open-arrow)");
        svg.appendChild(path);
    });
}

window.addEventListener('resize', () => {
    if (document.body.dataset.page === 'details') {
        requestAnimationFrame(renderSsvcArrows);
    }
});

function getAlternativeIdsHtml(data) {
    const euvdSet = new Set();
    const ghsaSet = new Set();

    const formatGhsa = (id) => {
        const parts = id.split('-');
        const prefix = parts[0].toUpperCase();
        const rest = parts.slice(1).join('-').toLowerCase();
        return `${prefix}-${rest}`;
    };

    const scan = (val) => {
        if (!val) return;
        if (typeof val === 'string') {
            (val.match(/EUVD-\d{4}-\d+/gi) || []).forEach(id => euvdSet.add(id.toUpperCase()));
            (val.match(/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/gi) || []).forEach(id => ghsaSet.add(formatGhsa(id)));
        } else if (Array.isArray(val)) {
            val.forEach(scan);
        } else if (typeof val === 'object') {
            Object.values(val).forEach(scan);
        }
    };

    [
        data.euvd_id,
        data.ghsa_id
    ].forEach(scan);

    const items = [];
    euvdSet.forEach(id => {
        items.push(`<div class="weakness-item"><a href="https://euvd.enisa.europa.eu/vulnerability/${encodeURIComponent(id)}" class="cwe-link" target="_blank" rel="noopener noreferrer">${id}</a></div>`);
    });
    ghsaSet.forEach(id => {
        items.push(`<div class="weakness-item" ><a href="https://github.com/advisories/${encodeURIComponent(id)}" class="cwe-link" target="_blank" rel="noopener noreferrer" style="white-space: nowrap;">${id}</a></div>`);
    });

    return items.length > 0 ? items.join('') : 'N/A';
}

const INVALID_ID_ERROR = "Error: enter a valid CVE, EUVD or GHSA ID.";

async function resolveIdToCve(rawId) {
    const euvdMatch = rawId.match(/^EUVD-(\d{4})-\d+$/i);
    if (euvdMatch) {
        const euvdId = rawId.toUpperCase();
        const year = euvdMatch[1];
        const res = await fetch(`https://euvd.vinthub.io/${year}/${euvdId}`);
        if (!res.ok) {
            throw new Error(INVALID_ID_ERROR);
        }
        const json = await res.json();
        const cveId = json?.[euvdId];
        if (!cveId || !/^CVE-\d{4}-\d+$/i.test(cveId)) {
            throw new Error(INVALID_ID_ERROR);
        }
        return cveId.toUpperCase();
    }

    const ghsaMatch = rawId.match(/^GHSA-([a-z0-9]{4})-([a-z0-9]{4})-([a-z0-9]{4})$/i);
    if (ghsaMatch) {
        const ghsaId = `GHSA-${ghsaMatch[1].toLowerCase()}-${ghsaMatch[2].toLowerCase()}-${ghsaMatch[3].toLowerCase()}`;
        const prefix = ghsaMatch[1].slice(0, 3).toLowerCase();
        const res = await fetch(`https://ghsa.vinthub.io/${prefix}/${ghsaId}`);
        if (!res.ok) {
            throw new Error(INVALID_ID_ERROR);
        }
        const json = await res.json();
        const cveId = json?.[ghsaId] ?? json?.[rawId.toUpperCase()];
        if (!cveId || !/^CVE-\d{4}-\d+$/i.test(cveId)) {
            throw new Error(INVALID_ID_ERROR);
        }
        return cveId.toUpperCase();
    }

    throw new Error(INVALID_ID_ERROR);
}

function renderAffectedPills(containerEl, rawValue, emptyText = "N/A") {
    if (!containerEl) return;
    const uniqueItems = parseProductsList(rawValue);

    if (uniqueItems.length === 0) {
        containerEl.className = "";
        containerEl.innerText = emptyText;
        return;
    }
    containerEl.className = "affected-pills";
    containerEl.innerHTML = uniqueItems
        .map(item => `<span class="affected-pill">${item}</span>`)
        .join('');
}

async function startDetailsAnalysis() {
    const loadingEl = document.getElementById('loading');
    const detailsDashboardEl = document.getElementById('dashboard');
    const kevRansomwareEl = document.getElementById('kevRansomware');

    const showUnifiedError = () => {
        if (detailsDashboardEl) detailsDashboardEl.style.display = 'none';
        if (kevRansomwareEl) kevRansomwareEl.style.display = 'none';
        if (loadingEl) {
            loadingEl.style.display = 'block';
            loadingEl.innerHTML = `<span style="color:red">${INVALID_ID_ERROR}</span>`;
        }
    };

    const hash = decodeURIComponent(window.location.hash.substring(1)).trim().replace(/[–—−‑‒―]/g, '-');
    const cveMatch = hash.match(/^CVE-\d{4}-\d+$/i);
    const isGhsaOrEuvd = /^(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|EUVD-\d{4}-\d+)$/i.test(hash);

    if (!cveMatch && !isGhsaOrEuvd) {
        showUnifiedError();
        return;
    }

    loadingEl.style.display = 'block';
    detailsDashboardEl.style.display = 'none';
    kevRansomwareEl.style.display = 'none';

    let input = cveMatch ? cveMatch[0].toUpperCase() : null;
    if (!input && isGhsaOrEuvd) {
        try {
            input = await resolveIdToCve(hash);
        } catch (err) {
            showUnifiedError();
            throw err;
        }
    }

    let rejectedAlert = document.getElementById('rejectedAlert');
    if (rejectedAlert) rejectedAlert.style.display = 'none';

    const data = await fetchUnifiedCveData(input);
    if (!data) {
        const year = input ? input.split('-')[1] : null;
        let articles = [];
        if (year) {
            try {
                const newsRes = await fetch(`https://news.vinthub.io/cves/${year}/${input}`);
                if (newsRes.ok) {
                    const additionalNews = await newsRes.json();
                    if (Array.isArray(additionalNews)) {
                        articles = additionalNews.filter(art => art && art.link);
                    }
                }
            } catch (e) {
                console.error(`Failed to fetch news for ${input}:`, e);
            }
        }

        if (articles.length > 0) {
            articles.sort((a, b) => new Date(b.date || 0) - new Date(a.date || 0));
            document.getElementById('displayId').innerText = input;
            document.getElementById('displayPubDate').innerText = "N/A";
            document.getElementById('displayDesc').innerText = "N/A";
            renderAffectedPills(document.getElementById('displayProducts'), "N/A");
            const vendorsContainer = document.getElementById('displayVendorsContainer');
            if (vendorsContainer) vendorsContainer.style.display = 'none';
            const titleContainer = document.getElementById('displayTitleContainer');
            if (titleContainer) titleContainer.style.display = 'none';
            document.getElementById('versionCheckerSection').style.display = 'none';
            document.getElementById('btnViewAffectedRaw').style.display = 'none';
            document.getElementById('rawAffectedData').style.display = 'none';
            document.getElementById('displayScore').innerText = '—';
            document.getElementById('displaySevBadge').innerText = 'UNKNOWN';
            document.getElementById('displaySevBadge').className = 'badge-large sev-UNKNOWN';
            document.getElementById('displayVector').innerText = 'N/A';
            document.getElementById('displayMetrics').innerHTML = '<div class="metric-item">N/A</div>';
            const asTextEl = document.getElementById('displayCvssAsText');
            if (asTextEl) { asTextEl.innerHTML = ''; asTextEl.style.display = 'none'; }
            document.getElementById('weaknessContainer').innerHTML = 'N/A';
            const altIdsContainer = document.getElementById('altIdsContainer');
            if (altIdsContainer) altIdsContainer.innerHTML = 'N/A';
            document.getElementById('pocContainer').innerHTML = '-';
            document.getElementById('refList').innerHTML = '-';
            document.getElementById('displayEpss').innerText = 'N/A';
            document.getElementById('displaySsvcVector').innerText = 'N/A';
            document.getElementById('ssvcExpansion').innerHTML = '';
            document.getElementById('bodSlaPublic').innerText = 'N/A';
            document.getElementById('bodSlaInternal').innerText = 'N/A';
            document.getElementById('bodExpansion').innerHTML = '';
            document.getElementById('linkContainer').innerHTML = `<a href="https://nvd.nist.gov/vuln/detail/${input}" class="btn-action" style="background:#475569" target="_blank">NVD ↗</a><a href="https://www.cve.org/CVERecord?id=${input}" class="btn-action" style="background:#312e81" target="_blank">CVE.org ↗</a>`;
            document.getElementById('newsContainer').innerHTML = articles.map(art => `
                <li>
                    <span class="article-date">${art.date}</span>
                    <a href="${art.link}" target="_blank">${art.title}</a>
                </li>
            `).join('');
            document.getElementById('loading').style.display = 'none';
            document.getElementById('dashboard').style.display = 'grid';
            requestAnimationFrame(renderSsvcArrows);
            return;
        }

        showUnifiedError();
        throw new Error(INVALID_ID_ERROR);
    }

    const isRejected = data.state === "REJECTED" || data.status === "REJECTED" || data.cveMetadata?.state === "REJECTED" || data.cveMetadata?.status === "REJECTED";
    const dashboardEl = document.getElementById('dashboard');

    if (isRejected) {
        if (!rejectedAlert) {
            rejectedAlert = document.createElement('div');
            rejectedAlert.id = 'rejectedAlert';
            rejectedAlert.style.cssText = 'display: flex; align-items: center; justify-content: space-between; background: rgba(245, 158, 11, 0.15); border: 1px solid #f59e0b; border-radius: 12px; padding: 1.25rem 1.5rem; margin-bottom: 1.5rem; color: #f8fafc; gap: 1rem; flex-wrap: wrap; grid-column: 1 / -1;';
        }
        if (!dashboardEl.contains(rejectedAlert)) {
            dashboardEl.insertBefore(rejectedAlert, dashboardEl.firstChild);
        }
        rejectedAlert.style.display = 'flex';
        rejectedAlert.innerHTML = `
            <div style="display: flex; align-items: center; gap: 0.75rem;">
                <span style="font-size: 1.5rem;">🚫</span>
                <div>
                    <div style="font-weight: bold; font-size: 1.1rem; color: #f59e0b;">CVE IS REJECTED</div>
                </div>
            </div>
        `;
    }

    document.getElementById('displayDesc').innerText = data.description || (isRejected ? "This record has been rejected." : "Description not available.");
    const displayProductsEl = document.getElementById('displayProducts');
    const productsList = parseProductsList(data.products);
    const productsText = productsList.length > 0 ? productsList.join(', ') : "N/A";
    renderAffectedPills(displayProductsEl, productsList, "N/A");

    const vendorsList = extractAffectedVendorsArray(data);
    let vendorsContainer = document.getElementById('displayVendorsContainer');
    const productsSectionEl = displayProductsEl.closest('.field-group, .info-block, .section') || displayProductsEl.parentElement;

    if (!vendorsContainer && productsSectionEl && productsSectionEl.parentNode) {
        vendorsContainer = document.createElement(productsSectionEl.tagName.toLowerCase());
        vendorsContainer.id = 'displayVendorsContainer';
        if (productsSectionEl.className) {
            vendorsContainer.className = productsSectionEl.className;
        }
        vendorsContainer.style.marginBottom = productsSectionEl.style.marginBottom || '1.25rem';
        vendorsContainer.innerHTML = `
            <div class="label">AFFECTED VENDORS</div>
            <div id="displayVendors" style="font-size: 1rem; color: var(--text-main); line-height: 1.5; word-break: break-word;"></div>
        `;
        productsSectionEl.parentNode.insertBefore(vendorsContainer, productsSectionEl);
    }

    if (vendorsContainer) {
        const vendorsValueEl = document.getElementById('displayVendors');
        if (vendorsValueEl) {
            renderAffectedPills(
                vendorsValueEl,
                vendorsList.length > 0 ? vendorsList : productsList,
                productsText
            );
        }
        vendorsContainer.style.display = '';
    }

    let titleContainer = document.getElementById('displayTitleContainer');
    const rawTitle = data.title;
    const hasValidTitle = rawTitle && typeof rawTitle === 'string' && rawTitle.trim() !== '' && rawTitle.trim().toUpperCase() !== 'N/A' && rawTitle.trim().toUpperCase() !== 'NONE';

    if (hasValidTitle) {
        if (!titleContainer) {
            titleContainer = document.createElement('div');
            titleContainer.id = 'displayTitleContainer';
            titleContainer.style.marginBottom = '1.25rem';
            titleContainer.innerHTML = `
                <div class="label">Title</div>
                <div id="displayTitle" style="font-size: 1rem; color: var(--text-main); line-height: 1.5; word-break: break-word;">${rawTitle}</div>
            `;
            const descEl = document.getElementById('displayDesc');
            const targetNode = descEl.previousElementSibling || descEl;
            targetNode.parentNode.insertBefore(titleContainer, targetNode);
        } else {
            document.getElementById('displayTitle').innerText = rawTitle;
            titleContainer.style.display = 'block';
        }
    } else {
        if (titleContainer) {
            titleContainer.style.display = 'none';
        }
    }

    let rawAffected = data.affected || {};
    const vcSection = document.getElementById('versionCheckerSection');
    const btnRaw = document.getElementById('btnViewAffectedRaw');
    const preRaw = document.getElementById('rawAffectedData');

    if (Object.keys(rawAffected).length > 0) {
        vcSection.style.display = 'block';
        const vcProduct = document.getElementById('vcProduct');
        const productsList = parseProductsList(data.products);
        
        vcProduct.innerHTML = (productsList.length === 1 ? '' : '<option value="">Select a product...</option>') + 
            productsList.map(p => `<option value="${p.toLowerCase()}">${p}</option>`).join('');

        document.getElementById('vcSubmit').onclick = () => {
            const prod = vcProduct.value;
            const ver = document.getElementById('vcVersion').value.trim();
            const resDiv = document.getElementById('vcResult');
            
            if (!prod || !ver) {
                resDiv.innerText = "⚠️ Please select a product and enter a version number.";
                resDiv.style.color = "#94a3b8";
                return;
            }
            
            const status = checkIsVulnerable(prod, ver, null, rawAffected); 
            
            if (status === "vulnerable") {
                resDiv.innerText = "VULNERABLE: the provided version falls within the affected ranges.";
                resDiv.style.color = "var(--brand-high)";
            } else if (status === "undetermined") {
                resDiv.innerText = "UNDETERMINED: Vulnerability status cannot be strictly determined due to a lack of precise version data in the original record.";
                resDiv.style.color = "var(--ssvc-track)";
            } else {
                resDiv.innerText = "NOT VULNERABLE: the provided version is outside known affected ranges.";
                resDiv.style.color = "#4ade80";
            }
        };

        btnRaw.style.display = 'inline-block';
        btnRaw.textContent = 'View all affected versions';
        preRaw.style.display = 'none';
        preRaw.innerHTML = highlightJSON(rawAffected);
        
        btnRaw.onclick = () => {
            if (preRaw.style.display === 'none') {
                preRaw.style.display = 'block';
                btnRaw.textContent = 'Hide all affected versions';
                btnRaw.style.background = 'var(--brand-accent)';
            } else {
                preRaw.style.display = 'none';
                btnRaw.textContent = 'View all affected versions';
                btnRaw.style.background = 'var(--brand-input)';
            }
        };
    } else {
        vcSection.style.display = 'none';
        btnRaw.style.display = 'none';
        preRaw.style.display = 'none';
    }

    const cvssList = Array.isArray(data.cvss) ? data.cvss : [];
    const sortedCvss = sortCvssList(cvssList);
    const cvssObj = getBestCvss(cvssList);
    const topCvssEntry = sortedCvss.find(({ item }) => item === cvssObj) || sortedCvss[0] || {};
    const detectedCvssVersion = topCvssEntry.ver?.label || cvssObj.version || "";

    const rawScore = cvssObj.score ?? cvssObj.baseScore;
    const hasScore = typeof rawScore === 'number' && !Number.isNaN(rawScore);
    const score = hasScore ? rawScore : 0;
    const rawSev = cvssObj.severity || cvssObj.baseSeverity;
    const sev = rawSev
        ? String(rawSev).toUpperCase()
        : (hasScore ? getCvssSeverity(score).toUpperCase() : "UNKNOWN");

    const vector = cvssObj.vector || cvssObj.vectorString || "N/A";

    document.getElementById('displayScore').innerText = score > 0 ? score.toFixed(1) : '—';
    document.getElementById('displaySevBadge').innerText = sev;
    document.getElementById('displaySevBadge').className = `badge-large sev-${sev.replace('/', '')}`;

    const cvssVecEl = document.getElementById('displayVector');
    const cvssCalcUrl = getCvssCalculatorUrl(vector, detectedCvssVersion);
    if (cvssCalcUrl) {
        cvssVecEl.innerHTML = `<a href="${cvssCalcUrl}" target="_blank" rel="noopener noreferrer" title="Open in CVSS Calculator" style="color: inherit; text-decoration: none; transition: color 0.15s ease;" onmouseover="this.style.color='var(--brand-accent)'; this.style.textDecoration='underline';" onmouseout="this.style.color='inherit'; this.style.textDecoration='none';">${vector}</a>`;
    } else {
        cvssVecEl.innerText = vector;
    }

    // Handle button next to "CVSS Score"
    const scoreEl = document.getElementById('displayScore');
    const scoreCard = scoreEl.closest('.card') || scoreEl.parentElement.parentElement;
    const scoreLabelEl = scoreCard ? scoreCard.querySelector('.label') : null;
    if (scoreLabelEl) {
        scoreLabelEl.style.display = 'inline-flex';
        scoreLabelEl.style.alignItems = 'center';
        scoreLabelEl.style.gap = '0.45rem';

        let extraCvssBtn = document.getElementById('extraCvssBtn');
        if (!extraCvssBtn) {
            extraCvssBtn = document.createElement('button');
            extraCvssBtn.id = 'extraCvssBtn';
            extraCvssBtn.type = 'button';
            extraCvssBtn.innerHTML = `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`;
            extraCvssBtn.style.cssText = 'display:inline-flex; align-items:center; justify-content:center; width:18px; height:18px; padding:0; border-radius:9999px; background:#475569; color:#f8fafc; border:none; cursor:pointer; flex-shrink:0; transition:background 0.15s ease;';
            extraCvssBtn.onmouseover = () => { extraCvssBtn.style.background = 'var(--brand-accent, #3b82f6)'; };
            extraCvssBtn.onmouseout = () => { extraCvssBtn.style.background = '#475569'; };
            scoreLabelEl.appendChild(extraCvssBtn);
        }
        extraCvssBtn.title = `View all CVSS scores (${cvssList.length})`;
        extraCvssBtn.onclick = () => showCvssModal(cvssList);
    }

    // Use vector parser to populate metrics breakdown
    const metricsEl = document.getElementById('displayMetrics');
    const metricsHtml = parseCvssMetrics(vector);
    metricsEl.innerHTML = metricsHtml.length > 0 ? metricsHtml.join('') : '<div class="metric-item">N/A</div>';

    let asTextEl = document.getElementById('displayCvssAsText');
    if (!asTextEl) {
        asTextEl = document.createElement('div');
        asTextEl.id = 'displayCvssAsText';
        asTextEl.style.cssText = 'margin-top: 0.9rem; padding: 0.85rem 1rem; border-radius: 8px; background: rgba(15, 23, 42, 0.45); border: 1px solid var(--border-color, rgba(255, 255, 255, 0.1)); display: none; flex-direction: column; gap: 0.5rem; font-size: 0.9rem; line-height: 1.5; color: var(--text-main);';
        metricsEl.insertAdjacentElement('afterend', asTextEl);
    }

    const exploitabilityText = !isRejected ? cvssObj.as_text?.exploitability?.trim() : '';
    const impactText = !isRejected ? cvssObj.as_text?.impact?.trim() : '';

    if (exploitabilityText || impactText) {
        asTextEl.innerHTML = [
            exploitabilityText
                ? `<div><strong style="color: var(--text-muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; margin-right: 0.4rem;">Exploitability:</strong><span>${exploitabilityText}</span></div>`
                : '',
            impactText
                ? `<div><strong style="color: var(--text-muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; margin-right: 0.4rem;">Impact:</strong><span>${impactText}</span></div>`
                : ''
        ].join('');
        asTextEl.style.display = 'flex';
    } else {
        asTextEl.innerHTML = '';
        asTextEl.style.display = 'none';
    }

    let weaknessHtml = [];
    (data.cwe || []).forEach(c => {
        const id = c.id || c;
        let desc = c.description || "";
        if (String(desc).trim() === String(id).replace(/^(?:CWE|CAPEC)-/i, '').trim()) {
            desc = "";
        }
        weaknessHtml.push(`<div class="weakness-item"><a href="https://cwe.mitre.org/data/definitions/${id.replace('CWE-', '')}.html" class="cwe-link" target="_blank">${id}${desc ? `: ${desc}` : ''}</a></div>`);
    });
    (data.capec || []).forEach(c => {
        const id = c.id || c;
        let desc = c.description || "";
        if (String(desc).trim() === String(id).replace(/^(?:CWE|CAPEC)-/i, '').trim()) {
            desc = "";
        }
        weaknessHtml.push(`<div class="weakness-item"><a href="https://capec.mitre.org/data/definitions/${id.replace('CAPEC-', '')}.html" class="capec-link" target="_blank">${id}${desc ? `: ${desc}` : ''}</a></div>`);
    });
    document.getElementById('weaknessContainer').innerHTML = weaknessHtml.length > 0 ? weaknessHtml.join('') : "N/A";

    const altIdsContainer = document.getElementById('altIdsContainer');
    if (altIdsContainer) {
        altIdsContainer.innerHTML = getAlternativeIdsHtml(data);
    }

    const finalPocs = cleanPocLinks(data.pocs || []);
    const safeId = input.replace(/[^a-zA-Z0-9]/g, '_');
    let pocHtml = `-`;
    if (finalPocs.length > 0) {
        const pocLimit = 10;
        if (finalPocs.length <= pocLimit) {
            pocHtml = `<div class="poc-grid">${finalPocs.map((url, i) => `<a href="${url}" class="poc-link" target="_blank" title="${url}">💀 #${i+1}</a>`).join('')}</div>`;
        } else {
            const firstPocs = finalPocs.slice(0, pocLimit).map((url, i) => `<a href="${url}" class="poc-link" target="_blank" title="${url}">💀 #${i+1}</a>`).join('');
            const restPocs = finalPocs.slice(pocLimit).map((url, i) => `<a href="${url}" class="poc-link" target="_blank" title="${url}">💀 #${pocLimit + i + 1}</a>`).join('');
            pocHtml = `
                <div class="poc-grid">
                    ${firstPocs}
                    <span id="more-pocs-${safeId}" style="display: none;">
                        ${restPocs}
                    </span>
                    <a id="btn-pocs-${safeId}" href="javascript:void(0)" onclick="document.getElementById('more-pocs-${safeId}').style.display='contents'; this.style.display='none'; document.getElementById('btn-less-pocs-${safeId}').style.display='inline';" style="color: var(--accent); text-decoration: none; font-size: 0.85rem; font-weight: bold; align-self: center; margin-left: 4px;">+${finalPocs.length - pocLimit} more...</a>
                    <a id="btn-less-pocs-${safeId}" href="javascript:void(0)" onclick="document.getElementById('more-pocs-${safeId}').style.display='none'; this.style.display='none'; document.getElementById('btn-pocs-${safeId}').style.display='inline';" style="color: var(--accent); text-decoration: none; font-size: 0.85rem; font-weight: bold; align-self: center; display: none; margin-left: 4px;">(show less)</a>
                </div>
            `;
        }
    }
    document.getElementById('pocContainer').innerHTML = pocHtml;

    const refs = data.references || [];
    document.getElementById('refList').innerHTML = refs.length > 0 ? refs.map(url => `<li><a href="${url}" target="_blank">${url}</a></li>`).join('') : "-";

    const epssVal = data.epss?.score;
    document.getElementById('displayEpss').innerText = (typeof epssVal === 'number' && !isNaN(epssVal)) ? (epssVal * 100).toFixed(3) + "%" : "N/A";

    const kevInfo = data.cisa_kev || {};
    const isKev = kevInfo.in_cisa_kev || false;
    let kevMarkup = "";
    if (isKev) {
        document.getElementById('kevAlert').style.display = 'flex';
        document.getElementById('kevDate').innerText = `Added to CISA KEV: ${kevInfo.added_date || 'N/A'}`;
        if (kevInfo.ransomware_campaign_use) {
            document.getElementById('kevRansomware').style.display = 'flex';
        }
        kevMarkup = `<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${input}" class="btn-action" style="background:#7f1d1d" target="_blank">CISA KEV ↗</a>`;
    }

    const ssvcDisplayMap = {
        Exploitation: { N: "None", P: "PoC", A: "Active", none: "None", poc: "PoC", active: "Active" },
        Automatable: { N: "No", Y: "Yes", no: "No", yes: "Yes" },
        "Technical Impact": { P: "Partial", T: "Total", partial: "Partial", total: "Total" }
    };

    let ssvcVec = "N/A";
    let ssvcMeta = [];
    const ssvcFactors = data.ssvc?.factors;
    const rawExploitation = ssvcFactors?.Exploitation ?? ssvcFactors?.exploitation;
    const rawAutomatable = ssvcFactors?.Automatable ?? ssvcFactors?.automatable;
    const rawTechImpact = ssvcFactors?.["Technical Impact"] ?? ssvcFactors?.technical_impact;

    if (rawExploitation && rawAutomatable && rawTechImpact) {
        let exploitation = String(rawExploitation);
        let automatable = String(rawAutomatable);
        let techImpact = String(rawTechImpact);

        if (isKev && exploitation.toLowerCase() !== "active") exploitation = "Active";

        const expVal = ssvcDisplayMap.Exploitation[exploitation] || ssvcDisplayMap.Exploitation[exploitation.toLowerCase()] || capitalize(exploitation);
        const autVal = ssvcDisplayMap.Automatable[automatable] || ssvcDisplayMap.Automatable[automatable.toLowerCase()] || capitalize(automatable);
        const tecVal = ssvcDisplayMap["Technical Impact"][techImpact] || ssvcDisplayMap["Technical Impact"][techImpact.toLowerCase()] || capitalize(techImpact);

        ssvcMeta.push(`<div class="metric-item"><div class="metric-label">Exploitation</div><div class="metric-val">${expVal}</div></div>`);
        ssvcMeta.push(`<div class="metric-item"><div class="metric-label">Automatable</div><div class="metric-val">${autVal}</div></div>`);
        ssvcMeta.push(`<div class="metric-item"><div class="metric-label">Technical Impact</div><div class="metric-val">${tecVal}</div></div>`);

        const eChar = ssvcMap.Exploitation.values[exploitation.toLowerCase()] || "N";
        const aChar = ssvcMap.Automatable.values[automatable.toLowerCase()] || "N";
        const tChar = techImpact.toLowerCase() === "total" ? "T" : "P";
        ssvcVec = `SSVCv2/E:${eChar}/A:${aChar}/T:${tChar}`;
    } else if (ssvcFactors) {
        ssvcMeta.push(`<div class="metric-item"><div class="metric-label">Exploitation</div><div class="metric-val">${rawExploitation ? (ssvcDisplayMap.Exploitation[rawExploitation] || ssvcDisplayMap.Exploitation[String(rawExploitation).toLowerCase()] || capitalize(String(rawExploitation))) : "N/A"}</div></div>`);
        ssvcMeta.push(`<div class="metric-item"><div class="metric-label">Automatable</div><div class="metric-val">${rawAutomatable ? (ssvcDisplayMap.Automatable[rawAutomatable] || ssvcDisplayMap.Automatable[String(rawAutomatable).toLowerCase()] || capitalize(String(rawAutomatable))) : "N/A"}</div></div>`);
        ssvcMeta.push(`<div class="metric-item"><div class="metric-label">Technical Impact</div><div class="metric-val">${rawTechImpact ? (ssvcDisplayMap["Technical Impact"][rawTechImpact] || ssvcDisplayMap["Technical Impact"][String(rawTechImpact).toLowerCase()] || capitalize(String(rawTechImpact))) : "N/A"}</div></div>`);
    }

    const setSsvcBranches = (decisions) => {
    const mapping = [
        { id: "ssvcDecHigh", key: "Mission & Well-being - High" },
        { id: "ssvcDecMedium", key: "Mission & Well-being - Medium" },
        { id: "ssvcDecLow", key: "Mission & Well-being - Low" }
    ];

    mapping.forEach(({ id, key }) => {
            const el = document.getElementById(id);
            if (!el) return;
            const val = decisions && decisions[key] ? String(decisions[key]).trim() : "N/A";
            el.innerText = val;
            el.className = `badge ssvc-decision-badge ${getSsvcDecisionBadgeClass(val)}`;
        });
    };

    setSsvcBranches(isRejected ? null : data.ssvc?.decisions);

    const ssvcVecEl = document.getElementById('displaySsvcVector');
    if (ssvcVec !== "N/A") {
        const todayDate = new Date().toISOString().split('T')[0];
        const cisaUrl = `https://www.cisa.gov/ssvc-calculator#${ssvcVec}/${todayDate}T00:00:00Z/`;
        ssvcVecEl.innerHTML = `<a href="${cisaUrl}" target="_blank" rel="noopener noreferrer" title="Open in CISA SSVC Calculator" style="color: inherit; text-decoration: none; transition: color 0.15s ease;" onmouseover="this.style.color='var(--brand-accent)'; this.style.textDecoration='underline';" onmouseout="this.style.color='inherit'; this.style.textDecoration='none';">${ssvcVec}</a>`;
    } else {
        ssvcVecEl.innerText = "N/A";
    }

    document.getElementById('ssvcExpansion').innerHTML = ssvcMeta.join('');

    const bod = data.bod_sla;
    document.getElementById('bodSlaPublic').innerText = bod?.public || "N/A";
    document.getElementById('bodSlaInternal').innerText = bod?.internal || "N/A";
    document.getElementById('bodExpansion').innerHTML = bod?.factors ? `
        <div class="metric-item"><div class="metric-label">In KEV</div><div class="metric-val">${bod.factors.in_cisa_kev || (isKev ? "Yes" : "No")}</div></div>
        <div class="metric-item"><div class="metric-label">Automatable</div><div class="metric-val">${bod.factors.automatable || "N/A"}</div></div>
        <div class="metric-item"><div class="metric-label">Technical Impact</div><div class="metric-val">${bod.factors.technical_impact || "N/A"}</div></div>
    ` : `
        <div class="metric-item"><div class="metric-label">In KEV</div><div class="metric-val">N/A</div></div>
        <div class="metric-item"><div class="metric-label">Automatable</div><div class="metric-val">N/A</div></div>
        <div class="metric-item"><div class="metric-label">Technical Impact</div><div class="metric-val">N/A</div></div>
    `;

    if (isRejected) {
        document.getElementById('displaySsvcVector').innerText = "N/A";
        document.getElementById('ssvcExpansion').innerHTML = "";

        document.getElementById('bodSlaPublic').innerText = "N/A";
        document.getElementById('bodSlaInternal').innerText = "N/A";
        document.getElementById('bodExpansion').innerHTML = "";
    }

    document.getElementById('displayId').innerText = input;
    const pubDate = data.published_date?.nvd || data.published_date?.cveorg || "Unpublished";
    document.getElementById('displayPubDate').innerText = pubDate;

    let articles = data.news || [];
    const parts = input.split('-');
    const year = parts[1];
    document.getElementById('linkContainer').innerHTML = `<a href="https://cve.vinthub.io/${year}/${input}" class="btn-action" style="background:#0f766e" target="_blank">JSON API ↗</a><a href="https://nvd.nist.gov/vuln/detail/${input}" class="btn-action" style="background:#475569" target="_blank">NVD ↗</a><a href="https://www.cve.org/CVERecord?id=${input}" class="btn-action" style="background:#312e81" target="_blank">CVE.org ↗</a>${kevMarkup}`;

    if (year) {
        try {
            const newsRes = await fetch(`https://news.vinthub.io/cves/${year}/${input}`);
            if (newsRes.ok) {
                const additionalNews = await newsRes.json();
                if (Array.isArray(additionalNews)) {
                    let articleMap = new Map();
                    [...articles, ...additionalNews].forEach(art => {
                        if (art && art.link) {
                            articleMap.set(art.link, art);
                        }
                    });
                    articles = Array.from(articleMap.values());
                }
            }
        } catch (e) {
            console.error(`Failed to fetch additional news for ${input}:`, e);
        }
    }
    articles.sort((a, b) => new Date(b.date || 0) - new Date(a.date || 0));
    
    const newsContainer = document.getElementById('newsContainer');
    newsContainer.innerHTML = articles.length > 0 ? articles.map(art => `
        <li>
            <span class="article-date">${art.date}</span>
            <a href="${art.link}" target="_blank">${art.title}</a>
        </li>
    `).join('') : `<li><span style="color: #94a3b8">No news history available.</span></li>`;

    document.getElementById('loading').style.display = 'none';
    document.getElementById('dashboard').style.display = 'grid';
    requestAnimationFrame(renderSsvcArrows);
}

function showCvssModal(cvssList) {
    let modal = document.getElementById('cvssModal');
    if (!modal) {
        modal = document.createElement('div');
        modal.id = 'cvssModal';
        modal.style.cssText = 'display:none; position:fixed; z-index:1000; left:0; top:0; width:100%; height:100%; background:rgba(0,0,0,0.7); backdrop-filter:blur(2px);';
        modal.innerHTML = `
            <div style="background:var(--brand-card, #1e293b); border:1px solid var(--border-color, #334155); border-radius:12px; margin:8% auto; padding:1.5rem; width:92%; max-width:960px; color:var(--text-main, #f8fafc); box-shadow:0 20px 25px -5px rgba(0,0,0,0.5);">
                <div style="display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border-color, #334155); padding-bottom:0.75rem; margin-bottom:1rem;">
                    <h3 style="margin:0; font-size:1.15rem;">All CVSS Scores</h3>
                    <button id="closeCvssModal" style="background:none; border:none; color:#94a3b8; font-size:1.5rem; line-height:1; cursor:pointer;">&times;</button>
                </div>
                <div style="overflow-x:auto;">
                    <table style="width:100%; table-layout:auto; border-collapse:collapse; text-align:left; font-size:0.875rem;">
                        <thead>
                            <tr style="border-bottom:1px solid var(--border-color, #334155); color:#94a3b8; text-transform:uppercase; font-size:0.75rem;">
                                <th style="padding:0.6rem 0.75rem; width:75px; white-space:nowrap;">Version</th>
                                <th style="padding:0.6rem 0.75rem; width:65px; white-space:nowrap; text-align:center;">Score</th>
                                <th style="padding:0.6rem 0.75rem; width:105px; white-space:nowrap;">Severity</th>
                                <th style="padding:0.6rem 0.75rem;">Vector</th>
                                <th style="padding:0.6rem 0.75rem; width:180px;">Source</th>
                            </tr>
                        </thead>
                        <tbody id="cvssModalBody"></tbody>
                    </table>
                </div>
            </div>
        `;
        document.body.appendChild(modal);

        document.getElementById('closeCvssModal').onclick = () => { modal.style.display = 'none'; };
        modal.addEventListener('click', (e) => {
            if (e.target === modal) modal.style.display = 'none';
        });
    }

    const parseVersion = (item) => {
        const vec = (item.vector || item.vectorString || "").trim();
        const verField = String(item.version || "").trim();

        // 1. Check explicit CVSS:X.Y prefix in vectorString
        const prefixMatch = vec.match(/^CVSS:(\d+)(?:\.(\d+))?/i);
        if (prefixMatch) {
            const major = parseInt(prefixMatch[1], 10);
            const minor = prefixMatch[2] ? parseInt(prefixMatch[2], 10) : 0;
            return {
                num: major + (minor / 10),
                label: `${major}.${minor}`
            };
        }

        // 2. Check explicit version property on the object (e.g., "2.0", "3.1")
        const fieldMatch = verField.match(/^(\d+)(?:\.(\d+))?$/);
        if (fieldMatch) {
            const major = parseInt(fieldMatch[1], 10);
            const minor = fieldMatch[2] ? parseInt(fieldMatch[2], 10) : 0;
            return {
                num: major + (minor / 10),
                label: `${major}.${minor}`
            };
        }

        // 3. Detect unprefixed CVSS v2 vector (starts with AV: and has Au: or v2 format)
        if (/^AV:[NAL]\/AC:[LMH]\/Au:[NSM]\//i.test(vec) || (!vec.startsWith("CVSS:") && vec.includes("Au:"))) {
            return { num: 2.0, label: '2.0' };
        }

        return { num: 0, label: 'N/A' };
    };

    const sortedList = sortCvssList(cvssList);

    const tbody = document.getElementById('cvssModalBody');
    tbody.innerHTML = sortedList.map(({ item, ver }) => {
        const itemScore = item.score ?? item.baseScore;
        const hasItemScore = typeof itemScore === 'number' && !Number.isNaN(itemScore);
        const s = hasItemScore ? itemScore : 0;
        const rawItemSev = item.severity || item.baseSeverity;
        const sev = rawItemSev
            ? String(rawItemSev).toUpperCase()
            : (hasItemScore ? getCvssSeverity(s).toUpperCase() : "UNKNOWN");
        const vec = item.vector || item.vectorString || "N/A";
        const src = item.source || 'N/A';
        const calcUrl = getCvssCalculatorUrl(vec, ver.label);
        const vecHtml = calcUrl
            ? `<a href="${calcUrl}" target="_blank" rel="noopener noreferrer" title="Open in CVSS Calculator" style="color: inherit; text-decoration: none; transition: color 0.15s ease;" onmouseover="this.style.color='var(--brand-accent)'; this.style.textDecoration='underline';" onmouseout="this.style.color='inherit'; this.style.textDecoration='none';">${vec}</a>`
            : vec;
        return `
            <tr style="border-bottom:1px solid rgba(255,255,255,0.06);">
                <td style="padding:0.65rem 0.75rem; width:75px; white-space:nowrap; color:#94a3b8; font-weight:600;">${ver.label}</td>
                <td style="padding:0.65rem 0.75rem; width:65px; white-space:nowrap; text-align:center; font-weight:bold;">${s > 0 ? s.toFixed(1) : '—'}</td>
                <td style="padding:0.65rem 0.75rem; width:105px; white-space:nowrap;"><span class="badge sev-${sev.replace('/', '')}">${sev}</span></td>
                <td style="padding:0.65rem 0.75rem; font-family:monospace; font-size:0.8rem; word-break:normal; overflow-wrap:anywhere;">${vecHtml}</td>
                <td style="padding:0.65rem 0.75rem; width:180px; color:#cbd5e1;">${src}</td>
            </tr>
        `;
    }).join('');

    modal.style.display = 'block';
}

// ==========================================
// NEWS PAGE LOGIC
// ==========================================

let currentDate = new Date();
const hashDate = window.location.hash.replace('#', '').trim();
if (/^\d{4}-\d{2}-\d{2}$/.test(hashDate)) {
    currentDate = new Date(`${hashDate}T00:00:00Z`);
} else {
    currentDate.setDate(currentDate.getDate() + 1);
}
let cveDetailsCache = new Map();

let cveArticleHistory = new Map();

async function updateStatus(text, id = 'status-text') {
    const el = document.getElementById(id);
    if (el) el.innerText = text;
    
    const btn = document.getElementById('loadMoreBtn');
    if (btn && btn.disabled) btn.innerText = text;
}

function extractAffectedVendorsArray(data) {
    let vendorsArr = [];
    if (data?.affected?.cna_affected) {
        data.affected.cna_affected.forEach(item => {
            if (item.vendor) vendorsArr.push(item.vendor);
        });
    }
    if (vendorsArr.length === 0 && data?.affected?.nvd_cpes) {
        data.affected.nvd_cpes.forEach(node => {
            if (node.nodes) {
                node.nodes.forEach(n => {
                    if (n.cpeMatch) {
                        n.cpeMatch.forEach(m => {
                            const parts = (m.criteria || "").split(':');
                            if (parts.length >= 5 && parts[3] && parts[3] !== '*' && parts[3] !== '-') {
                                vendorsArr.push(parts[3].replace(/_/g, ' '));
                            }
                        });
                    }
                });
            }
        });
    }

    const uniqueVendors = [...new Set(vendorsArr.map(v => {
        const trimmed = String(v ?? '').trim();
        if (!trimmed || trimmed.toUpperCase() === "N/A") return "";
        return /[A-Z]/.test(trimmed) ? trimmed : capitalize(trimmed);
    }).filter(Boolean))];

    const affectedProducts = parseProductsList(data?.products);

    if (affectedProducts.length > 2 && (uniqueVendors.length === 0 || uniqueVendors.length > 2)) {
        const productDerivedVendors = affectedProducts
            .map(prod => {
                const prefix = prod.split(/[/:.]/)[0].trim();
                if (!prefix || prefix.toUpperCase() === "N/A") return "";
                return /[A-Z]/.test(prefix) ? prefix : capitalize(prefix);
            })
            .filter(Boolean);

        if (productDerivedVendors.length > 0) {
            return [...new Set(productDerivedVendors)];
        }
    }

    return uniqueVendors;
}

function extractAffectedVendors(data, fallback = "N/A") {
    let vendorsArr = [];
    if (data?.affected?.cna_affected) {
        data.affected.cna_affected.forEach(item => {
            if (item.vendor) vendorsArr.push(item.vendor);
        });
    }
    if (vendorsArr.length === 0 && data?.affected?.nvd_cpes) {
        data.affected.nvd_cpes.forEach(node => {
            if (node.nodes) {
                node.nodes.forEach(n => {
                    if (n.cpeMatch) {
                        n.cpeMatch.forEach(m => {
                            const parts = (m.criteria || "").split(':');
                            if (parts.length >= 5 && parts[3] && parts[3] !== '*' && parts[3] !== '-') {
                                vendorsArr.push(parts[3].replace(/_/g, ' '));
                            }
                        });
                    }
                });
            }
        });
    }

    const uniqueVendors = [...new Set(vendorsArr.map(v => {
        const trimmed = v.trim();
        if (!trimmed || trimmed.toUpperCase() === "N/A") return "";
        return /[A-Z]/.test(trimmed) ? trimmed : capitalize(trimmed);
    }).filter(Boolean))];

    const affectedProducts = parseProductsList(data?.products);

    if (affectedProducts.length > 2 && (uniqueVendors.length === 0 || uniqueVendors.length > 2)) {
        const productDerivedVendors = affectedProducts
            .map(prod => {
                const prefix = prod.split(/[/:.]/)[0].trim();
                if (!prefix || prefix.toUpperCase() === "N/A") return "";
                return /[A-Z]/.test(prefix) ? prefix : capitalize(prefix);
            })
            .filter(Boolean);

        if (productDerivedVendors.length > 0) {
            return [...new Set(productDerivedVendors)].join(', ');
        }
    }

    return uniqueVendors.length > 0 ? uniqueVendors.join(', ') : fallback;

}

async function fetchCveDetailsData(input, newsFromNewsHub = [], fileDate = null) {
    const buildArticles = (baseNews) => {
        const history = cveArticleHistory.get(input) || new Map();
        // Only this day's hub articles may fall back to the file date (it is their real date).
        const dayNews = (newsFromNewsHub || [])
            .filter(art => !art.listOnly)
            .map(art => ({ ...art, date: art.date || fileDate }));
        // Same link already known (e.g. listed in two day files): keep ONE consistent date, the later one.
        // An undated entry never overwrites a known date either.
        [...history.values(), ...(baseNews || []), ...dayNews].forEach(art => {
            if (!art || !art.link) return;
            const prev = history.get(art.link);
            if (!prev || !prev.date) { history.set(art.link, art); return; }
            if (!art.date) { history.set(art.link, { ...art, date: prev.date }); return; }
            const later = new Date(art.date) > new Date(prev.date) ? art.date : prev.date;
            history.set(art.link, { ...art, date: later });
        });
        cveArticleHistory.set(input, history);
        return Array.from(history.values())
            .sort((a, b) => new Date(b.date || 0) - new Date(a.date || 0));
    };

    if (cveDetailsCache.has(input)) {
        const cached = cveDetailsCache.get(input);
        const { baseNews, ...rest } = cached;
        return { ...rest, articles: buildArticles(baseNews) };
    }

    const data = await fetchUnifiedCveData(input);

    const formatNewsDate = (dStr) => {
        if (!dStr) return "UNDEFINED";
        const parts = dStr.split('-');
        if (parts.length !== 3) return dStr;
        const [y, m, d] = parts;
        const months = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
        const monthName = months[parseInt(m, 10) - 1] || m;
        return `${d} ${monthName} ${y}`;
    };

    const baseNews = data ? (data.news || []).filter(art => !art.listOnly) : [];
    const articles = buildArticles(baseNews);

    if (!data) {
        return {
            id: input,
            score: "Score N/A",
            severity: "UNKNOWN",
            vector: "Vector N/A",
            pocs: [],
           articles: articles,
            isKev: false,
            kevDate: "-",
            knownRansomware: false,
            products: [],
            vendors: "N/A",
            vendorsList: []
        };
    }

    const cvssList = Array.isArray(data.cvss) ? data.cvss : [];
    const cvssObj = getBestCvss(cvssList);
    const cvssObjScore = cvssObj.score || cvssObj.baseScore || undefined;
    const hasScore = cvssObjScore !== undefined && cvssObjScore !== null;

    const score = hasScore ? cvssObjScore : 0;
    const severity = hasScore ? (cvssObj.severity || cvssObj.baseSeverity || getCvssSeverity(score)).toUpperCase() : "UNKNOWN";
    const vector = cvssObj.vector || cvssObj.vectorString || "Vector N/A";
    
    const finalPocs = cleanPocLinks(data.pocs || []);
    
    const kevInfo = data.cisa_kev || {};
    const isKev = kevInfo.in_cisa_kev || false;
    const kevDate = kevInfo.added_date || "-";
    const knownRansomware = kevInfo.ransomware_campaign_use || false;
    const products = parseProductsList(data.products);

    const vendorsList = extractAffectedVendorsArray(data);
    const vendors = vendorsList.length > 0 ? vendorsList.join(', ') : "N/A";

    const result = {
        id: input,
        score: hasScore ? score.toFixed(1) : "Score N/A",
        severity: severity,
        vector: vector,
        pocs: finalPocs,
        articles: articles,
        isKev: isKev,
        kevDate: kevDate,
        knownRansomware: knownRansomware,
        products: products,
        vendors: vendors,
        vendorsList: vendorsList
    };
    cveDetailsCache.set(input, { ...result, baseNews });
    return result;
}

async function fetchNextAvailableDay() {
    let loopSafety = 0;
    let dayCves = [];
    let foundDate = '';

    while (dayCves.length === 0 && loopSafety < 30) {
        loopSafety++;
        let y = currentDate.getUTCFullYear();
        let m = String(currentDate.getUTCMonth() + 1).padStart(2, '0');
        let d = String(currentDate.getUTCDate()).padStart(2, '0');
        let dateStr = `${y}-${m}-${d}`;
        
        let url = `https://news.vinthub.io/${y}/${m}/${dateStr}?${Math.random().toString(36).substring(2, 10)}`;
        await updateStatus(`Checking news for ${dateStr}...`, 'status-text');

        try {
            let res = await fetch(url);
            if (res.ok) {
                let data = await res.json();
                for (let cve in data) {
                    const hasNewsArticle = Array.isArray(data[cve]) && data[cve].some(item => !item.listOnly);
                    if (hasNewsArticle) {
                        dayCves.push({ id: cve, date: dateStr, news: data[cve] });
                    }
                }
                if (dayCves.length > 0) foundDate = dateStr;
            }
        } catch (e) { console.warn(`Could not fetch ${url}`); }
        
        currentDate.setUTCDate(currentDate.getUTCDate() - 1);
        if (foundDate) break;
    }
    
    return { date: foundDate, cves: dayCves };
}

function syncFilterPillStates(rowEl, activeValue, hasMatchesForValue) {
    if (!rowEl) return;

    rowEl.querySelectorAll('.filter-pill').forEach(btn => {
        const val = btn.dataset.filterValue;
        const isSelected = val === activeValue;
        const isAvailable = val === 'ALL' || isSelected || hasMatchesForValue(val);

        btn.dataset.active = isSelected ? 'true' : 'false';
        btn.disabled = !isAvailable;
        btn.setAttribute('aria-disabled', String(!isAvailable));

        if (isSelected) {
            btn.style.background = 'var(--brand-accent, #3b82f6)';
            btn.style.color = '#ffffff';
            btn.style.borderColor = 'var(--brand-accent, #3b82f6)';
            btn.style.opacity = '1';
            btn.style.cursor = 'pointer';
            btn.style.pointerEvents = 'auto';
        } else if (!isAvailable) {
            btn.style.background = 'rgba(148, 163, 184, 0.08)';
            btn.style.color = 'var(--text-muted, #94a3b8)';
            btn.style.borderColor = 'rgba(148, 163, 184, 0.2)';
            btn.style.opacity = '0.42';
            btn.style.cursor = 'not-allowed';
            btn.style.pointerEvents = 'none';
        } else {
            btn.style.background = 'rgba(148, 163, 184, 0.14)';
            btn.style.color = 'var(--text-main)';
            btn.style.borderColor = 'var(--border-color)';
            btn.style.opacity = '1';
            btn.style.cursor = 'pointer';
            btn.style.pointerEvents = 'auto';
        }
    });
}

function applyDayFilters(safeDateId) {
    const container = document.getElementById(`day-cards-${safeDateId}`);
    if (!container) return;

    const activeSev = container.dataset.filterSev || 'ALL';
    const activeVendor = container.dataset.filterVendor || 'ALL';
    const activeVendorLower = activeVendor.toLowerCase();

    const cards = Array.from(container.querySelectorAll('.news-card')).map(card => ({
        card,
        sev: card.dataset.severity || 'UNKNOWN',
        vendors: JSON.parse(card.dataset.vendors || '[]').map(v => String(v).toLowerCase())
    }));

    let visibleCount = 0;
    cards.forEach(({ card, sev, vendors }) => {
        const matchesSev = activeSev === 'ALL' || sev === activeSev;
        const matchesVendor = activeVendor === 'ALL' || vendors.includes(activeVendorLower);
        const isVisible = matchesSev && matchesVendor;
        card.style.display = isVisible ? '' : 'none';
        if (isVisible) visibleCount++;
    });

    let emptyEl = document.getElementById(`day-empty-${safeDateId}`);
    if (visibleCount === 0 && cards.length > 0) {
        if (!emptyEl) {
            emptyEl = document.createElement('div');
            emptyEl.id = `day-empty-${safeDateId}`;
            emptyEl.style.cssText = 'padding: 1.5rem; text-align: center; color: var(--text-muted); border: 1px dashed var(--border-color); border-radius: 10px;';
            emptyEl.innerText = 'No CVEs match this filter combination.';
            container.appendChild(emptyEl);
        }
        emptyEl.style.display = 'block';
    } else if (emptyEl) {
        emptyEl.style.display = 'none';
    }

    const sevCounts = new Map();
    const vendorCounts = new Map();

    cards.forEach(({ sev, vendors }) => {
        if (activeVendor === 'ALL' || vendors.includes(activeVendorLower)) {
            sevCounts.set(sev, (sevCounts.get(sev) || 0) + 1);
        }
        if (activeSev === 'ALL' || sev === activeSev) {
            vendors.forEach(v => vendorCounts.set(v, (vendorCounts.get(v) || 0) + 1));
        }
    });

    syncFilterPillStates(
        document.getElementById(`sev-filters-${safeDateId}`),
        activeSev,
        val => (sevCounts.get(val) || 0) > 0
    );

    syncFilterPillStates(
        document.getElementById(`vendor-filters-${safeDateId}`),
        activeVendor,
        val => (vendorCounts.get(String(val).toLowerCase()) || 0) > 0
    );
}

function setDayFilter(safeDateId, type, value, btnEl) {
    if (btnEl?.disabled) return;

    const container = document.getElementById(`day-cards-${safeDateId}`);
    if (!container) return;

    if (type === 'sev') container.dataset.filterSev = value;
    if (type === 'vendor') container.dataset.filterVendor = value;

    applyDayFilters(safeDateId);
}

async function renderDay(dayData) {
    const { date, cves } = dayData;
    if (!date || cves.length === 0) return;

    const dashboard = document.getElementById('dashboard');
    let processedDetails = [];
    
    let stats = {
        severities: {
            CRITICAL: { total: 0, kev: 0, poc: 0 },
            HIGH: { total: 0, kev: 0, poc: 0 },
            MEDIUM: { total: 0, kev: 0, poc: 0 },
            LOW: { total: 0, kev: 0, poc: 0 },
            INFO: { total: 0, kev: 0, poc: 0 },
            UNKNOWN: { total: 0, kev: 0, poc: 0 }
        },
        vendors: new Set()
    };

    const results = new Array(cves.length);
    let done = 0;
    await runPool(cves, 6, async ({ id: cveId, news, date: newsDate }, i) => {
        try {
            results[i] = await fetchCveDetailsData(cveId, news, newsDate);
        } catch (e) {
            console.warn(`Failed to process ${cveId}`, e);
        }
        const percent = Math.round((++done / cves.length) * 100);
        await updateStatus(`Processing info for ${cveId}... (${percent}%)`);
    });

    for (const details of results) {
        if (!details) continue;
        const cveId = details.id;

        try {
            processedDetails.push(details);

            let sev = details.severity || 'UNKNOWN';
            if (sev === 'NONE') sev = 'INFO';
            if (sev.includes('N/A')) sev = 'UNKNOWN';
            if (stats.severities[sev] === undefined) sev = 'UNKNOWN';
            
            stats.severities[sev].total++;
            if (details.isKev) stats.severities[sev].kev++;
            if (details.pocs && details.pocs.length > 0) stats.severities[sev].poc++;
            
            if (Array.isArray(details.vendorsList)) {
                details.vendorsList.forEach(v => {
                    if (v.trim()) stats.vendors.add(v.trim());
                });
            }
        } catch (e) {
            console.warn(`Failed to process ${cveId}`, e);
        }
    }

    if (processedDetails.length === 0) return;

    const seenVendorsLower = new Set();
    let vendorsArr = Array.from(stats.vendors)
        .filter(v => {
            const key = v.trim().toLowerCase();
            if (!key || seenVendorsLower.has(key)) return false;
            seenVendorsLower.add(key);
            return true;
        })
        .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
    let vendorsHtml = "None identified";

    if (vendorsArr.length > 0) {
        let vendorsLimit = 10;
        if (vendorsArr.length <= vendorsLimit) {
            vendorsHtml = `<span style="color: var(--text-main);">${vendorsArr.join(', ')}</span>`;
        } else {
            const firstN = vendorsArr.slice(0, vendorsLimit).join(', ');
            const rest = ', ' + vendorsArr.slice(vendorsLimit).join(', ');
            const safeDateId = date.replace(/-/g, '');

            vendorsHtml = `
                <span style="color: var(--text-main);">${firstN}</span><span id="more-prod-${safeDateId}" style="display: none; color: var(--text-main);">${rest}
                <a href="javascript:void(0)" onclick="document.getElementById('more-prod-${safeDateId}').style.display='none'; document.getElementById('btn-more-${safeDateId}').style.display='inline';" style="color: var(--accent); text-decoration: none; font-weight: bold; margin-left: 4px;">(show less)</a></span>
                <a id="btn-more-${safeDateId}" href="javascript:void(0)" onclick="document.getElementById('more-prod-${safeDateId}').style.display='inline'; this.style.display='none';" style="color: var(--accent); text-decoration: none; font-weight: bold; margin-left: 4px;"><br>+${vendorsArr.length - vendorsLimit} more...</a>
            `;
        }
    }

    const totalCves = processedDetails.length;
    const totalKev = Object.values(stats.severities).reduce((sum, s) => sum + s.kev, 0);
    const totalPoc = Object.values(stats.severities).reduce((sum, s) => sum + s.poc, 0);

    const renderTotal = () => {
        const kevText = totalKev > 0 ? `<span style="color:#fca5a5;">⚠️ KEV: ${totalKev}</span>` : '<span style="color:#bababa;">No KEV</span>';
        const pocText = totalPoc > 0 ? `<span style="color:#fb7185;">💀 PoC: ${totalPoc}</span>` : '<span style="color:#bababa;">No PoC</span>';
        return `
            <div class="metric-card metric-TOTAL">
                <div class="metric-num">${totalCves}</div>
                <div class="metric-label" style="color: #f8fafc;">Total CVEs</div>
                <div class="metric-extras">${kevText}${pocText}</div>
            </div>
        `;
    };

    const renderBadge = (label, key) => {
        const s = stats.severities[key];
        if (s.total === 0) return '';
        const kevText = s.kev > 0 ? `<span style="color:#fca5a5;">⚠️ KEV: ${s.kev}</span>` : '<span style="color:#bababa;">No KEV</span>';
        const pocText = s.poc > 0 ? `<span style="color:#fb7185;">💀 PoC: ${s.poc}</span>` : '<span style="color:#bababa;">No PoC</span>';
        return `
            <div class="metric-card metric-${key}">
                <div class="metric-num">${s.total}</div>
                <div class="metric-label">${label}</div>
                <div class="metric-extras">${kevText}${pocText}</div>
            </div>
        `;
    };

    const safeDateId = date.replace(/-/g, '');
    const sevOrder = [
        { key: 'CRITICAL', label: 'Critical' },
        { key: 'HIGH', label: 'High' },
        { key: 'MEDIUM', label: 'Medium' },
        { key: 'LOW', label: 'Low' },
        { key: 'INFO', label: 'Info' },
        { key: 'UNKNOWN', label: 'Unknown' }
    ];

    const presentSeverities = sevOrder.filter(s => stats.severities[s.key].total > 0);
    const pillBaseStyle = 'padding: 0.25rem 0.7rem; border-radius: 9999px; font-size: 0.8rem; font-weight: 600; cursor: pointer; border: 1px solid var(--border-color); transition: all 0.15s ease;';
    const activePillStyle = `${pillBaseStyle} background: var(--brand-accent, #3b82f6); color: #ffffff; border-color: var(--brand-accent, #3b82f6);`;
    const inactivePillStyle = `${pillBaseStyle} background: rgba(148, 163, 184, 0.14); color: var(--text-main);`;

    const sevPillsHtml = [
        `<button type="button" class="filter-pill" data-filter-value="ALL" data-active="true" style="${activePillStyle}" onclick="setDayFilter('${safeDateId}', 'sev', 'ALL', this)">All</button>`,
        ...presentSeverities.map(s =>
            `<button type="button" class="filter-pill" data-filter-value="${s.key}" data-active="false" style="${inactivePillStyle}" onclick="setDayFilter('${safeDateId}', 'sev', '${s.key}', this)">${s.label}</button>`
        )
    ].join('');

    const vendorPillsHtml = [
        `<button type="button" class="filter-pill" data-filter-value="ALL" data-active="true" style="${activePillStyle}" onclick="setDayFilter('${safeDateId}', 'vendor', 'ALL', this)">All</button>`,
        ...vendorsArr.map(v => {
            const escapedAttr = v.replace(/&/g, '&amp;').replace(/"/g, '&quot;');
            const encoded = encodeURIComponent(v);
            return `<button type="button" class="filter-pill" data-filter-value="${escapedAttr}" data-active="false" style="${inactivePillStyle}" onclick="setDayFilter('${safeDateId}', 'vendor', decodeURIComponent('${encoded}'), this)">${v}</button>`;
        })
    ].join('');

    const summaryHtml = `
        <div id="day-summary-${safeDateId}" class="day-summary-box" style="width: 100%; min-width: 0; flex-shrink: 0; background: rgba(59, 130, 246, 0.1); border: 1px solid var(--border-color); border-radius: 12px; padding: 1.5rem; margin-bottom: 0.5rem; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);"><h2 style="margin-bottom: 10px;">
                🗓️ Talked about on ${date}
            </h2>
            <div style="display: flex; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 1rem;">
                ${renderTotal()}
                ${renderBadge('CRITICAL', 'CRITICAL')}
                ${renderBadge('HIGH', 'HIGH')}
                ${renderBadge('MEDIUM', 'MEDIUM')}
                ${renderBadge('LOW', 'LOW')}
                ${renderBadge('INFO', 'INFO')}
                ${renderBadge('UNKNOWN', 'UNKNOWN')}
            </div>
            <div id="sev-filters-${safeDateId}" style="display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; margin-bottom: 0.6rem; font-size: 0.875rem;">
                <strong style="color: var(--text-muted); margin-right: 0.25rem;">Filter by severity:</strong>
                ${sevPillsHtml}
            </div>
            <div id="vendor-filters-${safeDateId}" style="display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; margin-bottom: 1rem; font-size: 0.875rem;">
                <strong style="color: var(--text-muted); margin-right: 0.25rem;">Filter by vendor:</strong>
                ${vendorPillsHtml}
            </div>
            <div style="font-size: 0.95rem; color: var(--text-muted); line-height: 1.5;">
          </div>
        </div>
        <div id="day-cards-${safeDateId}" data-filter-sev="ALL" data-filter-vendor="ALL" style="width: 100%; align-self: stretch; display: flex; flex-direction: column; gap: 1rem;"></div>
    `;
    dashboard.insertAdjacentHTML('beforeend', summaryHtml);
    const dayCardsContainer = document.getElementById(`day-cards-${safeDateId}`);

    const sevRank = { 'CRITICAL': 5, 'HIGH': 4, 'MEDIUM': 3, 'LOW': 2, 'NONE': 1, 'UNKNOWN': 0 };
    processedDetails.sort((a, b) => {
        const scoreA = parseFloat(a.score) || 0;
        const scoreB = parseFloat(b.score) || 0;
        if (scoreB !== scoreA) return scoreB - scoreA;
        return (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
    });

    for (const details of processedDetails) {
        const safeId = `${safeDateId}_${details.id.replace(/[^a-zA-Z0-9]/g, '_')}`;

        let cardSev = details.severity || 'UNKNOWN';
        if (cardSev.includes('N/A') || cardSev === 'NONE') cardSev = 'UNKNOWN';
        if (!stats.severities[cardSev]) cardSev = 'UNKNOWN';

        const cardVendors = Array.isArray(details.vendorsList) ? details.vendorsList : [];

        const formatNewsDate = (dStr) => dStr || "UNDEFINED";

        let pocHtml = `<span style="color: var(--text-muted); font-size: 0.85rem;">No public PoCs</span>`;
        if (details.pocs.length > 0) {
            const pocLimit = 10;
            if (details.pocs.length <= pocLimit) {
                pocHtml = `<div class="poc-grid">${details.pocs.map((url, i) => `<a href="${url}" class="poc-link" target="_blank" title="${url}">💀 #${i+1}</a>`).join('')}</div>`;
            } else {
                const firstPocs = details.pocs.slice(0, pocLimit).map((url, i) => `<a href="${url}" class="poc-link" target="_blank" title="${url}">💀 #${i+1}</a>`).join('');
                const restPocs = details.pocs.slice(pocLimit).map((url, i) => `<a href="${url}" class="poc-link" target="_blank" title="${url}">💀 #${pocLimit + i + 1}</a>`).join('');
                pocHtml = `
                    <div class="poc-grid">
                        ${firstPocs}
                        <span id="more-pocs-${safeId}" style="display: none;">
                            ${restPocs}
                        </span>
                        <a id="btn-pocs-${safeId}" href="javascript:void(0)" onclick="document.getElementById('more-pocs-${safeId}').style.display='contents'; this.style.display='none'; document.getElementById('btn-less-pocs-${safeId}').style.display='inline';" style="color: var(--accent); text-decoration: none; font-size: 0.85rem; font-weight: bold; align-self: center; margin-left: 4px;">+${details.pocs.length - pocLimit} more...</a>
                        <a id="btn-less-pocs-${safeId}" href="javascript:void(0)" onclick="document.getElementById('more-pocs-${safeId}').style.display='none'; this.style.display='none'; document.getElementById('btn-pocs-${safeId}').style.display='inline';" style="color: var(--accent); text-decoration: none; font-size: 0.85rem; font-weight: bold; align-self: center; display: none; margin-left: 4px;">(show less)</a>
                    </div>
                `;
            }
        }

        let articlesHtml = `<li><span style="color: var(--text-muted)">No news history available.</span></li>`;
        if (details.articles.length > 0) {
            const articleLimit = 5;
            const firstArticles = details.articles.slice(0, articleLimit).map(art => `
                <li>
                    <span class="article-date">${formatNewsDate(art.date)}</span>
                    <a href="${art.link}" target="_blank">${art.title}</a>
                </li>
            `).join('');

            if (details.articles.length <= articleLimit) {
                articlesHtml = firstArticles;
            } else {
                const restArticles = details.articles.slice(articleLimit).map(art => `
                    <li style="margin-bottom: 10px;">
                        <span class="article-date">${formatNewsDate(art.date)}</span>
                        <a href="${art.link}" target="_blank">${art.title}</a>
                    </li>
                `).join('');

                articlesHtml = `
                    ${firstArticles}
                    <div id="more-articles-${safeId}" style="display: none;">
                        ${restArticles}
                    </div>
                    <li id="li-btn-articles-${safeId}" style="list-style: none; ">
                        <a href="javascript:void(0)" onclick="document.getElementById('more-articles-${safeId}').style.display='block'; this.parentElement.style.display='none'; document.getElementById('li-btn-less-articles-${safeId}').style.display='block';" style="color: var(--accent); text-decoration: none; font-weight: bold; font-size: 0.9rem;">+${details.articles.length - articleLimit} more articles...</a>
                    </li>
                    <li id="li-btn-less-articles-${safeId}" style="list-style: none; margin-top: 0.5rem; display: none;">
                        <a href="javascript:void(0)" onclick="document.getElementById('more-articles-${safeId}').style.display='none'; this.parentElement.style.display='none'; document.getElementById('li-btn-articles-${safeId}').style.display='block';" style="color: var(--accent); text-decoration: none; font-weight: bold; font-size: 0.9rem;">(show less)</a>
                    </li>
                `;
            }
        }
        
        const kevHtml = details.isKev ? `<span class="badge-large kev-badge" title="Added to CISA KEV on ${details.kevDate}">⚠️ KEV</span>` : '';
        const ransomwareHtml = details.knownRansomware ? `<span class="badge-large ransomware-badge" title="Known Ransomware Campaign Use">☣️ Ransomware</span>` : '';

        const productItems = parseProductsList(details.products);

        const productsPillsHtml = productItems.length > 0
            ? `<div class="affected-pills" style="margin-top: 0;">${productItems.map(p => `<span class="affected-pill">${p}</span>`).join('')}</div>`
            : `<span style="color: var(--text-muted); font-size: 0.85rem;">${details.products || "N/A"}</span>`;
            
        const cardHtml = `
            <div class="news-card" data-severity="${cardSev}" data-vendors='${JSON.stringify(cardVendors).replace(/'/g, "&#39;")}'>
                <div class="news-header-row">
                    <h2 class="hero-id"><a href="details.html#${details.id}" class="hero-id">${details.id}</a></h2>
                    <span class="badge-large sev-${details.severity}">${details.severity}</span>
                    <span class="score-display">${details.score}</span>
                    ${kevHtml}
                    ${ransomwareHtml}
                    <div class="vector-box" title="${details.vector}">${details.vector}</div>
                    
                    <div class="actions-group">
                        <a href="https://nvd.nist.gov/vuln/detail/${details.id}" class="btn-action" style="background:#475569" target="_blank">NVD Record ↗</a>
                        <a href="https://www.cve.org/CVERecord?id=${details.id}" class="btn-action" style="background:#312e81" target="_blank">CVE.org ↗</a>
                    </div>
                </div>
                <div class="news-header-row" style="gap: 0.75rem; margin-top: -0.5rem; width: 100%;">
                    <span style="font-size: 0.85rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase; white-space: nowrap;">Affected Products:</span>
                    ${productsPillsHtml}
                </div>

                <div class="news-header-row" style="gap: 1rem; margin-top: -0.5rem;">
                    <span style="font-size: 0.85rem; font-weight: 700; color: var(--text-muted); text-transform: uppercase;">Proof of Concepts:</span>
                    ${pocHtml}
                </div>

                <div class="articles-section">
                    <div class="articles-label">Mentions in News</div>
                    <ul class="article-list">
                        ${articlesHtml}
                    </ul>
                </div>
            </div>
        `;
        dayCardsContainer.insertAdjacentHTML('beforeend', cardHtml);
    }
}

async function initNewsUI() {
    if (document.body.dataset.page !== 'news') return;
    try {
        const targetDay = await fetchNextAvailableDay();
        await renderDay(targetDay);
        
        const dashboardEl = document.getElementById('dashboard');
        document.getElementById('loading').style.display = 'none';
        dashboardEl.style.display = 'flex';
        dashboardEl.style.flexDirection = 'column';
        document.getElementById('loadMoreContainer').style.display = 'block';
    } catch(e) {
        document.getElementById('loading').innerHTML = `<span style="color:var(--high); font-weight:bold;">Error aggregating news: ${e.message}</span>`;
        console.error(e);
    }
}

async function loadMore() {
    const btn = document.getElementById('loadMoreBtn');
    btn.disabled = true;
    btn.innerText = "Loading...";

    try {
        const newDay = await fetchNextAvailableDay();
        
        if (!newDay.date || newDay.cves.length === 0) {
            btn.innerText = "No older news found";
            return;
        }

        await renderDay(newDay);
        
        btn.disabled = false;
        btn.innerText = "Load more days ↓";
        await updateStatus("Ready.", "status-text"); 
        
    } catch(e) {
        btn.innerText = "Error Loading News";
        console.error(e);
    }
}

// Initialize News UI if page matches
document.addEventListener('DOMContentLoaded', () => {
    if (document.body.dataset.page === 'news') {
        initNewsUI();
    }
});
