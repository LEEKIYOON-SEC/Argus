(function (root, factory) {
  'use strict';
  const node = typeof module !== 'undefined' && module.exports;
  const api = factory(node ? require('./lifecycle.js') : root.ArgusLifecycle);
  root.ArgusContext = api;
  if (node) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis, function (LC) {
  'use strict';


  const EPSS_P_HIGH = 0.95;
  const EPSS_SCORE_HIGH = 0.093;
  const CVSS_CRITICAL = 9.0;

  const URL = {
    cveRecord: id => `https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`,
    nvd: id => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
    epss: id => `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}`,
    osv: id => `https://osv.dev/list?q=${encodeURIComponent(id)}`,
    kev: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    vulncheck: 'https://vulncheck.com/kev',
    metasploit: 'https://github.com/rapid7/metasploit-framework',
    poc: 'https://github.com/nomi-sec/PoC-in-GitHub',
    exploitdb: 'https://www.exploit-db.com/',
    endoflife: 'https://endoflife.date/',
  };

  const ENGINES = {
    sigma: { label: 'Sigma', kind: 'detect', source: 'SigmaHQ · VulnCheck' },
    splunk: { label: 'Splunk ESCU', kind: 'detect', source: 'Splunk security_content' },
    yara: { label: 'YARA', kind: 'detect', source: 'YARA Forge · VulnCheck' },
    snort2: { label: 'Snort 2', kind: 'detect', source: 'ET Open · Snort Community · VulnCheck' },
    snort3: { label: 'Snort 3', kind: 'detect', source: 'ET Open · Snort Community' },
    suricata5: { label: 'Suricata 5', kind: 'detect', source: 'ET Open' },
    suricata7: { label: 'Suricata 7', kind: 'detect', source: 'ET Open · VulnCheck' },
    crowdsec_appsec: { label: 'CrowdSec AppSec', kind: 'detect', source: 'CrowdSec Hub' },
    crowdsec_scenario: { label: 'CrowdSec 시나리오', kind: 'detect', source: 'CrowdSec Hub' },
    sentinel: { label: 'Microsoft Sentinel', kind: 'detect', source: 'Azure-Sentinel' },
    secops: { label: 'Google SecOps', kind: 'detect', source: 'chronicle/detection-rules' },
    elastic: { label: 'Elastic', kind: 'detect', source: 'elastic/detection-rules' },
    nuclei: { label: 'nuclei', kind: 'check', source: 'nuclei-templates' },
  };
  const ENGINE_ORDER = ['sigma', 'suricata7', 'suricata5', 'snort3', 'snort2', 'crowdsec_appsec', 'crowdsec_scenario',
                        'splunk', 'sentinel', 'secops', 'elastic', 'yara', 'nuclei'];
  const NETWORK = new Set(['snort2', 'snort3', 'suricata5', 'suricata7']);
  const engineInfo = e => ENGINES[e] || { label: e, kind: 'detect', source: e };
  const isCheck = e => engineInfo(e).kind === 'check';
  const RULE_FAMILIES = [
    { key: 'snort', label: 'Snort', engines: ['snort2', 'snort3'] },
    { key: 'suricata', label: 'Suricata', engines: ['suricata5', 'suricata7'] },
    { key: 'sigma', label: 'Sigma', engines: ['sigma'] },
    { key: 'yara', label: 'YARA', engines: ['yara'] },
    { key: 'splunk', label: 'Splunk', engines: ['splunk'] },
    { key: 'crowdsec', label: 'CrowdSec', engines: ['crowdsec_appsec', 'crowdsec_scenario'] },
    { key: 'sentinel', label: 'Sentinel', engines: ['sentinel'] },
    { key: 'secops', label: 'SecOps', engines: ['secops'] },
    { key: 'elastic', label: 'Elastic', engines: ['elastic'] },
  ];


  const SIGNALS = [
    { code: 'EXPLOITATION_CONFIRMED', group: 'exploitation', short: '악용 근거', key: 'kev',
      question: '실제 악용 근거가 있는가',
      def: 'CISA KEV · VulnCheck KEV에 등재됐거나 CISA SSVC가 악용 진행 중(active)으로 판정한 경우입니다. 셋 다 실제 악용 보고를 근거로 합니다.' },
    { code: 'CISA_KEV', group: 'exploitation', short: 'CISA KEV', key: 'cisa-kev',
      question: 'CISA KEV에 등재됐는가', def: 'CISA의 악용 확인 취약점 목록(KEV)에 등재된 경우입니다.' },
    { code: 'PUBLIC_EXPLOIT', group: 'weaponization', short: '공개 익스플로잇', key: 'exploit',
      question: '공개된 익스플로잇이 있는가',
      def: 'Exploit-DB 항목, Metasploit 모듈, 공개 PoC 저장소 중 하나 이상이 있는 경우입니다. 공개돼 있다는 뜻이며 실제 공격이 있었다는 뜻은 아닙니다.' },
    { code: 'AUTOMATABLE', group: 'automation', short: '자동화 가능', key: 'auto',
      question: '자동화된 대량 공격이 가능한가', def: 'CISA SSVC가 자동화 가능(yes)으로 판정한 경우입니다. 판정이 없으면 미확인입니다.' },
    { code: 'RANSOMWARE', group: 'ransomware', short: '랜섬웨어', key: 'ransom',
      question: '랜섬웨어 캠페인에 쓰였는가',
      def: 'CISA KEV에 랜섬웨어 캠페인 사용이 확인됨(Known)으로 적힌 경우입니다. KEV가 확인하지 못했거나(Unknown) KEV에 없으면 미확인입니다.' },
    { code: 'EOL_AFFECTED', group: 'lifecycle', short: 'EOL 포함', key: 'eol',
      question: '영향 버전 중 지원이 끝난(EOL) 것이 있는가',
      def: '영향 버전 중 하나 이상이 오늘 기준 지원 종료(EOL)인 경우입니다(endoflife.date 기준). 취약점 심각도가 아니라 제품의 지원 상태입니다.' },
    { code: 'PATCH_AVAILABLE', group: 'remediation', short: '수정 버전', key: 'patch',
      question: '수정 버전이 있는가',
      def: 'OSV에 이 CVE의 수정 버전이 하나 이상 있는 경우입니다. OSV 기록은 있는데 수정 버전이 없으면 없음, OSV 기록이 없으면 미확인입니다.' },
    { code: 'PUBLIC_DETECTION', group: 'detection', short: '탐지 룰', key: 'detection',
      question: '공개된 탐지 룰이 있는가',
      def: 'Argus가 모으는 공개 저장소에 Sigma · Snort · Suricata · Splunk · YARA · CrowdSec · Microsoft Sentinel · Google SecOps · Elastic 룰이 하나 이상 있는 경우입니다. nuclei 점검 템플릿은 넣지 않습니다.' },
    { code: 'HIGH_EPSS', group: 'scores', short: 'EPSS 상위 5%', key: 'high-epss',
      question: '악용 확률 예측이 높은가',
      def: 'EPSS 백분위 95 이상인 경우입니다(백분위가 없으면 확률 9.3% 이상). 예측값이며 악용이 확인됐다는 뜻은 아닙니다.' },
    { code: 'CRITICAL_CVSS', group: 'scores', short: 'CVSS 9+', key: 'critical',
      question: 'CVSS 기본 점수가 9.0 이상인가', def: 'CVSS 기본 점수가 9.0 이상인 경우입니다. 점수가 없으면 미확인입니다.' },
  ];
  const SIGNAL = Object.fromEntries(SIGNALS.map(s => [s.code, s]));
  const SIGNAL_BY_KEY = Object.fromEntries(SIGNALS.map(s => [s.key, s.code]));
  Object.assign(SIGNAL_BY_KEY, { exploited: 'EXPLOITATION_CONFIRMED', automatable: 'AUTOMATABLE' });

  const CORRELATIONS = [
    { code: 'KEV_EOL', parts: ['CISA_KEV', 'EOL_AFFECTED'], short: 'KEV × EOL',
      label: 'CISA KEV에 있고 영향 버전 중 EOL이 있는 CVE', query: 'has:cisa-kev lifecycle:eol' },
    { code: 'KEV_PUBLIC_EXPLOIT', parts: ['CISA_KEV', 'PUBLIC_EXPLOIT'], short: 'KEV × 공개 익스플로잇',
      label: 'CISA KEV에 있고 공개 익스플로잇도 있는 CVE', query: 'has:cisa-kev has:exploit' },
    { code: 'KEV_AUTOMATABLE', parts: ['CISA_KEV', 'AUTOMATABLE'], short: 'KEV × 자동화',
      label: 'CISA KEV에 있고 SSVC가 자동화 가능으로 판정한 CVE', query: 'has:cisa-kev has:auto' },
    { code: 'KEV_RANSOMWARE', parts: ['CISA_KEV', 'RANSOMWARE'], short: 'KEV × 랜섬웨어',
      label: 'CISA KEV에 있고 랜섬웨어 캠페인 사용이 확인된 CVE', query: 'has:cisa-kev has:ransom' },
    { code: 'HIGH_EPSS_KEV', parts: ['HIGH_EPSS', 'CISA_KEV'], short: 'EPSS 상위 5% × KEV',
      label: 'EPSS 상위 5%이면서 CISA KEV에 있는 CVE', query: 'has:high-epss has:cisa-kev' },
    { code: 'CRITICAL_PUBLIC_EXPLOIT', parts: ['CRITICAL_CVSS', 'PUBLIC_EXPLOIT'], short: 'CVSS 9+ × 공개 익스플로잇',
      label: 'CVSS 9.0 이상이고 공개 익스플로잇도 있는 CVE', query: 'cvss:>=9 has:exploit' },
    { code: 'CRITICAL_EOL', parts: ['CRITICAL_CVSS', 'EOL_AFFECTED'], short: 'CVSS 9+ × EOL',
      label: 'CVSS 9.0 이상이고 영향 버전 중 EOL이 있는 CVE', query: 'cvss:>=9 lifecycle:eol' },
    { code: 'PATCH_EXPLOITED', parts: ['PATCH_AVAILABLE', 'EXPLOITATION_CONFIRMED'], short: '수정 버전 × 악용 근거',
      label: '악용 근거가 있고 수정 버전도 나와 있는 CVE', query: 'has:patch has:kev' },
    { code: 'EXPLOIT_NO_FIX', parts: ['PUBLIC_EXPLOIT', '!PATCH_AVAILABLE'], short: '공개 익스플로잇 × 수정 기록 없음',
      label: '공개 익스플로잇이 있는데 OSV에 수정 버전 기록이 없는 CVE', query: 'has:exploit no:patch' },
    { code: 'EOL_NO_FIX', parts: ['EOL_AFFECTED', '!PATCH_AVAILABLE'], short: 'EOL × 수정 기록 없음',
      label: '영향 버전 중 EOL이 있고 OSV에 수정 버전 기록이 없는 CVE', query: 'lifecycle:eol no:patch' },
  ];
  const CORRELATION = Object.fromEntries(CORRELATIONS.map(c => [c.code, c]));

  const SSVC_EXPLOITATION = { active: '악용 진행 중(active)', poc: '공개 PoC 있음(poc)', none: '악용 · 공개 PoC 없음(none)' };
  const ssvcExploitationLabel = v => SSVC_EXPLOITATION[v] || v;

  const REASON = {
    cvss_unscored: 'CVSS 점수 없음',
    epss_unscored: 'EPSS 미채점',
    ssvc_missing: 'CISA SSVC 판정 없음',
    kev_unknown: 'KEV가 랜섬웨어 사용을 확인하지 못함(Unknown)',
    not_in_kev: 'KEV에 없어 랜섬웨어 사용 여부 미확인',
    no_osv_record: 'OSV 기록 없음',
    no_affected: '영향 제품 정보 없음',
    untracked: 'endoflife.date에 없는 제품이 있음',
    unresolved: '제품은 찾았지만 영향 버전이 어느 릴리스인지 정하지 못함',
    status_unknown: '제조사 일정에 보안·확장 지원 단계가 없어 상태를 정하지 못함',
    lifecycle_unloaded: '수명주기 데이터를 불러오지 못함',
    rules_unlisted: '어떤 룰인지 기록 없음',
  };


  const t = b => (b ? 'yes' : 'no');

  function scoreFacts(cve) {
    const cvss = Number(cve.cvss) || 0;
    const epss = Number(cve.epss) || 0;
    const pct = Number(cve.epss_percentile) || 0;
    return {
      cvss: cvss > 0 ? cvss : null,
      epss: epss > 0 || pct > 0 ? epss : null,
      percentile: pct > 0 ? pct : null,
    };
  }

  function epssHigh(cve) {
    const f = scoreFacts(cve);
    if (f.epss === null) return 'unknown';
    return t(f.percentile !== null ? f.percentile >= EPSS_P_HIGH : f.epss >= EPSS_SCORE_HIGH);
  }

  function hasFix(pkgMap) {
    return Object.values(pkgMap || {}).some(ecoMap =>
      Object.values(ecoMap || {}).some(fixes => (fixes || []).some(Boolean)));
  }

  function patchState(pkgMap) {
    if (!pkgMap || !Object.keys(pkgMap).length) return 'unknown';
    return t(hasFix(pkgMap));
  }

  function detectionEngines(cve) {
    const engines = [...(cve.rule_engines || [])];
    if (cve.has_nuclei_template && !engines.includes('nuclei')) engines.push('nuclei');
    return engines;
  }

  function ruleEngines(cve) {
    return detectionEngines(cve).filter(e => !isCheck(e));
  }

  function hasCheckTemplate(cve) {
    return detectionEngines(cve).some(isCheck);
  }

  function ruleFamilies(cve) {
    const found = new Set(ruleEngines(cve));
    return RULE_FAMILIES.filter(f => f.engines.some(e => found.has(e))).map(f => f.key);
  }

  function detectionState(cve) {
    if (ruleEngines(cve).length) return 'yes';
    return cve.has_official_rules && !detectionEngines(cve).length ? 'unknown' : 'no';
  }

  function lifecycleFacts(lc, products, today, affectedCount) {
    const counts = { ACTIVE: 0, SECURITY_SUPPORT: 0, EXTENDED_SUPPORT: 0, EOL: 0, UNKNOWN: 0 };
    const reasons = [];
    if (!lc) {
      if (!affectedCount) reasons.push('no_affected');
      else reasons.push('lifecycle_unloaded');
      return { state: 'unknown', counts, reasons, releases: 0 };
    }
    for (const e of lc.entries || []) counts[LC.statusOf(e.rel, (products || {})[e.slug], today)]++;
    counts.UNKNOWN += (lc.unresolved || []).length;
    const releases = (lc.entries || []).length;
    if (!affectedCount) reasons.push('no_affected');
    if (lc.untracked) reasons.push('untracked');
    if ((lc.unresolved || []).length || (lc.partial || []).length) reasons.push('unresolved');
    if ((lc.entries || []).some(e => LC.statusOf(e.rel, (products || {})[e.slug], today) === 'UNKNOWN')) {
      reasons.push('status_unknown');
    }
    let state;
    if (counts.EOL > 0) state = 'yes';
    else if (releases > 0 && !reasons.length) state = 'no';
    else state = 'unknown';
    return { state, counts, reasons: state === 'yes' ? [] : reasons, releases };
  }

  function signals(cve, deps) {
    const d = deps || {};
    const f = scoreFacts(cve);
    const ssvcExp = cve.ssvc_exploitation || null;
    const auto = cve.ssvc_automatable || null;
    const lcf = lifecycleFacts(d.lifecycle, d.products, d.today,
                               d.affectedCount != null ? d.affectedCount : (cve.affected || []).length);
    const s = {
      EXPLOITATION_CONFIRMED: t(cve.is_kev || cve.is_vulncheck_kev || ssvcExp === 'active'),
      CISA_KEV: t(cve.is_kev),
      PUBLIC_EXPLOIT: t(cve.has_public_exploit || cve.has_metasploit_module || cve.has_poc),
      AUTOMATABLE: auto === 'yes' ? 'yes' : auto === 'no' ? 'no' : 'unknown',
      RANSOMWARE: cve.is_kev_ransomware ? 'yes' : 'unknown',
      EOL_AFFECTED: lcf.state,
      PATCH_AVAILABLE: d.patch || patchState(d.packages),
      PUBLIC_DETECTION: detectionState(cve),
      HIGH_EPSS: epssHigh(cve),
      CRITICAL_CVSS: f.cvss === null ? 'unknown' : t(f.cvss >= CVSS_CRITICAL),
    };
    return { states: s, lifecycle: lcf };
  }

  const SOURCE_FLAGS = ['cisa_kev', 'vulncheck_kev', 'ssvc_active', 'ssvc_assessed', 'metasploit', 'exploit_db',
                        'weaponized', 'poc', 'nuclei', 'ai_discovered', 'epss_scored', 'cvss_scored'];

  function sourceFlags(cve) {
    const msf = !!cve.has_metasploit_module, edb = !!cve.has_public_exploit;
    const f = scoreFacts(cve);
    return {
      cisa_kev: !!cve.is_kev, vulncheck_kev: !!cve.is_vulncheck_kev, ssvc_active: cve.ssvc_exploitation === 'active',
      ssvc_assessed: !!(cve.ssvc_exploitation || cve.ssvc_automatable), metasploit: msf, exploit_db: edb,
      weaponized: msf || edb, poc: !!cve.has_poc, nuclei: hasCheckTemplate(cve), ai_discovered: !!cve.ai_discovered,
      epss_scored: f.epss !== null, cvss_scored: f.cvss !== null,
    };
  }


  const sevBand = s => (s >= 9 ? 'Critical' : s >= 7 ? 'High' : s >= 4 ? 'Medium' : s > 0 ? 'Low' : 'None');

  const CONFLICTS = [
    { code: 'EXPLOITATION_SSVC', key: 'exploitation', subject: '악용 근거',
      label: 'KEV에는 있는데 CISA SSVC는 악용 진행 중(active)으로 판정하지 않음',
      rule: '한 출처라도 악용을 보고하면 악용 근거가 있는 것으로 봅니다.' },
    { code: 'EXPLOIT_SSVC', key: 'exploit', subject: '공개 익스플로잇',
      label: 'CISA SSVC는 공개 PoC 없음(none)으로 판정했는데 Exploit-DB · Metasploit · PoC 목록에 있음',
      rule: '공개 목록에 있으면 공개 익스플로잇이 있는 것으로 봅니다. SSVC 판정 뒤에 공개됐을 수 있습니다.' },
    { code: 'CVSS_VERSIONS', key: 'cvss', subject: 'CVSS',
      label: 'CVSS 버전(4.0 · 3.x)마다 심각도 등급이 다름',
      rule: '대표값은 가장 높은 점수입니다(같으면 4.0 → 3.1 → 3.0 순). 다른 버전 점수도 함께 보여 줍니다.' },
  ];
  const CONFLICT = Object.fromEntries(CONFLICTS.map(c => [c.code, c]));

  function conflictsOf(cve) {
    const out = [];
    const ssvc = cve.ssvc_exploitation || null;
    if ((cve.is_kev || cve.is_vulncheck_kev) && ssvc && ssvc !== 'active') out.push('EXPLOITATION_SSVC');
    if (ssvc === 'none' && (cve.has_public_exploit || cve.has_metasploit_module || cve.has_poc)) out.push('EXPLOIT_SSVC');
    const alt = cve.cvss_alt || {};
    if (new Set(Object.values(alt).filter(v => Number(v) > 0).map(sevBand)).size > 1) out.push('CVSS_VERSIONS');
    return out;
  }

  function conflictQuery(conflicts, value) {
    const v = String(value || '').toLowerCase();
    if (v === 'any') return conflicts.length > 0;
    const c = CONFLICTS.find(x => x.key === v || x.code.toLowerCase() === v.replace(/-/g, '_'));
    return !!c && conflicts.includes(c.code);
  }

  function correlationsOf(states) {
    return CORRELATIONS.filter(c => c.parts.every(p =>
      p[0] === '!' ? states[p.slice(1)] === 'no' : states[p] === 'yes')).map(c => c.code);
  }

  function reasonsOf(cve, states, lcf) {
    const r = {};
    if (states.CRITICAL_CVSS === 'unknown') r.CRITICAL_CVSS = ['cvss_unscored'];
    if (states.HIGH_EPSS === 'unknown') r.HIGH_EPSS = ['epss_unscored'];
    if (states.AUTOMATABLE === 'unknown') r.AUTOMATABLE = ['ssvc_missing'];
    if (states.RANSOMWARE === 'unknown') r.RANSOMWARE = [cve.is_kev ? 'kev_unknown' : 'not_in_kev'];
    if (states.PATCH_AVAILABLE === 'unknown') r.PATCH_AVAILABLE = ['no_osv_record'];
    if (states.EOL_AFFECTED === 'unknown') r.EOL_AFFECTED = lcf.reasons.slice();
    if (states.PUBLIC_DETECTION === 'unknown') r.PUBLIC_DETECTION = ['rules_unlisted'];
    return r;
  }


  const SID = { 'CISA KEV': 'cisa-kev', 'VulnCheck KEV': 'vulncheck-kev', 'CISA SSVC': 'cisa-adp', 'Exploit-DB': 'exploit-db',
                Metasploit: 'metasploit', 'PoC-in-GitHub': 'poc-in-github', OSV: 'osv', '공개 룰 저장소': 'rule-index' };
  const ENGINE_SID = { sigma: 'sigma', splunk: 'splunk', yara: 'yara', snort2: 'et-open', snort3: 'et-open',
                       suricata5: 'et-open', suricata7: 'et-open', nuclei: 'nuclei',
                       crowdsec_appsec: 'crowdsec', crowdsec_scenario: 'crowdsec',
                       sentinel: 'sentinel', secops: 'secops', elastic: 'elastic' };
  const NAMED_SOURCES = { 'VulnCheck Community': 'vulncheck-community' };

  const RULE_LICENSE = {
    sigma: { license: 'DRL 1.1', url: 'https://github.com/SigmaHQ/Detection-Rule-License' },
    splunk: { license: 'Apache-2.0', url: 'https://github.com/splunk/security_content/blob/develop/LICENSE' },
    nuclei: { license: 'MIT', url: 'https://github.com/projectdiscovery/nuclei-templates/blob/main/LICENSE.md' },
    'et-open': { license: 'BSD', url: 'https://rules.emergingthreats.net/open/suricata-7.0/LICENSE', holder: '© 2003-2026 Emerging Threats' },
    'snort-community': { license: 'GPLv2', url: 'https://www.gnu.org/licenses/old-licenses/gpl-2.0.html',
                         holder: '© 2001-2026 Sourcefire, Inc. 및 각 작성자' },
    'vulncheck-community': { license: 'Apache-2.0', url: 'https://github.com/vulncheck-oss/initial-access-community/blob/main/LICENSE',
                             holder: '© 2026 VulnCheck Inc.' },
    crowdsec: { license: 'MIT', url: 'https://github.com/crowdsecurity/hub/blob/master/LICENSE', holder: '© 2025 CrowdSecurity' },
    sentinel: { license: 'MIT', url: 'https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE', holder: '© Microsoft Corporation' },
    secops: { license: 'Apache-2.0', url: 'https://github.com/chronicle/detection-rules/blob/main/LICENSE' },
    elastic: { license: 'Elastic License 2.0', url: 'https://github.com/elastic/detection-rules/blob/main/LICENSE.txt' },
  };
  const LINK_ONLY_SOURCES = new Set(['elastic']);
  const LEGACY_LICENSE = new Set(['룰별 상이']);
  const httpUrl = u => (/^https?:\/\//i.test(String(u || '')) ? String(u) : '');

  function ruleSource(rule) {
    const r = rule || {};
    if (Object.prototype.hasOwnProperty.call(NAMED_SOURCES, r.source || '')) return NAMED_SOURCES[r.source];
    if (NETWORK.has(r.engine)) return /community/i.test(r.source || '') ? 'snort-community' : 'et-open';
    return ENGINE_SID[r.engine] || null;
  }

  function ruleTerms(rule) {
    const r = rule || {};
    const sid = ruleSource(r);
    const stored = String(r.license || '').trim();
    if (sid === 'yara') {
      const licenseUrl = httpUrl(r.license_url);
      return { sid, license: LEGACY_LICENSE.has(stored) ? '' : stored, licenseUrl, holder: String(r.holder || '').trim(),
               body: !r.link_only && !!licenseUrl, ruleUrl: httpUrl(r.url) };
    }
    const base = RULE_LICENSE[sid] || {};
    return { sid, license: base.license || stored, licenseUrl: base.url || httpUrl(r.license_url), holder: base.holder || '',
             body: !r.link_only && r.engine !== 'nuclei' && !LINK_ONLY_SOURCES.has(sid), ruleUrl: httpUrl(r.url) };
  }

  const ET_DIR = { snort2: 'snort-2.9.0', suricata5: 'suricata-5.0', suricata7: 'suricata-7.0' };
  const ET_SURICATA = {
    activex: 0.4, adware_pup: 0.7, attack_response: 0.7, chat: 0.0, coinminer: 0.0, current_events: 0.1, deleted: 1.8,
    dns: 0.0, dos: 0.1, exploit: 1.5, exploit_kit: 3.8, ftp: 0.1, games: 0.0, hunting: 0.9, icmp: 0.0, icmp_info: 0.0,
    imap: 0.0, inappropriate: 0.0, info: 6.5, ja3: 0.1, malware: 17.7, misc: 0.0, mobile_malware: 0.8, netbios: 0.4,
    p2p: 0.1, phishing: 2.2, policy: 0.6, pop3: 0.0, retired: 0.4, rpc: 0.1, scada: 0.1, scan: 0.2, shellcode: 0.1,
    smtp: 0.0, snmp: 0.0, sql: 0.2, telnet: 0.0, tftp: 0.0, user_agents: 0.2, voip: 0.0, web_client: 0.5, web_server: 0.5,
    web_specific_apps: 5.7, worm: 0.0,
  };
  const ET_FILES = {
    'snort-2.9.0': {
      activex: 0.4, attack_response: 0.7, chat: 0.0, current_events: 7.0, deleted: 1.6, dns: 0.0, dos: 0.1, exploit: 1.4,
      ftp: 0.1, games: 0.0, icmp: 0.0, icmp_info: 0.0, imap: 0.0, inappropriate: 0.0, info: 8.2, malware: 0.6, misc: 0.0,
      mobile_malware: 0.9, netbios: 0.4, p2p: 0.1, policy: 0.6, pop3: 0.0, retired: 0.4, rpc: 0.1, scada: 0.1, scan: 0.2,
      shellcode: 0.1, smtp: 0.0, snmp: 0.0, sql: 0.2, telnet: 0.0, tftp: 0.0, trojan: 19.1, user_agents: 0.2, voip: 0.0,
      web_client: 0.5, web_server: 0.5, web_specific_apps: 5.8, worm: 0.0,
    },
    'suricata-5.0': ET_SURICATA,
    'suricata-7.0': ET_SURICATA,
  };

  function ruleSid(rule) {
    const code = String((rule || {}).code || '');
    const sid = (/\bsid\s*:\s*(\d+)/.exec(code) || [])[1];
    return sid ? { sid, gid: (/\bgid\s*:\s*(\d+)/.exec(code) || [])[1] || '1' } : null;
  }

  function ruleLink(rule, cve) {
    const r = rule || {};
    const own = httpUrl(r.url);
    if (r.engine === 'nuclei') {
      const u = httpUrl((cve || {})._nuclei_url) || own;
      return u ? { url: u, text: '원문', size: null, title: 'nuclei-templates의 템플릿 원문' } : null;
    }
    if (own || !NETWORK.has(r.engine)) return own ? { url: own, text: '원문', size: null, title: '원 저장소의 룰 원문' } : null;
    const id = ruleSid(r);
    if (ruleSource(r) === 'snort-community') {
      return id ? { url: `https://www.snort.org/rule-docs/${id.gid}-${id.sid}`, text: '룰 설명', size: null,
                    title: "snort.org 룰 문서입니다. 문서가 아직 없는 룰은 '문서 없음' 화면이 열립니다." } : null;
    }
    const dir = ET_DIR[r.engine];
    const files = dir ? ET_FILES[dir] : null;
    const cat = ((/msg\s*:\s*"ET ([A-Z0-9_]+)/.exec(String(r.code || '')) || [])[1] || '').toLowerCase();
    if (!files || !cat || !Object.prototype.hasOwnProperty.call(files, cat)) return null;
    const file = `emerging-${cat}.rules`, size = files[cat];
    return { url: `https://rules.emergingthreats.net/open/${dir}/rules/${file}${id ? `#:~:text=sid:${id.sid};` : ''}`,
             text: '원문 파일', size, file,
             title: `ET Open 공식 분류 파일 ${file}입니다(${size < 1 ? '1MB 미만' : `약 ${size}MB`}, 2026-09-30 기준).${
               id ? ` 크롬 계열 브라우저에서는 SID ${id.sid} 줄로 바로 옮겨 갑니다.` : ''}` };
  }

  const row = (source, status, value, extra) => {
    const r = Object.assign({ source, status, value }, extra || {});
    r.sid = r.sid || SID[source] || (r.engine && ENGINE_SID[r.engine]) || null;
    return r;
  };

  function exploitationRows(cve) {
    const id = cve.id;
    const ssvc = cve.ssvc_exploitation || null;
    return [
      cve.is_kev
        ? row('CISA KEV', 'hit', '등재', { kind: 'listing', url: URL.kev, basis: 'CVE ID',
                                           detail: cve.kev_due_date ? `미 연방기관 기한 ${cve.kev_due_date}` : '' })
        : row('CISA KEV', 'miss', '미등재', { kind: 'listing', url: URL.kev, basis: 'CVE ID' }),
      cve.is_vulncheck_kev
        ? row('VulnCheck KEV', 'hit', '등재', { kind: 'listing', url: URL.vulncheck, basis: 'CVE ID' })
        : row('VulnCheck KEV', 'miss', '미등재', { kind: 'listing', url: URL.vulncheck, basis: 'CVE ID' }),
      ssvc === 'active'
        ? row('CISA SSVC', 'hit', ssvcExploitationLabel('active'), { kind: 'assessment', url: URL.cveRecord(id), basis: 'CVE ID' })
        : ssvc
          ? row('CISA SSVC', 'miss', ssvcExploitationLabel(ssvc), { kind: 'assessment', url: URL.cveRecord(id), basis: 'CVE ID' })
          : row('CISA SSVC', 'unknown', '판정 없음', { kind: 'assessment', basis: 'CVE ID' }),
    ];
  }

  function weaponizationRows(cve) {
    const rows = [];
    rows.push(cve.has_public_exploit
      ? row('Exploit-DB', 'hit', '항목 있음', { kind: 'artifact', url: cve._exploit_db_url || URL.exploitdb,
                                                 basis: 'CVE ID', detail: '원문은 싣지 않고 링크만 둡니다.' })
      : row('Exploit-DB', 'miss', '항목 없음', { kind: 'artifact', basis: 'CVE ID' }));
    const mods = (cve.metasploit_modules || []).filter(Boolean);
    rows.push(cve.has_metasploit_module
      ? row('Metasploit', 'hit', mods.length ? `모듈 ${mods.length}개` : '모듈 있음',
            { kind: 'artifact', url: URL.metasploit, basis: 'CVE ID', items: mods })
      : row('Metasploit', 'miss', '모듈 없음', { kind: 'artifact', basis: 'CVE ID' }));
    const pocs = [...new Set((cve.poc_urls || []).filter(Boolean))];
    const pocTotal = Math.max(Number(cve.poc_count) || 0, pocs.length);
    rows.push(cve.has_poc
      ? row('PoC-in-GitHub', 'hit', pocTotal ? `공개 저장소 ${pocTotal}개` : '공개 PoC 있음',
            { kind: 'artifact', url: URL.poc, basis: 'CVE ID', links: pocs,
              detail: `${pocTotal > pocs.length ? `링크는 앞 ${pocs.length}개만 싣습니다. ` : ''}PoC가 공개됐다는 뜻이며 실제 공격이 있었다는 뜻은 아닙니다.` })
      : row('PoC-in-GitHub', 'miss', '없음', { kind: 'artifact', basis: 'CVE ID' }));
    if (cve.ssvc_exploitation === 'poc') {
      rows.push(row('CISA SSVC', 'info', ssvcExploitationLabel('poc'), { kind: 'assessment', url: URL.cveRecord(cve.id),
        basis: 'CVE ID', detail: 'CISA는 공개 PoC나 잘 알려진 공격 방법이 있다고 판정했습니다. 개별 익스플로잇 링크는 아닙니다.' }));
    }
    return rows;
  }

  function automationRows(cve) {
    const a = cve.ssvc_automatable || null;
    const rows = [a === 'yes'
      ? row('CISA SSVC', 'hit', '자동화 가능(yes)', { kind: 'assessment', url: URL.cveRecord(cve.id), basis: 'CVE ID',
                                                       detail: '정찰부터 공격까지 자동화할 수 있어 대량 스캔 대상이 되기 쉽습니다.' })
      : a
        ? row('CISA SSVC', 'miss', a === 'no' ? '자동화 어려움(no)' : `자동화 판정 ${a}`, { kind: 'assessment', url: URL.cveRecord(cve.id), basis: 'CVE ID' })
        : row('CISA SSVC', 'unknown', '판정 없음', { kind: 'assessment', basis: 'CVE ID' })];
    if (cve.ssvc_technical_impact) {
      rows.push(row('CISA SSVC', 'info', cve.ssvc_technical_impact === 'total' ? '완전 장악(total)' : cve.ssvc_technical_impact === 'partial' ? '일부 영향(partial)' : `기술적 영향 ${cve.ssvc_technical_impact}`, {
        kind: 'assessment', url: URL.cveRecord(cve.id), basis: 'CVE ID',
        detail: cve.ssvc_technical_impact === 'total' ? '공격에 성공하면 시스템 전체를 제어할 수 있습니다.' : '영향이 일부에 그칩니다.' }));
    }
    return rows;
  }

  function ransomwareRows(cve) {
    if (cve.is_kev_ransomware) {
      return [row('CISA KEV', 'hit', '랜섬웨어 캠페인 사용 확인(Known)', { kind: 'listing', url: URL.kev, basis: 'CVE ID' })];
    }
    return [row('CISA KEV', 'unknown', cve.is_kev ? '랜섬웨어 캠페인 사용 미확인(Unknown)' : 'KEV 미등재',
                { kind: 'listing', url: URL.kev, basis: 'CVE ID' })];
  }

  const asList = v => (Array.isArray(v) ? v.filter(r => r && typeof r === 'object') : (v && typeof v === 'object' ? [v] : []));

  const ruleRemoved = r => !!r && r.engine === 'splunk' && String(r.url || '').includes('/removed/detections/');

  function ruleInfo(cve, engine) {
    const rules = cve.rules || {};
    if (NETWORK.has(engine)) {
      return (rules.network || []).filter(r => (r.engine || 'network') === engine || (r.also || []).includes(engine));
    }
    return asList(rules[engine]);
  }

  function sourceFor(rule, engine) {
    const r = rule || {};
    const s = String(r.source || '');
    if (!r.engine || r.engine === engine) return s;
    const from = engineInfo(r.engine).label;
    return s.startsWith(from) ? engineInfo(engine).label + s.slice(from.length) : s;
  }

  function ruleLabel(rule) {
    const r = rule || {};
    const labels = [r.engine, ...(Array.isArray(r.also) ? r.also : [])].filter(Boolean).map(e => engineInfo(e).label);
    if (labels.length > 1 && labels.every(l => l.startsWith('Suricata '))) {
      return 'Suricata ' + labels.map(l => l.slice('Suricata '.length)).sort().join(' · ');
    }
    return [...new Set(labels)].join(' · ') || engineInfo(r.engine).label;
  }

  function detectionRows(cve) {
    const engines = detectionEngines(cve);
    const ordered = engines.slice().sort((a, b) =>
      (ENGINE_ORDER.indexOf(a) + 1 || 99) - (ENGINE_ORDER.indexOf(b) + 1 || 99));
    const rows = [];
    for (const engine of ordered) {
      const info = engineInfo(engine);
      const bySource = new Map();
      for (const r of ruleInfo(cve, engine)) {
        const sid = ruleSource(Object.assign({}, r, { engine }));
        if (!bySource.has(sid)) bySource.set(sid, []);
        bySource.get(sid).push(r);
      }
      if (!bySource.size) bySource.set(ENGINE_SID[engine] || null, []);
      for (const [sid, found] of bySource) {
        const first = found[0] || {};
        const terms = ruleTerms(Object.assign({}, first, { engine }));
        const link = ruleLink(Object.assign({}, first, { engine }), cve);
        const url = link ? link.url : '';
        const gone = found.filter(r => ruleRemoved(Object.assign({}, r, { engine }))).length;
        rows.push(row(info.label, 'hit', info.kind === 'check' ? '점검 템플릿' : found.length > 1 ? `룰 ${found.length}개` : '룰',
                      { kind: info.kind, engine, url, basis: 'CVE ID', sid: sid || undefined, source_name: sourceFor(first, engine) || info.source,
                        license: terms.license, author: first.author || '', count: found.length || 1, removed: gone || undefined,
                        detail: info.kind === 'check'
                          ? '대상에 요청을 보내 취약 여부를 확인하는 템플릿입니다. 탐지 룰이 아니며 공격에도 쓰일 수 있습니다.'
                          : gone ? `${gone === found.length ? '' : `${found.length}개 중 `}${gone}개는 Splunk가 ESCU에서 뺀 룰이라 참고용입니다.` : '' }));
      }
    }
    if (!rows.length) {
      rows.push(cve.has_official_rules
        ? row('공개 룰 저장소', 'unknown', '어떤 룰인지 기록 없음', { kind: 'detect', basis: 'CVE ID',
            detail: '룰이 있다고만 기록돼 있고 엔진과 룰 내용이 남아 있지 않습니다. nuclei 점검 템플릿일 수도 있어 탐지 룰로 세지 않습니다.' })
        : row('공개 룰 저장소', 'miss', '찾은 탐지 룰 없음',
              { kind: 'detect', basis: 'CVE ID', detail: '탐지 룰 엔진 9종과 nuclei 점검 템플릿에서 찾아봤습니다.' }));
    }
    return rows;
  }

  function fixedVersions(pkgMap) {
    const out = [];
    for (const [pkg, ecoMap] of Object.entries(pkgMap || {})) {
      for (const [eco, fixes] of Object.entries(ecoMap || {})) {
        const f = (fixes || []).filter(Boolean);
        if (f.length) out.push({ package: pkg, ecosystem: eco, versions: f });
      }
    }
    return out;
  }

  function remediationRows(cve, pkgMap) {
    const rows = [];
    const state = patchState(pkgMap);
    const fixed = fixedVersions(pkgMap);
    if (state === 'yes') {
      rows.push(row('OSV', 'hit', `수정 버전 ${fixed.length}건`, { kind: 'record', url: URL.osv(cve.id), basis: 'CVE ID·별칭',
        fixed, packages: Object.keys(pkgMap || {}) }));
    } else if (state === 'no') {
      rows.push(row('OSV', 'miss', '수정 버전 기록 없음', { kind: 'record', url: URL.osv(cve.id), basis: 'CVE ID·별칭',
        packages: Object.keys(pkgMap || {}), detail: 'OSV에 영향 패키지는 있지만 수정 버전이 기록되지 않았습니다.' }));
    } else {
      rows.push(row('OSV', 'unknown', 'OSV 기록 없음', { kind: 'record', basis: 'CVE ID·별칭',
        detail: 'OSV가 다루지 않는 제품이거나 아직 수집 전입니다. 패치가 없다는 뜻은 아닙니다.' }));
    }
    if (cve.is_kev && cve.kev_due_date) {
      rows.push(row('CISA KEV', 'info', `미 연방기관 기한 ${cve.kev_due_date}`, { kind: 'listing', url: URL.kev, basis: 'CVE ID',
        detail: 'CISA가 미국 연방 민간기관에 정한 패치 · 완화 기한입니다. 다른 기관 · 기업의 의무 기한은 아닙니다.' }));
    }
    return rows;
  }

  function lifecycleRows(lc, products, today) {
    const rows = [];
    for (const e of (lc && lc.entries) || []) {
      const meta = (products || {})[e.slug] || {};
      const status = LC.statusOf(e.rel, meta, today);
      rows.push(row(meta.label || e.slug, status === 'EOL' ? 'hit' : status === 'UNKNOWN' ? 'unknown' : 'miss', status, {
        sid: 'endoflife', kind: 'mapping', slug: e.slug, cycle: e.rel.cycle, rel: e.rel, vendor: meta.vendor || '',
        eol_date: e.rel.eol_date || null, via: e.via, key: e.key, basis: e.basis || null,
        url: meta.source_url || URL.endoflife, original_url: meta.original_source_url || '',
        fetched_at: e.rel.fetched_at || meta.fetched_at || null,
        match: e.via === 'override' ? 'explicit' : 'automatic' }));
    }
    return rows;
  }

  function derive(cve, deps) {
    const d = deps || {};
    const affected = d.affected || cve.affected || [];
    const base = signals(cve, Object.assign({}, d, { affectedCount: affected.length }));
    const s = base.states;
    const f = scoreFacts(cve);
    const group = (code, rows, extra) => Object.assign({ state: s[code], rows }, extra || {});
    return {
      id: cve.id,
      states: s,
      correlations: correlationsOf(s),
      reasons: reasonsOf(cve, s, base.lifecycle),
      scores: {
        cvss: { value: f.cvss, version: cve.cvss_version || null, severity: cve.severity || 'None',
                vector: cve.cvss_vector && cve.cvss_vector !== 'N/A' ? cve.cvss_vector : null,
                alt: cve.cvss_alt || {}, sources: [{ name: 'CVE 레코드', url: URL.cveRecord(cve.id) },
                                                    { name: 'NVD', url: URL.nvd(cve.id) }] },
        epss: { value: f.epss, percentile: f.percentile, high: s.HIGH_EPSS, source: { name: 'FIRST EPSS', url: URL.epss(cve.id) } },
      },
      exploitation: group('EXPLOITATION_CONFIRMED', exploitationRows(cve), { kev: s.CISA_KEV }),
      weaponization: group('PUBLIC_EXPLOIT', weaponizationRows(cve)),
      automation: group('AUTOMATABLE', automationRows(cve)),
      ransomware: group('RANSOMWARE', ransomwareRows(cve)),
      detection: group('PUBLIC_DETECTION', detectionRows(cve)),
      remediation: group('PATCH_AVAILABLE', remediationRows(cve, d.packages), { fixed: fixedVersions(d.packages) }),
      lifecycle: group('EOL_AFFECTED', lifecycleRows(d.lifecycle, d.products, d.today), {
        counts: base.lifecycle.counts, unresolved: (d.lifecycle && d.lifecycle.unresolved) || [],
        partial: (d.lifecycle && d.lifecycle.partial) || [],
        untracked: d.lifecycle ? d.lifecycle.untracked : affected.length }),
      discovery: cve.ai_discovered
        ? { program: cve.ai_program || '', detail: cve.ai_detail || '', url: cve.ai_url || '' } : null,
      record: { published: cve.published || '', updated: cve.updated || '', date: cve.date || '' },
    };
  }


  function stateQuery(states, value, want) {
    const code = SIGNAL_BY_KEY[String(value || '').toLowerCase()];
    return !!code && states[code] === want;
  }

  function correlationQuery(correlations, value) {
    const code = String(value || '').toUpperCase().replace(/-/g, '_');
    return !!CORRELATION[code] && correlations.includes(code);
  }

  function parseRelease(value) {
    const m = /^([a-z0-9][a-z0-9.+-]*)\/(.+)$/.exec(String(value || '').toLowerCase());
    return m ? { slug: m[1], cycle: m[2] } : null;
  }


  function emptyCounts() {
    const out = {};
    for (const sgl of SIGNALS) out[sgl.code] = { yes: 0, no: 0, unknown: 0 };
    return out;
  }

  const MATRIX = ['CISA_KEV', 'PUBLIC_EXPLOIT', 'AUTOMATABLE', 'RANSOMWARE', 'EOL_AFFECTED', 'CRITICAL_CVSS',
                  'HIGH_EPSS', 'PATCH_AVAILABLE', 'PUBLIC_DETECTION'];

  function yesQuery(code) {
    if (code === 'CRITICAL_CVSS') return 'cvss:>=9';
    if (code === 'EOL_AFFECTED') return 'lifecycle:eol';
    return `has:${SIGNAL[code].key}`;
  }

  function trendDays(endIso, n) {
    const end = new Date(endIso);
    if (isNaN(end)) return [];
    const base = Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate());
    return Array.from({ length: n || 30 }, (_, i) => new Date(base - ((n || 30) - 1 - i) * 864e5).toISOString().slice(0, 10));
  }

  const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'None'];

  function aggregate(items, opts) {
    const o = opts || {};
    const sourcesOut = Object.fromEntries(SOURCE_FLAGS.map(k => [k, 0]));
    const conflictsOut = Object.fromEntries(CONFLICTS.map(c => [c.code, 0]));
    const cooccur = {};
    for (let i = 0; i < MATRIX.length; i++) for (let j = i + 1; j < MATRIX.length; j++) cooccur[`${MATRIX[i]}|${MATRIX[j]}`] = 0;
    const dayIndex = new Map((o.days || []).map((d, i) => [d, i]));
    const daily = (o.days || []).map(date => Object.assign({ date }, Object.fromEntries(SEVERITIES.map(s => [s, 0]))));
    const signalsOut = emptyCounts();
    const corr = Object.fromEntries(CORRELATIONS.map(c => [c.code, 0]));
    const scope = Object.fromEntries(CORRELATIONS.map(c => [c.code, 0]));
    const releases = {};
    const products = {};
    const lifecycle = { mapped: 0, cycle_level: 0, product_only: 0 };
    const tally = (bucket, key, st) => {
      const r = bucket[key] || (bucket[key] = { cves: 0, kev: 0, exploited: 0, exploit: 0, detection: 0, patch: 0, critical: 0 });
      r.cves++;
      if (st.CISA_KEV === 'yes') r.kev++;
      if (st.EXPLOITATION_CONFIRMED === 'yes') r.exploited++;
      if (st.PUBLIC_EXPLOIT === 'yes') r.exploit++;
      if (st.PUBLIC_DETECTION === 'yes') r.detection++;
      if (st.PATCH_AVAILABLE === 'yes') r.patch++;
      if (st.CRITICAL_CVSS === 'yes') r.critical++;
    };
    for (const it of items) {
      for (const [code, st] of Object.entries(it.states)) signalsOut[code][st]++;
      for (const c of it.correlations) corr[c]++;
      for (const c of CORRELATIONS) {
        const [first, second] = c.parts;
        if (it.states[first] === 'yes' && it.states[second.replace('!', '')] !== 'unknown') scope[c.code]++;
      }
      if (it.releases && it.releases.length) lifecycle.cycle_level++;
      else if (it.productOnly) lifecycle.product_only++;
      for (const key of it.releases || []) tally(releases, key, it.states);
      for (const slug of new Set((it.releases || []).map(k => k.split('|')[0]))) tally(products, slug, it.states);
      if (it.flags) for (const k of SOURCE_FLAGS) if (it.flags[k]) sourcesOut[k]++;
      for (const c of it.conflicts || []) conflictsOut[c]++;
      const yes = MATRIX.filter(c => it.states[c] === 'yes');
      for (let i = 0; i < yes.length; i++) for (let j = i + 1; j < yes.length; j++) cooccur[`${yes[i]}|${yes[j]}`]++;
      const di = dayIndex.get(String(it.published || '').slice(0, 10));
      if (di !== undefined) daily[di][SEVERITIES.includes(it.severity) ? it.severity : 'None']++;
    }
    lifecycle.mapped = lifecycle.cycle_level + lifecycle.product_only;
    return { total: items.length, signals: signalsOut, correlations: corr, correlation_scope: scope,
             releases, products, lifecycle, sources: sourcesOut, conflicts: conflictsOut, cooccur, daily };
  }

  const RECENT_SIGNALS = ['CISA_KEV', 'EXPLOITATION_CONFIRMED', 'PUBLIC_EXPLOIT', 'AUTOMATABLE', 'RANSOMWARE',
                          'EOL_AFFECTED'];
  function recentOf(cves, contextOf, n) {
    const at = c => { const t = Date.parse(c.date || ''); return isNaN(t) ? -Infinity : t; };
    const pub = c => String(c.published || '');
    return cves.filter(c => /^\d{4}-\d{2}-\d{2}$/.test(pub(c)))
      .sort((a, b) => (pub(a) < pub(b) ? 1 : pub(a) > pub(b) ? -1 : 0) || at(b) - at(a)
                      || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .slice(0, n || 8)
      .map(c => {
        const x = contextOf(c) || { states: {}, correlations: [] };
        return { id: c.id, title: c.title || '', severity: c.severity || 'None', cvss: Number(c.cvss) || 0,
                 published: pub(c), date: c.date, correlations: x.correlations.slice(),
                 signals: RECENT_SIGNALS.filter(k => x.states[k] === 'yes') };
      });
  }

  function aggregateItem(cve, ctx, lc) {
    return {
      id: cve.id, states: ctx.states, correlations: ctx.correlations,
      releases: lc ? lc.entries.map(e => `${e.slug}|${e.rel.cycle}`) : [],
      productOnly: !!lc && !lc.entries.length && lc.unresolved.length > 0,
      flags: sourceFlags(cve), conflicts: conflictsOf(cve),
      published: cve.published || '', severity: cve.severity || 'None',
    };
  }


  const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
  const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

  function qualityChecks(cves, deps) {
    const d = deps || {};
    const checks = [];
    const add = (id, label, bad, note, level) => checks.push({
      id, label, status: bad.length ? (level || 'warn') : 'ok', count: bad.length, examples: bad.slice(0, 5),
      note: note || '' });
    const ids = cves.map(c => c && c.id);
    add('cve_id_invalid', 'CVE ID 형식 오류', ids.filter(i => !CVE_ID.test(String(i || ''))));
    const seen = new Set(), dup = new Set();
    for (const i of ids) { if (seen.has(i)) dup.add(i); seen.add(i); }
    add('cve_duplicate', '중복 CVE', [...dup]);
    add('cvss_missing', 'CVSS 점수 없음 (미확인으로 표시)', cves.filter(c => !(Number(c.cvss) > 0)).map(c => c.id),
        '0점이 아니라 점수 없음으로 다룹니다', 'info');
    add('epss_missing', 'EPSS 미채점 (미확인으로 표시)',
        cves.filter(c => !(Number(c.epss) > 0) && !(Number(c.epss_percentile) > 0)).map(c => c.id),
        '0%가 아니라 채점 전으로 다룹니다', 'info');
    add('ssvc_missing', 'CISA SSVC 판정 없음 (미확인으로 표시)',
        cves.filter(c => !c.ssvc_exploitation && !c.ssvc_automatable).map(c => c.id), '', 'info');
    add('kev_ransom_without_kev', 'KEV 미등재인데 랜섬웨어 표시', cves.filter(c => c.is_kev_ransomware && !c.is_kev).map(c => c.id));
    add('kev_due_without_kev', 'KEV 미등재인데 조치 기한 있음', cves.filter(c => c.kev_due_date && !c.is_kev).map(c => c.id));
    add('kev_without_due', 'KEV 등재인데 조치 기한 없음', cves.filter(c => c.is_kev && !c.kev_due_date).map(c => c.id));
    add('edb_flag_without_url', 'Exploit-DB 표시가 있는데 링크 없음',
        cves.filter(c => c.has_public_exploit && !c._exploit_db_url).map(c => c.id));
    add('poc_flag_without_url', 'PoC 표시가 있는데 링크 없음', cves.filter(c => c.has_poc && !(c.poc_urls || []).length).map(c => c.id));
    add('poc_duplicate_url', 'PoC 링크 중복', cves.filter(c => {
      const u = (c.poc_urls || []).filter(Boolean);
      return new Set(u.map(x => x.toLowerCase().replace(/\/+$/, ''))).size !== u.length;
    }).map(c => c.id));
    add('msf_flag_without_module', 'Metasploit 표시가 있는데 모듈명 없음',
        cves.filter(c => c.has_metasploit_module && !(c.metasploit_modules || []).length).map(c => c.id));
    add('reference_duplicate', '참고 링크 중복', cves.filter(c => {
      const u = (c.references || []).filter(Boolean);
      return new Set(u).size !== u.length;
    }).map(c => c.id));
    const num = v => (v === null || v === undefined || v === '' ? null : Number(v));
    add('cvss_out_of_range', 'CVSS가 0–10 밖', cves.filter(c => {
      const vals = [num(c.cvss), ...Object.values(c.cvss_alt || {}).map(num)].filter(v => v !== null);
      return vals.some(v => !(v >= 0 && v <= 10));
    }).map(c => c.id));
    add('epss_out_of_range', 'EPSS 확률·백분위가 0–1 밖', cves.filter(c =>
      [num(c.epss), num(c.epss_percentile)].some(v => v !== null && !(v >= 0 && v <= 1))).map(c => c.id));
    add('cwe_invalid', 'CWE 형식 오류 (CWE-숫자 아님)', cves.filter(c =>
      (c.cwe || []).some(w => !/^CWE-\d{1,4}$/.test(String(w)))).map(c => c.id));
    const badUrl = u => !/^https?:\/\/[^\s/$.?#][^\s]*$/i.test(String(u || ''));
    add('url_invalid', '링크 형식 오류 (공백 포함 · http/https 아님)', cves.filter(c => {
      const urls = [...(c.references || []), ...(c.poc_urls || []), c._exploit_db_url, c._nuclei_url, c.ai_url]
        .filter(u => u !== undefined && u !== null && u !== '');
      for (const v of Object.values(c.rules || {})) for (const r of Array.isArray(v) ? v : [v]) if (r && r.url) urls.push(r.url);
      return urls.some(badUrl);
    }).map(c => c.id), '공백처럼 인코딩되지 않은 문자가 있음. 브라우저는 대개 열지만 형식상 오류 (실측: YARA 룰 메타의 source_url)');
    add('rule_engine_unmapped', '출처가 연결되지 않은 룰 엔진', [...new Set(cves.flatMap(c => (c.rule_engines || [])
      .filter(e => !ENGINE_SID[e]).map(e => `${c.id}:${e}`)))]);
    const ev = d.evidence;
    if (ev && ev.schema === 1) {
      const has = (k, id) => !!(ev[k] || {})[id];
      if ((ev.sources || {})['cisa-kev']) {
        add('kev_flag_without_evidence', 'KEV 등재인데 출처 파일에 항목 없음', cves.filter(c => c.is_kev && !has('kev', c.id)).map(c => c.id),
            '수집 시점이 달라 생길 수 있고 다음 수집 때 맞춰집니다');
      }
      if ((ev.sources || {})['exploit-db']) {
        add('edb_flag_without_evidence', 'Exploit-DB 표시인데 출처 파일에 항목 없음',
            cves.filter(c => c.has_public_exploit && !has('edb', c.id)).map(c => c.id), '수집 시점이 달라 생길 수 있습니다');
      }
      if ((ev.sources || {}).metasploit) {
        add('msf_flag_without_evidence', 'Metasploit 표시인데 출처 파일에 모듈 없음',
            cves.filter(c => c.has_metasploit_module && !has('msf', c.id)).map(c => c.id), '수집 시점이 달라 생길 수 있습니다');
      }
    }
    const lc = d.lifecycle;
    if (lc && Array.isArray(lc.releases)) {
      const dateFields = ['release_date', 'support_end', 'security_support_end', 'extended_support_end', 'eol_date',
                          'latest_release_date'];
      add('lifecycle_bad_date', '수명주기 날짜 형식 오류', lc.releases.filter(r =>
        dateFields.some(k => r[k] != null && !(ISO_DATE.test(String(r[k])) && !isNaN(Date.parse(`${r[k]}T00:00:00Z`)))))
        .map(r => `${r.product_slug}|${r.cycle}`));
      add('lifecycle_bad_cycle', '수명주기 사이클 이름 오류', lc.releases.filter(r =>
        !r.cycle || !/^[a-z0-9][a-z0-9.+-]*$/i.test(String(r.cycle))).map(r => `${r.product_slug}|${r.cycle}`));
      const known = new Set(LC.STATUSES);
      add('lifecycle_bad_status', '수명주기 상태값 오류', lc.releases.filter(r => !known.has(r.lifecycle_status))
        .map(r => `${r.product_slug}|${r.cycle}`));
      const keys = new Set(), dupRel = new Set();
      for (const r of lc.releases) {
        const k = `${r.product_slug}|${r.cycle}`;
        if (keys.has(k)) dupRel.add(k);
        keys.add(k);
      }
      add('lifecycle_duplicate_release', '수명주기 릴리스 중복', [...dupRel]);
      add('lifecycle_unavailable', 'endoflife.date에 없는 추적 제품 (UNKNOWN으로 표시)',
          (lc.unavailable || []).map(u => u.slug), '데이터를 만들지 않습니다. 오류가 아니라 범위를 알려 주는 항목입니다', 'info');
    }
    if (d.kevCatalog) {
      const tracked = new Map(cves.map(c => [c.id, c]));
      add('kev_catalog_not_flagged', 'KEV 카탈로그에 있는데 추적 데이터는 KEV 아님',
          [...d.kevCatalog].filter(id => tracked.has(id) && !tracked.get(id).is_kev));
      add('kev_flag_not_in_catalog', '추적 데이터는 KEV인데 카탈로그에 없음',
          cves.filter(c => c.is_kev && !d.kevCatalog.has(c.id)).map(c => c.id));
    }
    return checks;
  }


  function hashString(text) {
    let h = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, '0');
  }

  function fingerprint(files) {
    const f = files || {};
    const pk = (f.packages && f.packages.packages) || null;
    let pkgEntries = 0;
    if (pk) for (const m of Object.values(pk)) pkgEntries += Object.keys(m || {}).length;
    return {
      cves: f.stats ? `${f.stats.generated_at || ''}|${(f.stats.cve && f.stats.cve.total) || 0}` : null,
      products: f.products ? String(f.products.generated_at || '') : null,
      packages: pk ? `${Object.keys(pk).length}|${pkgEntries}` : null,
      lifecycle: f.lifecycle ? `${f.lifecycle.generated_at || ''}|${(f.lifecycle.releases || []).length}` : null,
      aliases: f.aliases ? hashString(JSON.stringify(f.aliases)) : null,
    };
  }

  function sameFingerprint(a, b) {
    if (!a || !b) return false;
    return ['cves', 'products', 'packages', 'lifecycle', 'aliases'].every(k => (a[k] || null) === (b[k] || null));
  }


  const DETAIL_ONLY = ['analysis', 'rules', 'references', 'poc_urls', 'metasploit_modules', '_nuclei_url', '_exploit_db_url',
                       'cvss_vector', 'ai_detail', 'ai_url', 'triggers', 'alerted', 'updated', 'nuclei_severity'];
  const DETAIL_SHARDS = 512;

  function detailShardOf(id) {
    return parseInt(hashString(String(id || '').toUpperCase()), 16) % DETAIL_SHARDS;
  }

  function detailShardFile(n) {
    return `detail/${String(n).padStart(3, '0')}.json`;
  }

  const SINGLE_RULE_KEYS = ['sigma', 'splunk', 'yara', 'crowdsec_appsec', 'crowdsec_scenario', 'sentinel', 'secops', 'elastic'];

  function ruleSourcesOf(cve) {
    const r = (cve && cve.rules) || {};
    const seen = new Set();
    for (const k of SINGLE_RULE_KEYS) {
      for (const one of asList(r[k])) {
        const s = ruleSource(Object.assign({ engine: k }, one));
        if (s) seen.add(s);
      }
    }
    for (const n of r.network || []) {
      const s = ruleSource(n);
      if (s) seen.add(s);
    }
    return [...seen];
  }

  function listRowOf(cve) {
    const out = {};
    for (const [k, v] of Object.entries(cve || {})) if (!DETAIL_ONLY.includes(k)) out[k] = v;
    const sources = ruleSourcesOf(cve);
    if (sources.length) out.rule_sources = sources;
    return out;
  }

  return {
    EPSS_P_HIGH, EPSS_SCORE_HIGH, CVSS_CRITICAL, URL, ENGINES, ENGINE_ORDER, RULE_FAMILIES, SINGLE_RULE_KEYS, engineInfo, RULE_LICENSE,
    ruleSource, ruleTerms, ruleLabel, asList, ruleRemoved,
    ET_FILES, ruleSid, ruleLink,
    SIGNALS, SIGNAL, SIGNAL_BY_KEY, CORRELATIONS, CORRELATION, REASON, SID, ENGINE_SID,
    scoreFacts, epssHigh, patchState, hasFix, fixedVersions, detectionEngines, ruleEngines, ruleFamilies, hasCheckTemplate,
    lifecycleFacts,
    signals, correlationsOf, reasonsOf, derive,
    SOURCE_FLAGS, sourceFlags, CONFLICTS, CONFLICT, conflictsOf, conflictQuery, sevBand,
    stateQuery, correlationQuery, parseRelease,
    MATRIX, yesQuery, trendDays, SEVERITIES, aggregate, aggregateItem, RECENT_SIGNALS, recentOf,
    qualityChecks, hashString, fingerprint, sameFingerprint, ssvcExploitationLabel,
    DETAIL_ONLY, DETAIL_SHARDS, detailShardOf, detailShardFile, ruleSourcesOf, listRowOf,
  };
});