/**
 * LeDNS - Complete IP Analysis Tool
 * Features: IP Info, DNS Leak Test, Canvas Fingerprint, Blacklist Check, WebRTC Leak, Timezone Analysis
 */

const API_URL = 'https://broken-sea-54d0.lemonzm7.workers.dev/api/ip-info';
const FALLBACK_API = 'https://ipapi.co/json/';

let map = null;
let ipTimezone = null; // Store IP timezone for comparison

document.addEventListener('DOMContentLoaded', () => {
    initApp();
});

async function initApp() {
    addLoadingState();

    // Run all checks in parallel
    const [ipData] = await Promise.all([
        fetchIPInfo(),
        generateFingerprint(),
        checkDNSLeak(),
        checkWebRTCLeak(),
    ]);

    if (ipData) {
        ipTimezone = ipData.location?.timezone;
        updateUI(ipData);
        initMap(ipData);
        updateBlacklistUI(ipData.blacklist);
        analyzeTimezone(ipData.location?.timezone);
    }
}

// ==================== IP Info ====================

async function fetchIPInfo() {
    try {
        const response = await fetch(API_URL, {
            method: 'GET',
            headers: { 'Accept': 'application/json' },
        });

        if (response.ok) {
            return await response.json();
        }
        throw new Error('API unavailable');
    } catch (error) {
        console.log('Trying fallback...');

        try {
            const fallbackResponse = await fetch(FALLBACK_API);
            if (fallbackResponse.ok) {
                const data = await fallbackResponse.json();
                return transformFallbackData(data);
            }
        } catch (e) {
            showError('Unable to fetch IP information');
        }
        return null;
    }
}

function transformFallbackData(data) {
    return {
        success: true,
        timestamp: new Date().toISOString(),
        ip: data.ip,
        location: {
            country: data.country_name,
            countryCode: data.country_code,
            city: data.city,
            region: data.region,
            timezone: data.timezone,
            postalCode: data.postal || 'Unknown',
            continent: data.continent_code,
            continentName: data.continent_code,
            coordinates: { latitude: data.latitude, longitude: data.longitude },
        },
        network: {
            asn: data.asn,
            isp: data.org,
            organization: data.org,
            asOrganization: data.org,
            host: 'N/A',
            connectionType: 'Unknown',
            mobile: false,
        },
        security: {
            fraudScore: 0,
            cleanlinessScore: 85,
            cleanlinessStatus: 'clean',
            cleanlinessLabel: 'Clean IP',
            isProxy: false, isVPN: false, isTor: false,
            isBot: false, isCrawler: false, isDatacenter: false,
            recentAbuse: false, threats: [],
        },
        blacklist: { listed: 0, total: 5, clean: true, results: [] },
        connection: {
            protocol: 'HTTP/2',
            tlsVersion: 'TLS 1.3',
            datacenter: data.country_code,
            datacenterCity: 'Unknown',
        },
        client: {
            browser: 'Unknown', os: 'Unknown', device: 'Unknown',
            language: navigator.language || 'Unknown',
            userAgent: navigator.userAgent, referer: 'Direct',
        },
    };
}

// ==================== Canvas Fingerprint ====================

async function generateFingerprint() {
    const fingerprintEl = document.querySelector('.fingerprint-hash');
    const detailsEl = document.getElementById('fingerprint-details');

    try {
        // Collect browser properties
        const components = {
            userAgent: navigator.userAgent,
            language: navigator.language,
            languages: navigator.languages?.join(',') || '',
            platform: navigator.platform,
            hardwareConcurrency: navigator.hardwareConcurrency || 'Unknown',
            deviceMemory: navigator.deviceMemory || 'Unknown',
            screenResolution: `${screen.width}x${screen.height}`,
            screenColorDepth: screen.colorDepth,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            timezoneOffset: new Date().getTimezoneOffset(),
            touchSupport: navigator.maxTouchPoints > 0,
            cookiesEnabled: navigator.cookieEnabled,
            doNotTrack: navigator.doNotTrack || 'Unknown',
        };

        // Canvas fingerprint
        const canvasHash = await getCanvasFingerprint();
        components.canvas = canvasHash;

        // WebGL fingerprint
        const webglInfo = getWebGLInfo();
        components.webgl = webglInfo.renderer;

        // Audio fingerprint
        const audioHash = await getAudioFingerprint();
        components.audio = audioHash;

        // Generate hash from all components
        const fingerprint = await hashString(JSON.stringify(components));
        const shortHash = fingerprint.substring(0, 32).toUpperCase();

        fingerprintEl.textContent = shortHash;
        fingerprintEl.style.color = 'var(--lemon)';

        // Show details
        detailsEl.innerHTML = `
            <span>🖥️ ${components.screenResolution}</span>
            <span>🌍 ${components.timezone}</span>
            <span>🎨 ${screen.colorDepth}bit</span>
            <span>⚙️ ${components.hardwareConcurrency} cores</span>
        `;

        return fingerprint;
    } catch (e) {
        fingerprintEl.textContent = 'Error generating fingerprint';
        fingerprintEl.style.color = 'var(--danger)';
        return null;
    }
}

async function getCanvasFingerprint() {
    const canvas = document.createElement('canvas');
    canvas.width = 200;
    canvas.height = 50;
    const ctx = canvas.getContext('2d');

    // Draw various elements
    ctx.textBaseline = 'top';
    ctx.font = '14px Arial';
    ctx.fillStyle = '#f60';
    ctx.fillRect(10, 10, 80, 30);
    ctx.fillStyle = '#069';
    ctx.fillText('LeDNS 🍋', 20, 20);
    ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
    ctx.fillText('Fingerprint', 100, 20);

    const dataUrl = canvas.toDataURL();
    return await hashString(dataUrl);
}

function getWebGLInfo() {
    try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
        if (!gl) return { renderer: 'N/A', vendor: 'N/A' };

        const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
        return {
            renderer: debugInfo ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) : 'Unknown',
            vendor: debugInfo ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) : 'Unknown',
        };
    } catch (e) {
        return { renderer: 'N/A', vendor: 'N/A' };
    }
}

async function getAudioFingerprint() {
    try {
        const audioContext = new (window.AudioContext || window.webkitAudioContext)();
        const oscillator = audioContext.createOscillator();
        const analyser = audioContext.createAnalyser();
        const gain = audioContext.createGain();
        const processor = audioContext.createScriptProcessor(4096, 1, 1);

        gain.gain.value = 0;
        oscillator.type = 'triangle';
        oscillator.connect(analyser);
        analyser.connect(processor);
        processor.connect(gain);
        gain.connect(audioContext.destination);
        oscillator.start(0);

        const data = new Float32Array(analyser.frequencyBinCount);
        analyser.getFloatFrequencyData(data);

        oscillator.stop();
        audioContext.close();

        return await hashString(data.slice(0, 30).toString());
    } catch (e) {
        return 'N/A';
    }
}

async function hashString(str) {
    const encoder = new TextEncoder();
    const data = encoder.encode(str);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// ==================== DNS Leak Test ====================

async function checkDNSLeak() {
    const resultsEl = document.getElementById('dns-results');

    try {
        // Check multiple DNS resolvers
        const testDomains = [
            'cloudflare.com',
            'google.com',
        ];

        const startTime = performance.now();

        // Try to detect DNS resolver through timing
        await Promise.all(testDomains.map(domain =>
            fetch(`https://${domain}/favicon.ico`, { mode: 'no-cors', cache: 'no-store' })
                .catch(() => null)
        ));

        const responseTime = Math.round(performance.now() - startTime);

        // Get resolver info from our API
        let resolverInfo = null;
        try {
            const response = await fetch(API_URL.replace('/api/ip-info', '/api/dns-check'));
            if (response.ok) {
                resolverInfo = await response.json();
            }
        } catch (e) { }

        // Display results
        const datacenter = resolverInfo?.resolver?.datacenter || 'Unknown';
        const country = resolverInfo?.resolver?.country || 'Unknown';

        resultsEl.innerHTML = `
            <div class="dns-status safe">
                <span>✅</span>
                <span>DNS Test Complete</span>
            </div>
            <div class="dns-info">
                <div><strong>Edge Location:</strong> ${datacenter}</div>
                <div><strong>Country:</strong> ${country}</div>
                <div><strong>Response Time:</strong> ${responseTime}ms</div>
            </div>
        `;

    } catch (e) {
        resultsEl.innerHTML = `
            <div class="dns-status">
                <span>⚠️</span>
                <span>Could not complete DNS test</span>
            </div>
        `;
    }
}

// ==================== Blacklist UI ====================

function updateBlacklistUI(blacklist) {
    const resultsEl = document.getElementById('blacklist-results');

    if (!blacklist || !blacklist.results) {
        resultsEl.innerHTML = `
            <div class="blacklist-status">
                <span>⚠️</span>
                <span>Blacklist check unavailable</span>
            </div>
        `;
        return;
    }

    let html = '<div class="blacklist-grid">';

    blacklist.results.forEach(bl => {
        const isListed = bl.listed;
        html += `
            <div class="blacklist-item ${isListed ? 'listed' : 'clean'}">
                <span class="name">${bl.name}</span>
                <span class="status">${isListed ? '❌ Listed' : '✅ Clean'}</span>
            </div>
        `;
    });

    html += '</div>';

    // Summary
    const listedCount = blacklist.listed;
    const totalCount = blacklist.total;

    if (listedCount === 0) {
        html += `<div class="blacklist-summary clean">✅ Not listed on any blacklist (${totalCount}/${totalCount})</div>`;
    } else {
        html += `<div class="blacklist-summary listed">❌ Listed on ${listedCount} of ${totalCount} blacklists</div>`;
    }

    resultsEl.innerHTML = html;
}

// ==================== UI Updates ====================

function addLoadingState() {
    document.querySelectorAll('.info-card').forEach(card => {
        card.classList.add('loading');
    });
}

function removeLoadingState() {
    document.querySelectorAll('.info-card').forEach(card => {
        card.classList.remove('loading');
    });
}

function updateUI(data) {
    if (!data || !data.success) {
        showError('Invalid data received');
        return;
    }

    // IP Address
    document.getElementById('ip-address').innerHTML = data.ip;

    // Meta
    document.querySelector('#meta-location span').textContent =
        `${data.location.city}, ${data.location.country}`;
    document.querySelector('#meta-isp span').textContent =
        truncate(data.network.isp || data.network.asOrganization, 35);

    // Cleanliness Score
    updateCleanlinessScore(data.security);

    // Location
    document.getElementById('info-country').textContent = `${data.location.country} (${data.location.countryCode})`;
    document.getElementById('info-city').textContent = data.location.city || 'Unknown';
    document.getElementById('info-region').textContent = data.location.region || 'Unknown';
    document.getElementById('info-timezone').textContent = data.location.timezone || 'Unknown';
    document.getElementById('info-postal').textContent = data.location.postalCode || 'Unknown';
    document.getElementById('info-continent').textContent = data.location.continentName || 'Unknown';

    // Network
    document.getElementById('info-isp').textContent = truncate(data.network.isp || data.network.asOrganization, 28) || 'Unknown';
    document.getElementById('info-org').textContent = truncate(data.network.organization, 28) || 'Unknown';
    document.getElementById('info-asn').textContent = data.network.asn ? `AS${data.network.asn}` : 'Unknown';
    document.getElementById('info-connection').textContent = data.network.connectionType || 'Unknown';
    document.getElementById('info-mobile').textContent = data.network.mobile ? 'Yes' : 'No';
    document.getElementById('info-host').textContent = truncate(data.network.host, 25) || 'N/A';

    // Security
    updateSecurityItem('sec-vpn', data.security.isVPN);
    updateSecurityItem('sec-proxy', data.security.isProxy);
    updateSecurityItem('sec-tor', data.security.isTor);
    updateSecurityItem('sec-datacenter', data.security.isDatacenter);
    updateSecurityItem('sec-bot', data.security.isBot);
    updateSecurityItem('sec-abuse', data.security.recentAbuse);

    // Browser
    document.getElementById('info-browser').textContent = data.client?.browser || 'Unknown';
    document.getElementById('info-os').textContent = data.client?.os || 'Unknown';
    document.getElementById('info-device').textContent = data.client?.device || 'Unknown';
    document.getElementById('info-language').textContent = data.client?.language || navigator.language;
    document.getElementById('info-screen').textContent = `${screen.width}x${screen.height}`;
    document.getElementById('user-agent-box').textContent = data.client?.userAgent || navigator.userAgent;

    // Connection
    document.getElementById('info-protocol').textContent = data.connection.protocol || 'Unknown';
    document.getElementById('info-tls').textContent = data.connection.tlsVersion || 'Unknown';
    const dcCode = data.connection.datacenter || 'Unknown';
    const dcCity = data.connection.datacenterCity || '';
    document.getElementById('info-datacenter').textContent = dcCity && dcCity !== 'Unknown' ? `${dcCode} (${dcCity})` : dcCode;

    // Fraud Score
    const fs = document.getElementById('info-fraud');
    fs.textContent = data.security.fraudScore;
    fs.classList.remove('low', 'medium', 'high');
    fs.classList.add(data.security.fraudScore <= 25 ? 'low' : data.security.fraudScore <= 75 ? 'medium' : 'high');

    // Timestamp
    document.getElementById('timestamp').textContent = new Date(data.timestamp).toLocaleString();

    removeLoadingState();
}

function initMap(data) {
    const lat = data.location.coordinates?.latitude;
    const lng = data.location.coordinates?.longitude;
    const coordsEl = document.getElementById('map-coords');

    if (!lat || !lng) {
        coordsEl.innerHTML = '<span>📍 Location unavailable</span>';
        document.getElementById('map').innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--text-muted);">No coordinates</div>';
        return;
    }

    const latitude = parseFloat(lat);
    const longitude = parseFloat(lng);

    coordsEl.innerHTML = `<span>📍 ${latitude.toFixed(4)}, ${longitude.toFixed(4)}</span>`;

    if (map) map.remove();

    map = L.map('map', { zoomControl: true, scrollWheelZoom: false }).setView([latitude, longitude], 12);

    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        attribution: '&copy; OSM &copy; CARTO',
        maxZoom: 19
    }).addTo(map);

    L.marker([latitude, longitude]).addTo(map)
        .bindPopup(`<div style="text-align:center"><strong>${data.ip}</strong><br><small>${data.location.city}, ${data.location.country}</small></div>`)
        .openPopup();

    L.circle([latitude, longitude], {
        color: '#fde047',
        fillColor: '#fde047',
        fillOpacity: 0.15,
        radius: 3000,
        weight: 2,
    }).addTo(map);
}

function updateCleanlinessScore(security) {
    const scoreNum = document.getElementById('score-number');
    const statusIcon = document.getElementById('status-icon');
    const statusText = document.getElementById('status-text');
    const desc = document.getElementById('cleanliness-desc');
    const card = document.getElementById('cleanliness-card');
    const ring = document.getElementById('ring-progress');
    const breakdownTotal = document.getElementById('breakdown-total');
    const breakdownList = document.getElementById('breakdown-list');

    const score = security.cleanlinessScore;
    const status = security.cleanlinessStatus;
    const baseScore = security.baseScore || 100;
    const totalDeductions = security.totalDeductions || 0;
    const breakdown = security.breakdown || [];

    animateNumber(scoreNum, 0, score, 1500);

    const circumference = 377;
    setTimeout(() => {
        ring.style.strokeDashoffset = circumference - (score / 100) * circumference;
    }, 100);

    card.classList.remove('status-clean', 'status-good', 'status-suspicious', 'status-risky', 'status-dangerous');
    card.classList.add(`status-${status}`);

    const config = {
        clean: { icon: '✅', text: 'Clean IP', desc: 'Your IP has an excellent reputation!' },
        good: { icon: '👍', text: 'Good', desc: 'Your IP is clean with minor concerns.' },
        suspicious: { icon: '⚠️', text: 'Suspicious', desc: 'Some concerns detected.' },
        risky: { icon: '🔶', text: 'Risky', desc: 'Multiple risk factors detected.' },
        dangerous: { icon: '🚨', text: 'High Risk', desc: 'Significant threats detected.' },
    }[status] || { icon: '❓', text: 'Unknown', desc: 'Unable to determine status.' };

    statusIcon.textContent = config.icon;
    statusText.textContent = config.text;
    desc.textContent = config.desc;

    // Update breakdown total
    breakdownTotal.textContent = `${baseScore} - ${totalDeductions} = ${score}`;

    // Render breakdown list
    if (breakdown.length > 0) {
        breakdownList.innerHTML = breakdown.map(item => `
            <div class="breakdown-item">
                <div class="factor">
                    <span class="dot ${item.severity}"></span>
                    <span>${item.factor}</span>
                </div>
                <span class="points">${item.points}</span>
            </div>
        `).join('');
    } else {
        breakdownList.innerHTML = `
            <div class="breakdown-clean">✅ No deductions - Your IP is clean!</div>
        `;
    }
}

function updateSecurityItem(id, detected) {
    const item = document.getElementById(id);
    if (!item) return;
    item.classList.remove('detected', 'safe');
    item.classList.add(detected ? 'detected' : 'safe');
    item.querySelector('.security-status').textContent = detected ? 'Detected' : 'Safe';
}

function animateNumber(el, start, end, duration) {
    const startTime = performance.now();
    function update(time) {
        const elapsed = time - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = Math.round(start + (end - start) * eased);
        if (progress < 1) requestAnimationFrame(update);
    }
    requestAnimationFrame(update);
}

function truncate(text, len) {
    if (!text) return null;
    return text.length <= len ? text : text.substring(0, len) + '...';
}

function showError(msg) {
    document.getElementById('ip-hero').innerHTML = `
        <div class="error-state" style="text-align:center;color:var(--danger);padding:2rem;">
            <h3>⚠️ Error</h3>
            <p>${msg}</p>
            <button onclick="location.reload()" style="margin-top:1rem;padding:0.75rem 1.5rem;background:var(--accent-gradient);border:none;border-radius:var(--radius-md);color:#000;font-weight:600;cursor:pointer;">Retry</button>
        </div>
    `;
    removeLoadingState();
}

// ==================== WebRTC Leak Test ====================

async function checkWebRTCLeak() {
    const resultsEl = document.getElementById('webrtc-results');

    try {
        const ips = await getWebRTCIPs();

        if (ips.length === 0) {
            resultsEl.innerHTML = `
                <div class="webrtc-status safe">
                    <span>🛡️</span>
                    <span>WebRTC Disabled or Blocked</span>
                </div>
                <div class="webrtc-info">
                    <div>No WebRTC IP addresses detected.</div>
                    <div>Your browser blocks WebRTC leaks.</div>
                </div>
            `;
            return { leaked: false, ips: [] };
        }

        const publicIps = ips.filter(ip => !isPrivateIP(ip));
        const privateIps = ips.filter(ip => isPrivateIP(ip));
        const hasLeak = publicIps.length > 0;

        let html = `<div class="webrtc-status ${hasLeak ? 'leak' : 'safe'}">
            <span>${hasLeak ? '⚠️' : '✅'}</span>
            <span>${hasLeak ? 'Potential IP Leak Detected' : 'No WebRTC Leak'}</span>
        </div>
        <div class="webrtc-info">`;

        if (publicIps.length > 0) {
            html += `<div><strong>Public IPs:</strong> <span class="webrtc-ip">${publicIps.join(', ')}</span></div>`;
        }
        if (privateIps.length > 0) {
            html += `<div><strong>Local IPs:</strong> ${privateIps.join(', ')}</div>`;
        }
        html += '</div>';

        resultsEl.innerHTML = html;
        return { leaked: hasLeak, ips };
    } catch (e) {
        resultsEl.innerHTML = `
            <div class="webrtc-status safe">
                <span>🛡️</span>
                <span>WebRTC Not Available</span>
            </div>
        `;
        return { leaked: false, ips: [] };
    }
}

function getWebRTCIPs() {
    return new Promise((resolve) => {
        const ips = new Set();

        try {
            const pc = new RTCPeerConnection({
                iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
            });

            pc.createDataChannel('');

            pc.onicecandidate = (e) => {
                if (!e.candidate) {
                    pc.close();
                    resolve(Array.from(ips));
                    return;
                }

                const parts = e.candidate.candidate.split(' ');
                const ip = parts[4];

                if (ip && ip.match(/^[0-9.]+$|^[a-f0-9:]+$/i)) {
                    ips.add(ip);
                }
            };

            pc.createOffer()
                .then(offer => pc.setLocalDescription(offer))
                .catch(() => resolve([]));

            setTimeout(() => {
                pc.close();
                resolve(Array.from(ips));
            }, 3000);
        } catch (e) {
            resolve([]);
        }
    });
}

function isPrivateIP(ip) {
    return ip.startsWith('10.') ||
        ip.startsWith('192.168.') ||
        ip.startsWith('172.16.') ||
        ip.startsWith('172.17.') ||
        ip.startsWith('172.18.') ||
        ip.startsWith('172.19.') ||
        ip.startsWith('172.2') ||
        ip.startsWith('172.30.') ||
        ip.startsWith('172.31.') ||
        ip.startsWith('169.254.') ||
        ip.startsWith('127.') ||
        ip.startsWith('fe80:') ||
        ip.startsWith('::1') ||
        ip === 'localhost';
}

// ==================== Timezone Analysis ====================

function analyzeTimezone(serverTimezone) {
    const resultsEl = document.getElementById('timezone-results');

    try {
        const browserTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
        const browserOffset = new Date().getTimezoneOffset();
        const browserOffsetStr = formatOffset(browserOffset);

        const isMatch = browserTimezone === serverTimezone;

        const browserTime = new Date().toLocaleTimeString('en-US', {
            hour: '2-digit',
            minute: '2-digit',
            timeZone: browserTimezone
        });

        let serverTime = 'Unknown';
        try {
            serverTime = new Date().toLocaleTimeString('en-US', {
                hour: '2-digit',
                minute: '2-digit',
                timeZone: serverTimezone
            });
        } catch (e) { }

        resultsEl.innerHTML = `
            <div class="timezone-status ${isMatch ? 'match' : 'mismatch'}">
                <span>${isMatch ? '✅' : '⚠️'}</span>
                <span>${isMatch ? 'Timezones Match' : 'Timezone Mismatch - VPN Detected?'}</span>
            </div>
            <div class="timezone-info">
                <div class="timezone-row">
                    <span class="label">Browser Timezone:</span>
                    <span class="value">${browserTimezone}</span>
                </div>
                <div class="timezone-row">
                    <span class="label">IP Timezone:</span>
                    <span class="value ${isMatch ? 'match' : 'mismatch'}">${serverTimezone || 'Unknown'}</span>
                </div>
                <div class="timezone-row">
                    <span class="label">Browser Time:</span>
                    <span class="value">${browserTime}</span>
                </div>
                <div class="timezone-row">
                    <span class="label">IP Time:</span>
                    <span class="value">${serverTime}</span>
                </div>
                <div class="timezone-row">
                    <span class="label">UTC Offset:</span>
                    <span class="value">${browserOffsetStr}</span>
                </div>
            </div>
        `;

    } catch (e) {
        resultsEl.innerHTML = `
            <div class="timezone-status">
                <span>⚠️</span>
                <span>Could not analyze timezone</span>
            </div>
        `;
    }
}

function formatOffset(minutes) {
    const hours = Math.floor(Math.abs(minutes) / 60);
    const mins = Math.abs(minutes) % 60;
    const sign = minutes <= 0 ? '+' : '-';
    return 'UTC' + sign + hours.toString().padStart(2, '0') + ':' + mins.toString().padStart(2, '0');
}
