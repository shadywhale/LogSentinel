const failureKeywords = [
    'FAIL', 'FAILED', 'FAILURE', 'DENY', 'DENIED', 'ERROR', 'LOGIN_DENIED', 'LOGIN_FAILED',
    'AUTH_FAILURE', 'ACCESS_DENIED', 'INVALID_PASSWORD', 'NO_ACCOUNT', 'TIMEOUT', 'EXPIRED',
    'BLOCKED', 'REJECTED'
];

const successKeywords = [
    'SUCCESS', 'ALLOWED', 'OK', 'LOGIN_SUCCESS', 'OPERATION_SUCCESS', 'AUTH_OK',
    'ACCESS_GRANTED', 'PERMITTED'
];

/**
 * Escapes HTML special characters to prevent XSS.
 * @param {string} str The string to escape.
 * @returns {string} The escaped string.
*/

function escapeHTML(str) {
    if (str == null) return '';
    // Ensure input is a string before replacing
    return String(str).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
    })[c]);
}

/**
 * Extracts an IP address from a log line.
 * @param {string} line The log line.
 * @returns {string|null} The extracted IP or null.
 */

function extractIP(line) {
    // Improved regex to find SRC=IP or a standalone IP
    const ipMatch = line.match(/SRC=([\d\.]+)|\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/);
    return ipMatch ? (ipMatch[1] || ipMatch[2]) : null;
}

function parseCustomLine(line, failed, success, statusMap, unknown) {
  const ip = extractIP(line);
  if (!ip) {
    unknown.push(line);
    return;
  }

  const upper = line.toUpperCase();
  if (failureKeywords.some(k => upper.includes(k))) {
    failed.set(ip, (failed.get(ip) || 0) + 1);
  }
  if (successKeywords.some(k => upper.includes(k))) {
    success.set(ip, (success.get(ip) || 0) + 1);
  }

  const statusCodeMatch = line.match(/[\s"](\d{3})(?:\s|$)/);
  if (statusCodeMatch) {
    const code = statusCodeMatch[1];
    if (!statusMap.has(ip)) statusMap.set(ip, []);
    statusMap.get(ip).push(code);
  }
}

function parseCLFLine(line, failed, success, statusMap, unknown) {
    const parts = line.match(/^(\S+) .*"[^"]*" (\d{3})/);
    if (!parts) {
        unknown.push(line);
        return;
    }
    const ip = parts[1];
    const code = parts[2];
    
    if (!statusMap.has(ip)) statusMap.set(ip, []);
    statusMap.get(ip).push(code);
    
    if (/^4\d{2}$|^5\d{2}$/.test(code)) {
        failed.set(ip, (failed.get(ip) || 0) + 1);
    } else if (/^2\d{2}$/.test(code)) {
        success.set(ip, (success.get(ip) || 0) + 1);
    }
}

function parseSyslogLine(line, failed, success, statusMap, unknown) {
    const ip = extractIP(line) || 'LocalHost';
    const upper = line.toUpperCase();
    if (failureKeywords.some(k => upper.includes(k))) {
        failed.set(ip, (failed.get(ip) || 0) + 1);
    }
    if (successKeywords.some(k => upper.includes(k))) {
        success.set(ip, (success.get(ip) || 0) + 1);
    }
    const statusCodeMatch = line.match(/[\s"](\d{3})(?:\s|$)/);
    if (statusCodeMatch) {
        const code = statusCodeMatch[1];
        if (!statusMap.has(ip)) statusMap.set(ip, []);
        statusMap.get(ip).push(code);
    }
}

function parseJSONLine(line, failed, success, statusMap, unknown) {
    try {
        const obj = JSON.parse(line);
        // Check to prevent Prototype Pollution
    if (obj && (obj.hasOwnProperty('__proto__') || obj.hasOwnProperty('constructor'))) {
        throw new Error('Blocked log line attempting prototype tampering.');
    }
    const ip = obj.ip || obj.SRC || obj.source_ip || obj.client_ip || 'Unknown';
    const code = obj.status || obj.statusCode || null;
    const msg = (obj.message || '').toUpperCase();

    if (!statusMap.has(ip)) statusMap.set(ip, []);
    if (code) statusMap.get(ip).push(String(code));

    if (/^4\d{2}$|^5\d{2}$/.test(code) || failureKeywords.some(k => msg.includes(k))) {
        failed.set(ip, (failed.get(ip) || 0) + 1);
    }
    if (/^2\d{2}$/.test(code) || successKeywords.some(k => msg.includes(k))) {
        success.set(ip, (success.get(ip) || 0) + 1);
    }
} catch {
    unknown.push(line);
}
}

function analyzeLogs() {
    const logData = document.getElementById('logData').value;
    const threshold = parseInt(document.getElementById('threshold').value, 10);
    const format = document.getElementById('logFormat').value;
    const resultsDiv = document.getElementById('results');
    
    resultsDiv.innerHTML = '';
    
    if (logData.trim() === '') {
        resultsDiv.innerHTML = '<p class="text-yellow-400">Please upload or paste log data to begin analysis.</p>';
        return;
    }
    if (isNaN(threshold) || threshold <= 0) {
        resultsDiv.innerHTML = '<p class="text-red-400">Enter a valid threshold (a number greater than 0).</p>';
        return;
    }

    const lines = logData.replace(/\r\n/g, '\n').split('\n').filter(line => line.trim() !== '');
    const failedAttempts = new Map();
    const successfulAttempts = new Map();
    const statusMap = new Map();
    const unknownIPs = [];
    
    try {
        lines.forEach(line => {
            switch (format) {
                case 'clf':
                    parseCLFLine(line, failedAttempts, successfulAttempts, statusMap, unknownIPs);
                    break;
                case 'syslog':
                    parseSyslogLine(line, failedAttempts, successfulAttempts, statusMap, unknownIPs);
                    break;
                case 'json':
                    parseJSONLine(line, failedAttempts, successfulAttempts, statusMap, unknownIPs);
                    break;
                default:
                    parseCustomLine(line, failedAttempts, successfulAttempts, statusMap, unknownIPs);
            }
        });
    } catch (err) {
        resultsDiv.innerHTML = `<p class="text-red-400">Error parsing log data: ${escapeHTML(err.message)}</p>`;
        return;
    }

    let outputHtml = '';
    let alertCount = 0;
    
    failedAttempts.forEach((count, ip) => {
        if (count >= threshold) {
            alertCount++;
            outputHtml += `
            <div class="bg-red-800/50 p-4 rounded-lg mb-3 border border-red-700">
            <p class="text-lg font-bold text-red-300">🚨 ALERT: Suspicious IP</p>
            <p class="text-white">IP: <span class="font-mono bg-red-900 px-2 py-1 rounded">${escapeHTML(ip)}</span></p>
            <p class="text-white">Failures: <span class="font-bold">${count}</span></p>
            </div>`;
        }
    });
    if (alertCount === 0) {
        outputHtml += `
        <div class="bg-green-800/50 p-6 rounded-lg border border-green-700 text-center">
        <p class="text-xl text-green-300 font-semibold">✅ No Suspicious Activity Detected</p>
        <p class="text-green-200">All IPs below threshold of ${threshold}</p>
        </div>`;
    }
    
    const successfulIPs = Array.from(successfulAttempts.entries()).filter(([_, count]) => count > 0);
    
    if (successfulIPs.length > 0) {
        outputHtml += `<h3 class="text-white text-lg mt-6 mb-2 font-semibold">✅ Successful Events (${successfulIPs.length})</h3>`;
        successfulIPs.forEach(([ip, count]) => {
            outputHtml += `
            <div class="bg-green-800/40 p-3 rounded-lg mb-2 border border-green-700">
            <p class="text-white">IP: <span class="font-mono bg-green-900 px-2 py-1 rounded">${escapeHTML(ip)}</span></p>
            <p class="text-green-200">Successes: <span class="font-bold">${count}</span></p>
            </div>`;
        });
    }
    
    if (statusMap.size > 0) {
        outputHtml += `<h3 class="text-white text-lg mt-6 mb-2 font-semibold">📊 Status Codes by IP (${statusMap.size})</h3>`;
        statusMap.forEach((codes, ip) => {
            const summary = codes.reduce((acc, code) => {
                acc[code] = (acc[code] || 0) + 1;
                return acc;
            }, {});
            
            const formattedSummary = Object.entries(summary).map(([code, count]) => {
              let color = 'text-gray-300';

              if (/^2\d{2}$/.test(code)) {
                  color = 'text-green-400';
              } else if (/^3\d{2}$/.test(code)) {
                  color = 'text-blue-400';
              } else if (/^4\d{2}$/.test(code)) {
                  color = 'text-yellow-400';
              } else if (/^5\d{2}$/.test(code)) {
                  color = 'text-red-400';
              }

              return `<span class="font-mono ${color} font-bold">${code}</span> (${count})`;
          }).join(', ');
          
          outputHtml += `
          <div class="bg-gray-700 p-3 rounded-lg mb-2 border border-gray-600">
          <p class="text-white">IP: <span class="font-mono bg-gray-800 px-2 py-1 rounded">${escapeHTML(ip)}</span></p>
          <p class="text-gray-300 text-sm">Summary: ${formattedSummary}</p>
          </div>`;
        });
    }
    if (unknownIPs.length > 0) {
        outputHtml += `<h3 class="text-white text-lg mt-6 mb-2 font-semibold">⚠️ Unmatched Lines (${unknownIPs.length})</h3>`;
        outputHtml += `<div class="bg-yellow-800/40 p-3 rounded-lg mb-2 border border-yellow-700 text-sm text-yellow-200"><pre>${unknownIPs.slice(0, 10).map(escapeHTML).join('\n')}</pre></div>`;
    }
    resultsDiv.innerHTML = outputHtml;
}

window.onload = function () {
    const runButton = document.getElementById('runAnalysisBtn');
    const fileInput = document.getElementById('logFile');
    const logDataTextarea = document.getElementById('logData');
    
    if (runButton) {
        runButton.addEventListener('click', analyzeLogs);
    }
    
    if (fileInput) {
        fileInput.addEventListener('change', function (event) {
            const file = event.target.files[0];
            if (!file) return;
            if (!file.name.endsWith('.log') && !file.name.endsWith('.txt')) {
                alert('Please upload a .log or .txt file.');
                return;
            }
            const maxSize = 1024 * 1024 * 5;
            if (file.size > maxSize) {
                alert('File too large. Please upload a file under 5MB.');
                return;
            }

            const reader = new FileReader();
            reader.onload = function (e) {
                let raw = e.target.result;
                if (raw.charCodeAt(0) === 0xFEFF) {
                    raw = raw.slice(1);
                }
                
                const sanitizedRaw = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '');
                logDataTextarea.value = sanitizedRaw;
            };
            reader.onerror = function() {
                alert('Error reading file. Please try again.');
            }; 
            reader.readAsText(file);
        });
    }
};