const net = require('net');

// Coarse network identifier: /24 for IPv4, /48 for IPv6. Full IPs are never stored.
function ipPrefix(ip) {
  if (!ip) return null;
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (net.isIPv4(ip)) {
    const p = ip.split('.');
    return `${p[0]}.${p[1]}.${p[2]}.0/24`;
  }
  if (net.isIPv6(ip)) {
    const [head, tail] = ip.split('::');
    const h = head ? head.split(':') : [];
    const t = tail ? tail.split(':') : [];
    const fill = ip.includes('::') ? Array(Math.max(8 - h.length - t.length, 0)).fill('0') : [];
    const groups = [...h, ...fill, ...t];
    return `${groups.slice(0, 3).map((g) => g || '0').join(':')}::/48`;
  }
  return null;
}

// Human-readable label such as "Chrome on Windows". Not used for security decisions.
function deviceLabel(ua = '') {
  const browser = /Edg\//.test(ua) ? 'Edge'
    : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari'
    : 'Unknown browser';
  const os = /Windows/.test(ua) ? 'Windows'
    : /Android/.test(ua) ? 'Android'
    : /iPhone|iPad/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS'
    : /Linux/.test(ua) ? 'Linux'
    : 'Unknown OS';
  return `${browser} on ${os}`;
}

function sendError(req, res, status, code, message) {
  return res.status(status).json({ error: { code, message, request_id: req.id } });
}

module.exports = { ipPrefix, deviceLabel, sendError };
