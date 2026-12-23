// Read only a small published status document. Never render arbitrary response text.
async function readStatus(response) {
  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (!response.body || !type || !/^application\/(?:[\w.-]+\+)?json$/.test(type)) {
    await response.body?.cancel();
    return 'Unknown';
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let body = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 65536) {
      await reader.cancel();
      return 'Unknown';
    }
    body += decoder.decode(value, { stream: true });
  }
  let status;
  try {
    status = JSON.parse(body + decoder.decode())?.status;
  } catch {
    return 'Unknown';
  }
  if (status && typeof status === 'object' && 'indicator' in status) {
    switch (status.indicator) {
      case 'none':
        return response.ok ? 'Operational' : 'Unknown';
      case 'minor':
      case 'maintenance':
        return 'Degraded';
      case 'critical':
      case 'major':
        return 'Outage';
      default:
        return 'Unknown';
    }
  }
  if (typeof status !== 'string') return 'Unknown';
  switch (status.toLowerCase()) {
    case 'ok':
    case 'pass':
    case 'healthy':
    case 'up':
      return response.ok ? 'Operational' : 'Unknown';
    case 'warn':
    case 'degraded':
    case 'maintenance':
      return 'Degraded';
    case 'fail':
    case 'unhealthy':
    case 'down':
      return 'Outage';
    default:
      return 'Unknown';
  }
}

self.onmessage = async ({ data: url }) => {
  try {
    const response = await fetch(url, {
      mode: 'cors',
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: { Accept: 'application/health+json, application/json' },
    });
    self.postMessage(await readStatus(response));
  } catch {
    self.postMessage(null);
  }
};
