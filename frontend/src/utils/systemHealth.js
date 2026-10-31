import { apiUrl } from './api.js';

export const HEALTH_ENDPOINT = apiUrl('/health');

export function getSystemHealthSnapshot(responseOk, payload = {}) {
  const apiReportedStatus = payload.components?.api?.status;
  const databaseReportedStatus = payload.components?.database?.status;
  const apiHealthy = Boolean(
    responseOk
    && (apiReportedStatus === 'ok' || (!apiReportedStatus && payload.status === 'ok'))
  );
  const databaseHealthy = databaseReportedStatus === 'ok';
  const databaseUnavailable = databaseReportedStatus === 'unavailable';
  const state = !responseOk || !apiHealthy
    ? 'unavailable'
    : databaseUnavailable
      ? 'degraded'
      : 'healthy';

  return {
    state,
    overallStatus: state === 'healthy'
      ? 'Operational'
      : state === 'degraded'
        ? 'Degraded'
        : 'Needs attention',
    tone: state === 'healthy'
      ? 'healthy'
      : state === 'degraded'
        ? 'attention'
        : 'unavailable',
    backendStatus: apiHealthy ? 'Online' : 'Unavailable',
    backendTone: apiHealthy ? 'healthy' : 'unavailable',
    connectionStatus: responseOk ? 'Connected' : 'Unavailable',
    connectionTone: responseOk ? 'healthy' : 'unavailable',
    databaseStatus: databaseHealthy
      ? 'Connected'
      : databaseUnavailable
        ? 'Unavailable'
        : 'Not reported',
    databaseTone: databaseHealthy
      ? 'healthy'
      : databaseUnavailable
        ? 'unavailable'
        : 'neutral',
  };
}

export function formatSystemHealthTimestamp(value) {
  if (!value) {
    return 'Not checked yet';
  }

  const timestamp = new Date(value);
  if (Number.isNaN(timestamp.getTime())) {
    return 'Not available';
  }

  return timestamp.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}
