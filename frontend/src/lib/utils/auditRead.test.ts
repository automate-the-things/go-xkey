import { describe, it, expect } from 'vitest';
import { auditReadRefusal } from './auditRead';

const unknown = 'The audit log could not be read.';

describe('auditReadRefusal', () => {
  it.each([
    ['admin_service: audit read refused (no authorizer)', 'xKey is locked, or its local service has not started.'],
    ['admin_service: audit read refused (no identity)', 'No identity is bound to this session.'],
    ['admin_service: audit read refused (denied)', 'The local system identity does not hold audit:read.'],
    ['admin_service: audit read refused (denied): no identity holds it', 'The local system identity does not hold audit:read.'],
  ])('names the reason of "%s"', (error, reason) => {
    expect(auditReadRefusal(error)).toBe(reason);
  });

  it.each([
    ['holds "denied" in another place', 'open /data/audit.db: permission denied'],
    ['holds "(denied)" outside a refusal', 'open /data/audit.db: access (denied)'],
    ['names a reason that is not known', 'admin_service: audit read refused (other): denied'],
    ['is empty', ''],
    ['is any other error', 'database is closed'],
  ])('gives the general reason when the error %s', (_case, error) => {
    expect(auditReadRefusal(error)).toBe(unknown);
  });
});
