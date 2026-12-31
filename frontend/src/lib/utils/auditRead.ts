/** The sentence for each reason AuditReadDeniedError (pkg/gui/services/errors.go) names. */
const refusals: Record<string, string> = {
  'no authorizer': 'xKey is locked, or its local service has not started.',
  'no identity': 'No identity is bound to this session.',
  denied: 'The local system identity does not hold audit:read.',
};

/**
 * auditReadRefusal says why the audit log could not be read, from the error
 * text of the backend. Only the reason in the brackets of a refusal counts:
 * another error can hold a word such as "denied" too.
 */
export function auditReadRefusal(error: string): string {
  const reason = /audit read refused \((no authorizer|no identity|denied)\)/.exec(error)?.[1];
  return reason ? refusals[reason] : 'The audit log could not be read.';
}
