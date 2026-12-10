export type HealthFinding =
  | { kind: 'weak-password'; score: number }
  | { kind: 'reused-password'; itemCount: number }
  | { kind: 'insecure-website' }
  | { kind: 'expired-document' }
  | { kind: 'password-not-assessed' };

export interface HealthItem {
  vaultId: string;
  itemId: string;
  findings: HealthFinding[];
}
export interface HealthReport {
  checkedAt: string;
  activeItems: number;
  passwordsChecked: number;
  passwordsSkipped: number;
  items: HealthItem[];
}

export function describeHealthFinding(finding: HealthFinding): string {
  switch (finding.kind) {
    case 'weak-password':
      return 'Weak password — choose a unique generated password.';
    case 'reused-password':
      return `Same password in ${finding.itemCount} items — use a unique password for each account.`;
    case 'insecure-website':
      return 'HTTP website — check whether the site supports HTTPS.';
    case 'expired-document':
      return 'Expired document — check its expiry date.';
    case 'password-not-assessed':
      return 'Password strength not assessed — exceeds the 256-character analysis limit.';
  }
}
