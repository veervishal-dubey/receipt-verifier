export interface CharitySummary {
  id: number;
  charityNumber: string;
  name: string;
  registration80g: string;
  address?: string;
  verifiedStatus?: string;
}

export interface UserProfile {
  id: number;
  email: string;
  role: "charity" | "admin";
  charity: CharitySummary | null;
}

export interface CharityKey {
  id: number;
  publicKeyB64: string;
  fingerprint: string;
  status: "active" | "rotated" | "revoked";
  createdAt: string | null;
  rotatedAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
}

export interface RegistryCharity extends CharitySummary {
  keys: CharityKey[];
}

export interface ReceiptStruct {
  charityNumber: string;
  receiptNumber: string;
  donorName: string;
  amountPaise: number;
  donationDate: string;
  financialYear: string;
  section: "80G" | "80GGC";
}

export interface ReceiptEnvelope {
  format: string;
  payloadB64: string;
  signatureB64: string;
  keyFingerprint: string;
  charityNumber?: string;
}

export interface IssuedReceipt extends ReceiptStruct {
  id: number;
  charityName: string;
  registration80g: string;
  payloadB64: string;
  signatureB64: string;
  keyFingerprint: string;
  compactQr: string;
  envelope: ReceiptEnvelope;
  qrPngB64?: string;
  createdAt: string | null;
}

export interface VerifyResponse {
  valid: boolean;
  reason: string;
  receipt: ReceiptStruct | null;
  charity: {
    charityNumber: string;
    name: string;
    registration80g: string;
  } | null;
  key: {
    fingerprint: string;
    publicKeyB64: string;
    status: "active" | "rotated" | "revoked";
    revocationReason: string | null;
  } | null;
  claimStatus: {
    claimed: boolean;
    claimedAt: string | null;
    claimHashPrefix: string;
  } | null;
}

export interface AuditLogItem {
  id: number;
  eventType: string;
  actorEmail: string | null;
  charityNumber: string | null;
  keyFingerprint: string | null;
  details: Record<string, unknown>;
  createdAt: string | null;
}
