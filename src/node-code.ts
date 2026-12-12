// Short human verification code derived from the last 12 characters of the node's base58 did:key.

export const NODE_CODE_LENGTH = 12;

export function nodeCode(nodeDid: string): string {
  const tail = String(nodeDid).slice(-NODE_CODE_LENGTH);
  return `${tail.slice(0, 4)}-${tail.slice(4, 8)}-${tail.slice(8)}`;
}
