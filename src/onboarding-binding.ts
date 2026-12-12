// Statement signed by a one-time email holder key to bind an email credential to an account.
// Shared by the /start browser module and the server onboarding check.

import { canonicalize } from "@tinycloud/share-envelope";

export const EMAIL_BINDING_DOMAIN = "tinycloud.link/email-account-binding/v1";

export function emailBindingBytes({
  rootDid,
  credentialId,
  holderDid,
}: {
  rootDid: string;
  credentialId: string;
  holderDid: string;
}): Uint8Array {
  const body = canonicalize({ type: EMAIL_BINDING_DOMAIN, rootDid, credentialId, holderDid });
  return new TextEncoder().encode(`${EMAIL_BINDING_DOMAIN}\0${body}`);
}
