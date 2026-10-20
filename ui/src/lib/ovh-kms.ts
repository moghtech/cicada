/** An OVHcloud KMS provider's service account login: with a
 * `credential_id` (the OAuth2 client id of a service account) the
 * credential is its client secret, which Core exchanges at the
 * token endpoint (`auth_endpoint`) for hourly access tokens. Core's
 * rules, in its words, mirrored by the create form and the page. */

/** The OAuth2 token endpoint of OVHcloud's EU region, where a
 * service account logs in unless the provider names another. */
export const OVH_TOKEN_ENDPOINT_DEFAULT =
  "https://www.ovh.com/auth/oauth2/token";

/** Core's refusal of a token endpoint without a service account
 * client id, word for word. */
export const OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID =
  "'auth_endpoint' on an OvhKms provider is the token endpoint of a service account login: set 'credential_id'";

/** Core's refusal of a service account client id next to an mTLS
 * certificate, word for word. */
export const OVH_CLIENT_ID_WITH_CERTIFICATE =
  "'credential_id' (the OAuth2 client id of a service account) cannot be combined with an mTLS certificate";

/** Why the certificate inputs hide while a client id is set. */
export const OVH_CERTIFICATE_HIDDEN =
  "With a service account client id the credential is its client secret: an mTLS certificate cannot be combined with it.";
