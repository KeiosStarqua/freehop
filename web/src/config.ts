// Author contact / submission channel shown in the footer.
// Change these before a public release if you want a different inbox or a repo link.
export const CONTACT_EMAIL = "hello@taquangkhoi.com";
export const SUBMIT_URL = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent("FreeHop site submission")}`;
export const CONTACT_URL = `mailto:${CONTACT_EMAIL}`;

export interface Site {
  title: string;
  snippet: string;
  tags: string[];
  contract_id: string;
  path: string;
}

export interface RegistryState {
  body: {
    version: number;
    sites: Site[];
  };
  keys: string;
  sig: string;
}
