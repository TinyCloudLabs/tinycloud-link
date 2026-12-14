import type { DnsProvider } from "./provider.js";

const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";
const ALLOWED_LOCAL_FQDN = /^(_acme-challenge\.)?[a-z0-9-]{1,63}\.local\.tinycloud\.link$/;

function assertAllowedFqdn(fqdn: string): void {
  if (!ALLOWED_LOCAL_FQDN.test(fqdn)) {
    throw new Error(`DNS record name outside *.local.tinycloud.link scope: ${fqdn}`);
  }
}

export interface CloudflareDnsProviderOptions {
  apiToken: string;
  zoneId: string;
  ttl?: number;
  fetch?: typeof fetch;
}

interface CloudflareResponse<T> {
  success: boolean;
  errors: unknown[];
  result: T;
}

interface CloudflareDnsRecord {
  id: string;
  name?: string;
}

/** Production DNS provider for the zone that owns *.local.tinycloud.link. */
export class CloudflareDnsProvider implements DnsProvider {
  private readonly fetchImpl: typeof fetch;
  private readonly createdTxtRecords = new Map<string, string>();

  constructor(private readonly opts: CloudflareDnsProviderOptions) {
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  async upsertAddressRecords(fqdn: string, ips: string[]): Promise<void> {
    assertAllowedFqdn(fqdn);
    await this.deleteAddressRecords(fqdn);
    for (const ip of ips) {
      const type = ip.includes(":") ? "AAAA" : "A";
      await this.createRecord({ type, name: fqdn, content: ip, ttl: this.opts.ttl ?? 60 });
    }
  }

  async deleteAddressRecords(fqdn: string): Promise<void> {
    assertAllowedFqdn(fqdn);
    for (const type of ["A", "AAAA"]) {
      const records = await this.listRecords(type, fqdn);
      for (const record of records) {
        if (typeof record.id !== "string" || record.id.length === 0) {
          throw new Error("Cloudflare returned an invalid DNS record id");
        }
        if (record.name !== undefined && record.name.toLowerCase() !== fqdn) {
          throw new Error(`Cloudflare returned unexpected DNS record name: ${record.name}`);
        }
        await this.deleteRecord(record.id);
      }
    }
  }

  async createTxtRecord(fqdn: string, value: string): Promise<{ id: string }> {
    assertAllowedFqdn(fqdn);
    const record = await this.createRecord({
      type: "TXT",
      name: fqdn,
      content: `"${value}"`,
      ttl: 60,
    });
    if (typeof record?.id !== "string" || record.id.length === 0) {
      throw new Error("Cloudflare returned an invalid DNS record id");
    }
    this.createdTxtRecords.set(record.id, fqdn);
    return { id: record.id };
  }

  async deleteTxtRecord(fqdn: string, id: string): Promise<void> {
    assertAllowedFqdn(fqdn);
    const createdFqdn = this.createdTxtRecords.get(id);
    if (!createdFqdn || createdFqdn !== fqdn) {
      throw new Error(`Refusing to delete TXT record not created by this request: ${id}`);
    }
    await this.deleteRecord(id);
    this.createdTxtRecords.delete(id);
  }

  private async listRecords(type: string, name: string): Promise<CloudflareDnsRecord[]> {
    assertAllowedFqdn(name);
    const zoneId = encodeURIComponent(this.opts.zoneId);
    const response = await this.request<CloudflareDnsRecord[]>(
      `/zones/${zoneId}/dns_records?type=${encodeURIComponent(type)}&name=${encodeURIComponent(name)}`,
      { method: "GET" }
    );
    return response.result;
  }

  private async createRecord(input: {
    type: string;
    name: string;
    content: string;
    ttl: number;
  }): Promise<CloudflareDnsRecord> {
    assertAllowedFqdn(input.name);
    const zoneId = encodeURIComponent(this.opts.zoneId);
    const response = await this.request<CloudflareDnsRecord>(
      `/zones/${zoneId}/dns_records`,
      { method: "POST", body: JSON.stringify(input) }
    );
    return response.result;
  }

  private async deleteRecord(id: string): Promise<void> {
    const zoneId = encodeURIComponent(this.opts.zoneId);
    await this.request(`/zones/${zoneId}/dns_records/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  private async request<T>(path: string, init: RequestInit): Promise<CloudflareResponse<T>> {
    const response = await this.fetchImpl(`${CLOUDFLARE_API_BASE}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.opts.apiToken}`,
        "Content-Type": "application/json",
      },
    });
    const body = (await response.json()) as CloudflareResponse<T>;
    if (!response.ok || !body.success) {
      throw new Error(`Cloudflare API error: ${JSON.stringify(body.errors)}`);
    }
    return body;
  }
}
