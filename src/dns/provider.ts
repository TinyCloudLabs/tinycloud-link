export interface DnsProvider {
  upsertAddressRecords(fqdn: string, ips: string[]): Promise<void>;
  deleteAddressRecords(fqdn: string): Promise<void>;
  createTxtRecord(fqdn: string, value: string): Promise<{ id: string }>;
  deleteTxtRecord(fqdn: string, id: string): Promise<void>;
}
