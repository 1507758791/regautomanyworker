export type InventoryExportKind = "cpa" | "sub2api" | "credentials";

export function inventoryExportEndpoint(kind: InventoryExportKind): string {
  // Keep backend route mapping in one place so Run.vue only handles UI flow.
  if (kind === "cpa") return "/inventory/accounts/export-cpa";
  if (kind === "credentials") return "/inventory/accounts/export-credentials";
  return "/inventory/accounts/export-sub2api";
}

export function inventoryExportFallbackFilename(kind: InventoryExportKind): string {
  // Browser downloads need a stable fallback when proxies strip content-disposition.
  return `${kind}-accounts.txt`;
}

export function inventoryExportLabel(kind: InventoryExportKind): string {
  if (kind === "cpa") return "CPA";
  if (kind === "credentials") return "凭据";
  return "sub2api";
}

export function filenameFromContentDisposition(header: string, fallback: string): string {
  // Prefer the plain filename value emitted by the backend attachment response.
  const match = String(header || "").match(/filename\*?=(?:UTF-8''|")?([^";]+)/i);
  if (!match?.[1]) return fallback;
  try {
    return decodeURIComponent(match[1].replace(/^"|"$/g, ""));
  } catch {
    return match[1].replace(/^"|"$/g, "") || fallback;
  }
}
